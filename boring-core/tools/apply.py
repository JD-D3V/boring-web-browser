#!/usr/bin/env python3
"""Wire boring-core into the ungoogled-chromium build tree.

Copies components/boring and chromium_src into the tree, applies the
patches listed in patches/series, and builds the Rust static library.
Run with --restore to undo every change to Chromium files.

A Chromium upgrade moves the ground under some of those patches, so a
rebased copy of one lives in patches/<set>/<name>, and --patch-set picks
it. The series is the same either way: only the patches that actually
had to change are in the subdirectory, and everything else comes from
patches/ as before, so there is one list of what we do to Chromium
rather than one per engine version.
"""

import argparse
import contextlib
import filecmp
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

import build_config
import get_scamlist
import pristine
from rebrand import STRING_FILES, rebrand

CORE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _default_tree_root():
    """Tree root recorded on '# tree ' in UPSTREAM_VERSION."""
    return str(build_config.tree_root(use_env=False))


DEFAULT_SRC = str(build_config.src_dir(use_env=False))
# Originals of every Chromium file we replace, so --restore can put the
# tree back. One store per source tree: a copy saved from Chromium 151
# is not what a 153 tree wants back, and restoring the wrong one looks
# like a working restore until something fails to compile hours later.
PRISTINE = os.path.join(CORE, ".pristine")
# Tracks tree-relative paths of brand-new files created by overlay_chromium_src
# (files that did not exist in upstream Chromium) so --restore and subsequent
# apply.py runs cleanly remove orphaned or renamed overlay files without ever
# touching upstream files.
OVERLAY_CREATED_MANIFEST = ".overlay-created.json"

REBRAND_FILES = (
    *STRING_FILES,
    "chrome/app/theme/chromium/BRANDING",
    "chrome/install_static/chromium_install_modes.h",
)

RUST_OUT = os.path.join(CORE, "rust", "target", "release")
RUST_HASH_STAMP = ".boring-rust-inputs.sha256"
RUST_ARTIFACTS = (
    os.path.join("adblock", "lib", "boring_adblock.dll"),
    os.path.join("adblock", "lib", "boring_adblock.dll.lib"),
)


def patch_path(name, patch_set):
    """Where to read one patch from, preferring the rebased copy."""
    if patch_set:
        rebased = os.path.join(CORE, "patches", patch_set, name)
        if os.path.exists(rebased):
            return rebased
    return os.path.join(CORE, "patches", name)


def series_names():
    """The patches to apply, in order."""
    series = os.path.join(CORE, "patches", "series")
    if not os.path.exists(series):
        return []
    with open(series) as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


# Files apply.py puts into components/boring itself, rather than
# copying from boring-core/components/boring, so sync_tree leaves them.
# The repository's LICENSE is the one copy of our licence; the package
# needs it inside the tree to ship it.
#
# WinSparkle is a downloaded binary, pinned by hash in
# tools/get_winsparkle.py, and kept out of git.
WINSPARKLE = os.path.join(CORE, "third_party", "winsparkle")
GENERATED = {
    os.path.join("notices", "LICENSE-BoringBrowser.txt"): os.path.join(
        os.path.dirname(CORE), "LICENSE"
    ),
    os.path.join("update", "lib", "WinSparkle.dll"): os.path.join(
        WINSPARKLE, "WinSparkle.dll"
    ),
    os.path.join("update", "lib", "NOTICES-WinSparkle.txt"): os.path.join(
        WINSPARKLE, "NOTICES-WinSparkle.txt"
    ),
    **{rel: os.path.join(RUST_OUT, os.path.basename(rel)) for rel in RUST_ARTIFACTS},
}
RUST_GENERATED = frozenset(RUST_ARTIFACTS)


# Said in the licence file that ships, because the MIT text above it
# does not cover this one file and the MPL-2.0 asks that people who get
# the program are told where its source is.
LICENCE_SUFFIX = {
    os.path.join("notices", "LICENSE-BoringBrowser.txt"): (
        b"\n"
        b"Two files of our code are not under the licence above, and both\n"
        b"are under the Mozilla Public License 2.0, https://mozilla.org/MPL/2.0/.\n"
        b"\n"
        b"boring-core/components/boring/privacy/tracking_params.cc is adapted\n"
        b"from brave-core (Copyright (c) 2023 The Brave Authors).\n"
        b"Its source: https://github.com/JD-D3V/boring-web-browser/blob/main/\n"
        b"boring-core/components/boring/privacy/tracking_params.cc\n"
        b"\n"
        b"boring-core/components/boring/privacy/debounce_brave.inc is Brave's\n"
        b"debounce rules (brave-lists/debounce.json from\n"
        b"https://github.com/brave/adblock-lists, Copyright (c) The Brave\n"
        b"Authors), unchanged. They are what the Skip tracking redirects\n"
        b"switch follows. Its source: https://github.com/JD-D3V/boring-web-browser/blob/main/\n"
        b"boring-core/components/boring/privacy/debounce_brave.inc\n"
    ),
}


def _is_safe_relpath(rel):
    """True when rel stays strictly inside the source tree."""
    return not (
        not rel
        or os.path.isabs(rel)
        or os.path.splitdrive(rel)[0]  # C:foo is not absolute but names a drive
        or rel.startswith(("/", os.sep))
        or ".." in rel.replace("\\", "/").split("/")
    )


def file_sha256(path):
    """SHA-256 hex digest of a file's raw bytes."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_mtimes(src, relpaths):
    """Record (sha256, atime_ns, mtime_ns) for every existing file in relpaths.

    Used so Ninja never sees bogus mtime bumps on files whose final content
    after rewind/patch/overlay/rebrand is byte-identical to what was already
    in the build tree.
    """
    state = {}
    for raw in relpaths:
        rel = os.path.normpath(raw.replace("/", os.sep))
        if rel in state or not _is_safe_relpath(rel):
            continue
        full = os.path.join(src, rel)
        if not os.path.isfile(full):
            continue
        st = os.stat(full)
        state[rel] = (file_sha256(full), st.st_atime_ns, st.st_mtime_ns)
    return state


def restore_unchanged_mtimes(src, before):
    """Restore (atime_ns, mtime_ns) on every file whose content stayed identical.

    Returns the number of files whose timestamps were restored.
    """
    restored = 0
    for rel, (old_hash, atime_ns, mtime_ns) in before.items():
        full = os.path.join(src, rel)
        if not os.path.isfile(full):
            continue
        if file_sha256(full) != old_hash:
            continue
        st = os.stat(full)
        if st.st_mtime_ns != mtime_ns or st.st_atime_ns != atime_ns:
            os.utime(full, ns=(atime_ns, mtime_ns))
            restored += 1
    return restored


def collect_affected_relpaths(src, patch_set=None, include_patches=True):
    """All tree-relative paths that an apply run may read, rewrite, or rewind."""
    rels = set()
    boring_dst = os.path.join(src, "components", "boring")
    if os.path.isdir(boring_dst):
        for root, _dirs, files in os.walk(boring_dst):
            for f in files:
                rels.add(os.path.relpath(os.path.join(root, f), src))
    overlay = os.path.join(CORE, "chromium_src")
    if os.path.isdir(overlay):
        for root, _dirs, files in os.walk(overlay):
            for f in files:
                rels.add(os.path.relpath(os.path.join(root, f), overlay))
    if include_patches:
        for name in series_names():
            patch = patch_path(name, patch_set)
            if os.path.exists(patch):
                rels.update(patched_files(patch))
        for rel in REBRAND_FILES:
            rels.add(rel.replace("/", os.sep))
    return rels


def resolve_out_dir(src, out_dir=None):
    """Resolve the build output directory from --out-dir, BORING_OUT, or out\\Default."""
    chosen = out_dir or os.environ.get("BORING_OUT") or os.path.join("out", "Default")
    if os.path.isabs(chosen):
        return chosen
    return os.path.join(src, chosen)


def sync_tree(src_dir, dst_dir, keep=()):
    """Copy src_dir over dst_dir, removing files that no longer exist."""
    if not os.path.isdir(src_dir):
        return
    keep_norm = {os.path.normpath(p.replace("/", os.sep)) for p in keep}
    for root, _dirs, files in os.walk(src_dir):
        rel = os.path.relpath(root, src_dir)
        out_root = os.path.join(dst_dir, rel) if rel != "." else dst_dir
        os.makedirs(out_root, exist_ok=True)
        for f in files:
            s = os.path.join(root, f)
            d = os.path.join(out_root, f)
            if not os.path.exists(d) or not filecmp.cmp(s, d, shallow=False):
                # copy, not copy2: a fresh mtime, so ninja sees the change
                # even when the source file is older than the last build.
                shutil.copy(s, d)
                print("copy", os.path.join(rel, f) if rel != "." else f)
    # Remove files in dst that are gone from src.
    if os.path.isdir(dst_dir):
        for root, _dirs, files in os.walk(dst_dir):
            rel = os.path.relpath(root, dst_dir)
            for f in files:
                rel_file = f if rel == "." else os.path.join(rel, f)
                s = os.path.join(src_dir, rel_file)
                if not os.path.exists(s):
                    if os.path.normpath(rel_file) in keep_norm:
                        continue
                    os.remove(os.path.join(root, f))
                    print("remove stale", rel_file)


def pristine_for(src):
    """Where this tree's originals live. See pristine.py."""
    return pristine.store_for(src)


def snapshot(src, relpath, pristine=PRISTINE):
    """Save a pristine copy of a Chromium file before we change it."""
    orig = os.path.join(src, relpath)
    keep = os.path.join(pristine, relpath)
    if not os.path.exists(keep):
        os.makedirs(os.path.dirname(keep), exist_ok=True)
        shutil.copy2(orig, keep)


def patched_files(patch):
    """The files a patch touches, as tree-relative paths."""
    files = []
    with open(patch, encoding="utf-8") as f:
        for line in f:
            if line.startswith("+++ b/"):
                files.append(line[6:].strip().replace("/", os.sep))
    return files


def created_files(patch):
    """The files a patch creates (--- /dev/null), as tree-relative paths."""
    files = []
    with open(patch, encoding="utf-8") as f:
        was_null = False
        for line in f:
            if line.startswith("+++ b/") and was_null:
                files.append(line[6:].strip().replace("/", os.sep))
            was_null = line.startswith("--- /dev/null")
    return files


def rewind(src, patch, pristine=PRISTINE, series=()):
    """Put a patch's files back to pristine so it can go on cleanly.

    An edited patch leaves the tree holding the old version of the
    change: it will not reverse (the text moved) and it will not apply
    (the lines are taken). The pristine copy is the way out, and this is
    the only safe moment to use it, because every patch is applied again
    right after.

    A whole file goes back, so every other patch in it loses its change
    there too. One that also changes a file left alone would be half in,
    and would then neither reverse nor apply. So the files grow until each
    patch of the series that touches them lies wholly inside, and nothing
    goes back if one of them has no pristine copy. A file a patch of the
    series creates has none, and goes back by being deleted.
    """
    files = set(patched_files(patch))
    touched = [set(patched_files(p)) for p in series]
    grown = True
    while grown:
        grown = False
        for t in touched:
            if t & files and not t <= files:
                files |= t
                grown = True
    created = {rel for p in [patch, *series] for rel in created_files(p)}
    missing = [
        rel
        for rel in sorted(files - created)
        if os.path.exists(os.path.join(src, rel))
        and not os.path.exists(os.path.join(pristine, rel))
    ]
    if missing:
        print("no pristine copy, cannot rewind:", ", ".join(missing))
        return []
    restored = []
    for rel in sorted(files):
        keep = os.path.join(pristine, rel)
        if rel in created:
            # The patch that creates it goes on again in the second pass.
            if os.path.exists(os.path.join(src, rel)):
                os.remove(os.path.join(src, rel))
                restored.append(rel)
        elif os.path.exists(keep):
            # Fresh mtime: a file left here by a failed run must not look
            # older than what ninja last built from it.
            shutil.copy(keep, os.path.join(src, rel))
            restored.append(rel)
    return restored


def already_patched(src, rel, stack):
    """True when the first k patches of the stack are in, for some k >= 1.

    One patch reversing on its own is not proof: a later patch that puts
    an earlier one's lines back as they came reverses cleanly on the
    untouched file. So each prefix of the stack is taken off, last patch
    first, on a scratch copy of the file, and counts only if that changes
    the file. A stack whose patches cancel out leaves the file as it came
    either way, so it is the original.
    """
    include = "--include=" + rel.replace(os.sep, "/")
    # git apply in the tree writes some files with CRLF; the patches are LF.
    with open(os.path.join(src, rel), "rb") as f:
        current = f.read().replace(b"\r\n", b"\n")
    for k in range(1, len(stack) + 1):
        work = tempfile.mkdtemp()
        # A repo above the scratch dir would make git read paths from its top.
        env = dict(os.environ, GIT_CEILING_DIRECTORIES=os.path.dirname(work))
        try:
            copy = os.path.join(work, rel)
            os.makedirs(os.path.dirname(copy), exist_ok=True)
            with open(copy, "wb") as f:
                f.write(current)
            reversed_ok = all(
                subprocess.run(
                    [
                        "git",
                        "-c",
                        "core.autocrlf=false",
                        "apply",
                        "--reverse",
                        include,
                        os.path.abspath(patch),
                    ],
                    cwd=work,
                    env=env,
                    capture_output=True,
                ).returncode
                == 0
                for patch in reversed(stack[:k])
            )
            # Reversing a patch that created the file deletes it: a change.
            unchanged = False
            if os.path.exists(copy):
                with open(copy, "rb") as f:
                    unchanged = f.read() == current
            if reversed_ok and not unchanged:
                return True
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return False


def seed_pristine(src, patches, pristine=PRISTINE):
    """Save the original of every file the patches change, before the first.

    clean_tree.py can only put back a file that has a copy in the store,
    and a patched file gets one only if something saved it. This runs
    before any patch goes on, so a file no patch of the series has
    touched yet is still as it came. One a patch is already in is left
    unsaved: it is not the original any more, and a stacked copy taken
    from it would put the change back as if it were Chromium's.
    """
    skip = {rel.replace("/", os.sep) for rel in STRING_FILES}
    seeded = []
    for rel in sorted({rel for patch in patches for rel in patched_files(patch)}):
        keep = os.path.join(pristine, rel)
        if rel in skip or os.path.exists(keep):
            continue
        # A header path outside the tree would put the copy outside the store.
        if (
            os.path.isabs(rel)
            or os.path.splitdrive(rel)[0]  # C:foo is not absolute but names a drive
            or rel.startswith(("/", os.sep))
            or ".." in rel.replace("\\", "/").split("/")
        ):
            print("patch names a path outside the tree, skipped", rel)
            continue
        if not os.path.exists(os.path.join(src, rel)):
            continue
        if already_patched(src, rel, [p for p in patches if rel in patched_files(p)]):
            print("no pristine copy, already patched", rel)
            continue
        snapshot(src, rel, pristine)
        seeded.append(rel)
    if seeded:
        print("pristine copy saved:", ", ".join(seeded))
    return seeded


def apply_patches(src, patch_set=None, pristine=PRISTINE):
    names = series_names()
    if not names:
        return
    series = [patch_path(name, patch_set) for name in names]
    before = snapshot_mtimes(src, {rel for p in series for rel in patched_files(p)})
    seed_pristine(src, series, pristine)
    # A rewind puts back every patch on its files (see rewind), and they
    # go on again in order in the second pass. That pass takes only them:
    # the rest are in, and one whose lines a later patch has since edited
    # around would not reverse to show it.
    # A parent repo (e.g. ungoogled-chromium-windows above build/src) would
    # make git apply resolve diff --git paths from the parent root and silently
    # skip every hunk under build/src with exit code 0.
    git_env = dict(
        os.environ,
        GIT_CEILING_DIRECTORIES=os.path.dirname(os.path.abspath(src)),
    )
    rewound = set()
    try:
        for attempt in range(2):
            for name in names:
                patch = patch_path(name, patch_set)
                # The first pass leaves a patch on rewound files to the second.
                if bool(rewound & set(patched_files(patch))) != (attempt == 1):
                    continue
                # Skip a patch that is already in.
                r = subprocess.run(
                    ["git", "apply", "--reverse", "--check", patch],
                    cwd=src,
                    env=git_env,
                    capture_output=True,
                )
                if r.returncode == 0:
                    print("already applied", name)
                    continue
                r = subprocess.run(
                    ["git", "apply", "--whitespace=nowarn", patch],
                    cwd=src,
                    env=git_env,
                    capture_output=True,
                    text=True,
                )
                if r.returncode == 0:
                    print("applied", name)
                    continue
                back = rewind(src, patch, pristine, series) if attempt == 0 else []
                if not back:
                    print("FAILED to apply", name)
                    print(r.stderr)
                    sys.exit(1)
                print("rewound", name, "->", ", ".join(back))
                rewound.update(back)
            if not rewound:
                break
    finally:
        restored = restore_unchanged_mtimes(src, before)
        if restored:
            print(f"preserved mtimes on {restored} unchanged patched file(s)")


def _overlay_manifest_path(pristine=PRISTINE):
    """Path to the JSON manifest of overlay-created files inside pristine."""
    return os.path.join(pristine, OVERLAY_CREATED_MANIFEST)


def load_overlay_created(pristine=PRISTINE):
    """Return normalized POSIX relative paths recorded in .overlay-created.json."""
    path = _overlay_manifest_path(pristine)
    if not os.path.isfile(path):
        return set()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return set()
    raw_items = data.get("created", []) if isinstance(data, dict) else data
    if not isinstance(raw_items, list):
        return set()
    created = set()
    for item in raw_items:
        if not isinstance(item, str):
            continue
        rel_posix = os.path.normpath(item.replace("\\", "/")).replace("\\", "/")
        if rel_posix != "." and _is_safe_relpath(rel_posix):
            created.add(rel_posix)
    return created


def save_overlay_created(created, pristine=PRISTINE):
    """Atomically write sorted POSIX relative paths to <pristine>/.overlay-created.json."""
    os.makedirs(pristine, exist_ok=True)
    path = _overlay_manifest_path(pristine)
    normalized = sorted(
        {
            os.path.normpath(item.replace("\\", "/")).replace("\\", "/")
            for item in created
            if isinstance(item, str)
            and _is_safe_relpath(item)
            and os.path.normpath(item.replace("\\", "/")) != "."
        }
    )
    payload = {"version": 1, "created": normalized}
    fd, tmp_name = tempfile.mkstemp(
        prefix=".overlay-created-", suffix=".tmp", dir=pristine
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _prune_empty_parents(src, path):
    """Remove now-empty parent directories strictly inside src."""
    src_abs = os.path.abspath(src)
    cur = os.path.dirname(os.path.abspath(path))
    while cur and cur != src_abs:
        try:
            if os.path.commonpath([src_abs, cur]) != src_abs:
                break
        except ValueError:
            break
        try:
            os.rmdir(cur)
        except OSError:
            break
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def overlay_chromium_src(src, pristine=PRISTINE):
    """Replace Chromium files with our chromium_src copies, keeping pristine backups.

    Newly created overlay files (not present in upstream Chromium) are recorded
    in <pristine>/.overlay-created.json so subsequent apply.py runs and
    --restore cleanly remove orphaned or renamed overlay files.
    """
    overlay = os.path.join(CORE, "chromium_src")
    tracked = load_overlay_created(pristine)
    manifest_existed = os.path.isfile(_overlay_manifest_path(pristine))
    current_overlay = set()

    if os.path.isdir(overlay):
        for root, _dirs, files in os.walk(overlay):
            for f in files:
                s = os.path.join(root, f)
                rel = os.path.relpath(s, overlay)
                rel_posix = rel.replace(os.sep, "/")
                current_overlay.add(rel_posix)
                d = os.path.join(src, rel)
                existed = os.path.exists(d)
                same = existed and filecmp.cmp(s, d, shallow=False)
                has_pristine = os.path.exists(os.path.join(pristine, rel))
                # Never snapshot a file that already matches our overlay or was
                # created by our overlay: on a second run with a fresh pristine
                # store or an updated overlay file that would record our own
                # copy as Chromium's original.
                if existed and not same and rel_posix not in tracked:
                    snapshot(src, rel, pristine)
                elif not existed and not has_pristine:
                    tracked.add(rel_posix)
                os.makedirs(os.path.dirname(d), exist_ok=True)
                if not same:
                    shutil.copy(s, d)  # fresh mtime, see sync_tree
                    print("overlay", rel)

    # Remove previously created overlay files that were deleted or renamed out
    # of chromium_src, while never touching upstream files backed up in pristine.
    for rel_posix in sorted(tracked - current_overlay):
        if not _is_safe_relpath(rel_posix):
            tracked.discard(rel_posix)
            continue
        rel_os = rel_posix.replace("/", os.sep)
        if os.path.exists(os.path.join(pristine, rel_os)):
            tracked.discard(rel_posix)
            continue
        dst = os.path.join(src, rel_os)
        if os.path.isfile(dst):
            os.remove(dst)
            _prune_empty_parents(src, dst)
            print("remove stale overlay", rel_os)
        tracked.discard(rel_posix)

    if tracked or manifest_existed:
        save_overlay_created(tracked, pristine)


def restore(src, patch_set=None, pristine=PRISTINE):
    """Put every changed Chromium file back."""
    git_env = dict(
        os.environ,
        GIT_CEILING_DIRECTORIES=os.path.dirname(os.path.abspath(src)),
    )
    # Reverse the patches, newest first.
    for name in reversed(series_names()):
        patch = patch_path(name, patch_set)
        subprocess.run(
            ["git", "apply", "--reverse", patch],
            cwd=src,
            env=git_env,
            capture_output=True,
        )
    # Remove brand-new overlay files recorded in .overlay-created.json, never
    # deleting any file that has a pristine upstream backup.
    tracked_overlay = load_overlay_created(pristine)
    for rel_posix in sorted(tracked_overlay):
        if not _is_safe_relpath(rel_posix):
            continue
        rel_os = rel_posix.replace("/", os.sep)
        if os.path.exists(os.path.join(pristine, rel_os)):
            continue
        dst = os.path.join(src, rel_os)
        if os.path.isfile(dst):
            os.remove(dst)
            _prune_empty_parents(src, dst)
            print("removed overlay", rel_os)
    manifest_path = _overlay_manifest_path(pristine)
    if os.path.isfile(manifest_path):
        os.remove(manifest_path)
    # Restore pristine copies (skipping internal manifest metadata files).
    if os.path.isdir(pristine):
        for root, _dirs, files in os.walk(pristine):
            for f in files:
                keep = os.path.join(root, f)
                rel = os.path.relpath(keep, pristine)
                if rel == OVERLAY_CREATED_MANIFEST or (
                    root == pristine
                    and f.startswith(".overlay-created-")
                    and f.endswith(".tmp")
                ):
                    continue
                shutil.copy2(keep, os.path.join(src, rel))
                print("restored", rel)
    # Remove our component tree.
    boring = os.path.join(src, "components", "boring")
    if os.path.isdir(boring):
        shutil.rmtree(boring)
        print("removed components/boring")


def rust_inputs_hash(rust_dir):
    """Content hash of Cargo.toml, Cargo.lock, build.rs, .cargo/config.toml, and src/**."""
    files = []
    for name in (
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        os.path.join(".cargo", "config.toml"),
    ):
        path = os.path.join(rust_dir, name)
        if os.path.isfile(path):
            files.append((name.replace(os.sep, "/"), path))
    src_dir = os.path.join(rust_dir, "src")
    if os.path.isdir(src_dir):
        for root, dirs, names in os.walk(src_dir):
            dirs.sort()
            for name in sorted(names):
                path = os.path.join(root, name)
                rel = os.path.relpath(path, rust_dir).replace(os.sep, "/")
                files.append((rel, path))
    h = hashlib.sha256()
    for rel, path in sorted(files):
        with open(path, "rb") as f:
            data = f.read()
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(str(len(data)).encode("ascii"))
        h.update(b"\0")
        h.update(data)
        h.update(b"\0")
    return h.hexdigest()


WINSPARKLE_DLL_REL = os.path.join("update", "lib", "WinSparkle.dll")


def winsparkle_dll_source(arch=build_config.DEFAULT_ARCH, winsparkle_dir=None):
    """Resolve the staged WinSparkle.dll path for arch without cross-arch fallback."""
    chosen = build_config.normalize_arch(arch)
    base = WINSPARKLE if winsparkle_dir is None else winsparkle_dir
    arch_specific = os.path.join(base, chosen, "WinSparkle.dll")
    if chosen == "arm64":
        return arch_specific
    if os.path.isfile(arch_specific):
        return arch_specific
    return os.path.join(base, "WinSparkle.dll")


def rust_release_dir(rust_dir=None, env=None, arch=build_config.DEFAULT_ARCH):
    """Release artifact directory for boring-core/rust, honoring CARGO_TARGET_DIR."""
    chosen = build_config.normalize_arch(arch)
    rust = rust_dir or os.path.join(CORE, "rust")
    env_map = os.environ if env is None else env
    target_dir = (env_map.get("CARGO_TARGET_DIR") or "").strip()
    if target_dir:
        if not os.path.isabs(target_dir):
            target_dir = os.path.join(rust, target_dir)
        base = target_dir
    else:
        base = os.path.join(rust, "target")
    if chosen == "arm64":
        return os.path.join(base, build_config.rust_target_for_arch(chosen), "release")
    return os.path.join(base, "release")


def build_rust(src, force=False, rust_dir=None, arch=build_config.DEFAULT_ARCH):
    """Build the Rust adblock library unless its inputs and outputs are unchanged.

    Returns True when cargo ran, False when skipped or no Cargo.toml exists.
    """
    chosen = build_config.normalize_arch(arch)
    rust = rust_dir or os.path.join(CORE, "rust")
    if not os.path.exists(os.path.join(rust, "Cargo.toml")):
        return False
    release_dir = rust_release_dir(rust, arch=chosen)
    stamp_path = os.path.join(release_dir, RUST_HASH_STAMP)
    expected_outputs = [
        os.path.join(release_dir, os.path.basename(rel)) for rel in RUST_ARTIFACTS
    ]
    digest = rust_inputs_hash(rust)
    if (
        not force
        and os.path.isfile(stamp_path)
        and all(os.path.isfile(p) for p in expected_outputs)
    ):
        with open(stamp_path, encoding="utf-8") as f:
            if f.read().strip() == digest:
                print("cargo build skipped (rust inputs unchanged)")
                return False
    cmd = ["cargo", "build", "--release"]
    if chosen == "arm64":
        cmd.extend(["--target", build_config.rust_target_for_arch(chosen)])
    r = subprocess.run(cmd, cwd=rust)
    if r.returncode != 0:
        sys.exit(1)
    os.makedirs(release_dir, exist_ok=True)
    with open(stamp_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(digest + "\n")
    return True


def stage_scam_list(src, out_dir=None):
    """Leaves a scam list in the tree's output folder if it has none.

    The lists beside chrome.exe are fetched by tools (get_filterlists.py,
    get_scamlist.py), never by the build, and stay there from one build
    to the next. A tree that never had a scam list shows the Protection
    page as unavailable, so it gets the development stand-in. A list that
    is already there, real or not, is left alone, except an older stand-in,
    which is replaced by the current one (an old one is under the floor the
    browser accepts).
    """
    if out_dir is None:
        out = os.path.join(src, "out", "Default")
    elif os.path.isabs(out_dir):
        out = out_dir
    else:
        out = os.path.join(src, out_dir)
    path = os.path.join(out, "boring", "scamlist.txt")
    if not os.path.isdir(out):
        return
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace", newline="") as f:
            current = f.read()
        if (
            not current.startswith(get_scamlist.DEV_HEADER)
            or current == get_scamlist.development_list()
        ):
            return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(get_scamlist.development_list())
    print("stage boring/scamlist.txt (stand-in, get_scamlist.py writes the real one)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=DEFAULT_SRC)
    ap.add_argument(
        "--out-dir",
        default=None,
        help="build output dir (relative to --src or absolute; defaults to BORING_OUT or out\\Default)",
    )
    ap.add_argument("--restore", action="store_true")
    ap.add_argument("--no-rust", action="store_true")
    ap.add_argument(
        "--force-rust",
        action="store_true",
        help="run cargo build --release even when boring-core/rust inputs are unchanged",
    )
    ap.add_argument(
        "--patch-set",
        help="subdirectory of patches/ holding rebased copies, e.g. 153",
    )
    ap.add_argument(
        "--arch",
        choices=build_config.SUPPORTED_ARCHES,
        default=build_config.DEFAULT_ARCH,
        help="target Windows architecture (default: x64)",
    )
    ap.add_argument(
        "--no-patches",
        action="store_true",
        help="copy our files into the tree but apply no patches and do "
        "no rebranding. For rebase_patch.py, which needs the overlay in "
        "place before it can tell where a patch really lands.",
    )
    args = ap.parse_args()
    arch = build_config.normalize_arch(args.arch)

    if args.patch_set and not os.path.isdir(
        os.path.join(CORE, "patches", args.patch_set)
    ):
        sys.exit(f"no such patch set: patches/{args.patch_set}")

    pristine = pristine_for(args.src)
    if pristine != PRISTINE:
        print("pristine store for this tree:", os.path.basename(pristine))

    if args.restore:
        restore(args.src, args.patch_set, pristine)
        return

    before_mtimes = snapshot_mtimes(
        args.src,
        collect_affected_relpaths(
            args.src, args.patch_set, include_patches=not args.no_patches
        ),
    )

    try:
        if not args.no_rust:
            build_rust(args.src, force=args.force_rust, arch=arch)
        boring_dst = os.path.join(args.src, "components", "boring")
        sync_tree(
            os.path.join(CORE, "components", "boring"),
            boring_dst,
            keep=GENERATED,
        )
        rust_out = rust_release_dir(arch=arch)
        for rel, source in GENERATED.items():
            if rel in RUST_GENERATED:
                source = os.path.join(rust_out, os.path.basename(rel))
            elif rel == WINSPARKLE_DLL_REL:
                source = winsparkle_dll_source(arch)
            if not os.path.exists(source):
                if rel in RUST_GENERATED:
                    continue
                sys.exit(
                    f"missing {source}; run tools/get_winsparkle.py --arch {arch} first"
                )
            d = os.path.join(boring_dst, rel)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            with open(source, "rb") as f:
                data = f.read()
            data += LICENCE_SUFFIX.get(rel, b"")
            current = None
            if os.path.exists(d):
                with open(d, "rb") as f:
                    current = f.read()
            if current != data:
                with open(d, "wb") as f:
                    f.write(data)
                label = "stage" if rel in RUST_GENERATED else "copy"
                print(label, os.path.basename(rel) if rel in RUST_GENERATED else rel)
        stage_scam_list(args.src, out_dir=resolve_out_dir(args.src, args.out_dir))
        overlay_chromium_src(args.src, pristine)
        if args.no_patches:
            print("stopped before the patches, as asked")
            return
        apply_patches(args.src, args.patch_set, pristine)
        rebrand(args.src)
    finally:
        restored = restore_unchanged_mtimes(args.src, before_mtimes)
        if restored:
            print(f"preserved mtimes on {restored} unchanged file(s)")
    print("done")


if __name__ == "__main__":
    main()
