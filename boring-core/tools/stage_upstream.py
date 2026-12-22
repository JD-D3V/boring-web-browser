#!/usr/bin/env python3
r"""Prepare a second ungoogled-chromium source tree, ready to rebase onto.

Chromium ships security fixes every few weeks, so the base this browser
is built on goes stale on its own. Rebuilding the base we already have
is not an update; the source has to move to the newer tag first.

This stages that newer source somewhere else, so the tree that currently
builds is never touched. It stops as soon as the source is prepared and
patched. It does not configure or compile anything, because the point of
a staging tree is to find out what our own patches do against the new
source before spending a day of machine time on it.

It runs the same steps ungoogled-chromium's own build.py runs, by
importing the same modules from the staging checkout, so there is no
second copy of that logic to drift.

Google publishes the source tarball for some patch releases and not
others, and the ones it skips are often the ones with the security fixes
in them. --source clone takes the source from git at the exact tag
instead, which is what ungoogled's own build.py does when it is not
given --tarball. It is slower and much bigger; it is also the only way
to build a tag whose tarball was never published.

Usage:
  python stage_upstream.py --tag 153.0.8010.52-1.1 --dir E:\ung-153
  python stage_upstream.py --tag ... --dir ... --source clone
  python stage_upstream.py --tag ... --dir ... --pgo --arch arm64
  python stage_upstream.py --tag ... --dir ... --pgo-profile E:\profiles\win64.profdata
  python stage_upstream.py --tag ... --dir ... --clone-only
"""

import argparse
import base64
import configparser
import contextlib
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

REPO = "https://github.com/ungoogled-software/ungoogled-chromium-windows"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
CACHE_HASH_ALGOS = ("md5", "sha1", "sha256", "sha512")
CACHE_HASH_CHUNK_BYTES = 262_144

SUPPORTED_ARCHES = ("x64", "arm64")
DEFAULT_ARCH = "x64"
PGO_TARGET_BY_ARCH = {
    "x64": "win64",
    "arm64": "win-arm64",
}
PGO_GS_URL_BASE = "chromium-optimization-profiles/pgo_profiles"
# LLVM indexed instrumentation profile magic (IndexedInstrProf::Magic):
# 0x8169666f72706cff little-endian ("\xfflprofi\x81") or big-endian.
PROFDATA_MAGIC_LE = b"\xfflprofi\x81"
PROFDATA_MAGIC_BE = b"\x81iforpl\xff"
PROFDATA_VALID_MAGICS = (PROFDATA_MAGIC_LE, PROFDATA_MAGIC_BE)
PROFRAW_MAGICS = (b"\xfflprofr\x81", b"\x81rforpl\xff")
PROFDATA_MIN_BYTES = 16
PGO_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.profdata$")
UNSAFE_PGO_PATH_CHARS_RE = re.compile(r'[\r\n\x00-\x1f&|;<>%"\'`$^!]')


class PgoProfileError(RuntimeError):
    """Raised when an official or local Chromium PGO profile cannot be used."""


def normalize_arch(arch: str | None) -> str:
    """Validate and normalize target Windows architecture (x64 or arm64)."""
    cleaned = (arch or DEFAULT_ARCH).strip().lower()
    if cleaned not in SUPPORTED_ARCHES:
        raise ValueError(
            f"unsupported arch {arch!r}; expected one of {', '.join(SUPPORTED_ARCHES)}"
        )
    return cleaned


def pgo_target_for_arch(arch: str | None = DEFAULT_ARCH) -> str:
    """Map target Windows arch to Chromium's update_pgo_profiles.py --target."""
    return PGO_TARGET_BY_ARCH[normalize_arch(arch)]


def validate_pgo_profile(path: Path | str) -> Path:
    """Validate a local LLVM indexed .profdata file and return its resolved Path.

    Rejects unsafe path characters, parent-directory traversal, non-.profdata
    extensions, missing/empty/truncated files, raw .profraw files, and corrupt
    headers.
    """
    raw = str(path).strip()
    if not raw:
        raise PgoProfileError("PGO profile path is empty")
    if UNSAFE_PGO_PATH_CHARS_RE.search(raw):
        raise PgoProfileError(
            f"PGO profile path contains unsafe characters for GN/shell use: {raw!r}"
        )
    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise PgoProfileError(
            f"PGO profile path must not contain '..' traversal segments: {raw!r}"
        )
    resolved = raw_path.resolve()
    if UNSAFE_PGO_PATH_CHARS_RE.search(str(resolved)):
        raise PgoProfileError(
            f"resolved PGO profile path contains unsafe characters: {str(resolved)!r}"
        )
    if resolved.suffix.lower() != ".profdata":
        raise PgoProfileError(
            f"PGO profile {resolved} must have a .profdata extension "
            "(LLVM indexed profile data)"
        )
    if not resolved.exists():
        raise PgoProfileError(
            f"PGO profile not found: {resolved}. "
            "Pass --pgo to fetch Chromium's version-matched profile, supply a valid "
            "--pgo-profile <path.profdata>, or omit --pgo for chrome_pgo_phase=0."
        )
    if not resolved.is_file():
        raise PgoProfileError(f"PGO profile path is not a regular file: {resolved}")
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise PgoProfileError(f"cannot stat PGO profile {resolved}: {exc}") from exc
    if size == 0:
        raise PgoProfileError(
            f"PGO profile {resolved} is empty (0 bytes); delete and re-fetch or "
            "provide a valid indexed .profdata file"
        )
    if size < PROFDATA_MIN_BYTES:
        raise PgoProfileError(
            f"PGO profile {resolved} is truncated ({size} bytes; expected at least "
            f"{PROFDATA_MIN_BYTES} bytes)"
        )
    try:
        with resolved.open("rb") as handle:
            header = handle.read(PROFDATA_MIN_BYTES)
    except OSError as exc:
        raise PgoProfileError(f"cannot read PGO profile {resolved}: {exc}") from exc
    magic = header[:8]
    if magic in PROFRAW_MAGICS:
        raise PgoProfileError(
            f"PGO profile {resolved} is a raw LLVM .profraw file, not an indexed "
            ".profdata file; merge it first with "
            "'llvm-profdata merge -output=profile.profdata <raw>'"
        )
    if magic not in PROFDATA_VALID_MAGICS:
        raise PgoProfileError(
            f"PGO profile {resolved} does not have a valid LLVM indexed .profdata "
            f"header (got magic 0x{magic.hex()}, expected 0x{PROFDATA_MAGIC_LE.hex()})"
        )
    endian = "<" if magic == PROFDATA_MAGIC_LE else ">"
    version_word = int.from_bytes(
        header[8:16], byteorder="little" if endian == "<" else "big"
    )
    if (version_word & 0xFFFFFFFF) == 0:
        raise PgoProfileError(
            f"PGO profile {resolved} has an invalid zero LLVM profile format version"
        )
    return resolved


def read_expected_pgo_profile_name(source_tree: Path, arch: str = DEFAULT_ARCH) -> str:
    """Read the version-matched .profdata filename from chrome/build/<target>.pgo.txt."""
    target = pgo_target_for_arch(arch)
    state_file = Path(source_tree) / "chrome" / "build" / f"{target}.pgo.txt"
    if not state_file.is_file():
        raise PgoProfileError(
            f"Chromium PGO pin file not found at {state_file}; verify the source "
            f"tree is unpacked or supply --pgo-profile <local.profdata>"
        )
    name = state_file.read_text(encoding="utf-8").strip()
    if not name or not _is_safe_cache_filename(name) or not PGO_FILENAME_RE.match(name):
        raise PgoProfileError(
            f"{state_file} contains an invalid PGO profile filename: {name!r}"
        )
    return name


def expected_pgo_profile_path(source_tree: Path, arch: str = DEFAULT_ARCH) -> Path:
    """Return chrome/build/pgo_profiles/<name> for the tree's pinned profile."""
    name = read_expected_pgo_profile_name(source_tree, arch=arch)
    return Path(source_tree) / "chrome" / "build" / "pgo_profiles" / name


def fetch_pgo_profile(
    source_tree: Path,
    arch: str = DEFAULT_ARCH,
    *,
    gs_url_base: str = PGO_GS_URL_BASE,
    runner=None,
) -> Path:
    """Fetch (if absent) and validate Chromium's official PGO profile for arch."""
    source_tree = Path(source_tree)
    target = pgo_target_for_arch(arch)
    profile_name = read_expected_pgo_profile_name(source_tree, arch=arch)
    profile_path = source_tree / "chrome" / "build" / "pgo_profiles" / profile_name

    if profile_path.exists():
        validated = validate_pgo_profile(profile_path)
        print(f"PGO profile ({target}) ready: {validated}", flush=True)
        return validated

    updater = source_tree / "tools" / "update_pgo_profiles.py"
    if not updater.is_file():
        raise PgoProfileError(
            f"Chromium PGO updater script not found at {updater}; "
            "supply --pgo-profile <local.profdata> or check the staged source tree"
        )

    cmd = [
        sys.executable,
        str(updater),
        f"--target={target}",
        "update",
        f"--gs-url-base={gs_url_base}",
    ]
    print("fetching PGO profile:", " ".join(cmd), flush=True)
    run_fn = runner or subprocess.run
    try:
        result = run_fn(
            cmd,
            cwd=source_tree,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise PgoProfileError(f"could not run {updater} for {target}: {exc}") from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        tail = detail[-500:] if detail else f"exit code {result.returncode}"
        direct_url = (
            f"https://storage.googleapis.com/{gs_url_base.strip('/')}/{profile_name}"
        )
        raise PgoProfileError(
            f"failed to fetch Chromium {target} PGO profile ({profile_name}) via "
            f"tools/update_pgo_profiles.py (rc={result.returncode}): {tail}. "
            f"Download {direct_url} manually and pass --pgo-profile <file.profdata>, "
            "or omit --pgo to keep chrome_pgo_phase=0."
        )

    validated = validate_pgo_profile(profile_path)
    print(f"PGO profile ({target}) fetched and verified: {validated}", flush=True)
    return validated


def resolve_pgo_profile(
    source_tree: Path,
    *,
    arch: str = DEFAULT_ARCH,
    pgo: bool = False,
    pgo_profile: Path | str | None = None,
    fetch: bool = True,
    runner=None,
) -> Path | None:
    """Resolve and validate the PGO profile for build/staging, or None if disabled."""
    if pgo_profile is not None:
        return validate_pgo_profile(pgo_profile)
    if not pgo:
        return None
    if fetch:
        return fetch_pgo_profile(source_tree, arch=arch, runner=runner)
    profile_path = expected_pgo_profile_path(source_tree, arch=arch)
    return validate_pgo_profile(profile_path)


def read_chromium_version(root: Path) -> str | None:
    """Read ungoogled-chromium/chromium_version.txt if present."""
    path = Path(root) / "ungoogled-chromium" / "chromium_version.txt"
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def _is_safe_cache_filename(name: str) -> bool:
    """Reject empty names, partial downloads, path separators, or traversal."""
    if not name or name.endswith(".partial"):
        return False
    if "/" in name or "\\" in name or name in (".", ".."):
        return False
    return Path(name).name == name


def parse_download_entries(
    ini_paths: list[Path] | tuple[Path, ...],
    chromium_version: str | None = None,
) -> list[dict]:
    """Read expected download filenames and hashes from downloads.ini files."""
    entries: list[dict] = []
    defaults = {"_chromium_version": chromium_version} if chromium_version else None
    for ini_path in ini_paths:
        ini_path = Path(ini_path)
        if not ini_path.is_file():
            continue
        parser = configparser.ConfigParser(defaults=defaults)
        parser.read(ini_path, encoding="utf-8")
        for section in parser.sections():
            try:
                filename = parser.get(section, "download_filename", fallback="").strip()
            except configparser.InterpolationError:
                continue
            if not _is_safe_cache_filename(filename):
                continue
            hashes: dict[str, str] = {}
            for algo in CACHE_HASH_ALGOS:
                try:
                    value = parser.get(section, algo, fallback="").strip().lower()
                except configparser.InterpolationError:
                    value = ""
                if value:
                    hashes[algo] = value
            hash_filename = None
            try:
                raw_hash_url = parser.get(section, "hash_url", fallback="").strip()
            except configparser.InterpolationError:
                raw_hash_url = ""
            if raw_hash_url:
                parts = raw_hash_url.split("|")
                if (
                    len(parts) == 3
                    and parts[0] == "chromium"
                    and _is_safe_cache_filename(parts[1])
                ):
                    hash_filename = parts[1]
            entries.append(
                {
                    "section": section,
                    "filename": filename,
                    "hashes": hashes,
                    "hash_filename": hash_filename,
                }
            )
    return entries


def _parse_chromium_hashes_file(path: Path) -> dict[str, str]:
    """Parse `<algo>  <hex>  <filename>` lines from a Chromium .hashes file."""
    hashes: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return hashes
    for line in lines:
        parts = line.lower().split("  ")
        if len(parts) < 2:
            continue
        algo, digest = parts[0].strip(), parts[1].strip()
        if algo in hashlib.algorithms_available and digest:
            hashes[algo] = digest
    return hashes


def _verify_file_hashes(path: Path, expected_hashes: dict[str, str]) -> bool:
    """Verify every expected hash digest of `path` in a single streaming pass."""
    hashers = {}
    for algo, expected in expected_hashes.items():
        try:
            hashers[algo] = (hashlib.new(algo), expected.lower())
        except ValueError:
            return False
    if not hashers:
        return True
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(CACHE_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                for hasher, _expected in hashers.values():
                    hasher.update(chunk)
    except OSError:
        return False
    return all(
        hasher.hexdigest().lower() == expected for hasher, expected in hashers.values()
    )


def _place_cached_file(
    src: Path,
    dst: Path,
    *,
    link_fn=os.link,
    copy_fn=shutil.copy2,
) -> str:
    """Hardlink `src` to `dst`, falling back to atomic copy or graceful skip."""
    try:
        link_fn(src, dst)
        return "linked"
    except FileExistsError:
        return "already_present"
    except (OSError, NotImplementedError):
        pass

    tmp = dst.with_name(dst.name + ".seed.tmp")
    try:
        copy_fn(src, tmp)
        os.replace(tmp, dst)
        return "copied"
    except OSError:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        return "skipped"


def seed_download_cache(
    seed_dir: Path | None,
    dest_cache: Path,
    ini_paths: list[Path] | tuple[Path, ...],
    *,
    chromium_version: str | None = None,
    link_fn=os.link,
    copy_fn=shutil.copy2,
) -> dict:
    """Seed `dest_cache` with matching verified archives from `seed_dir`.

    Hardlinks archives listed in `ini_paths` when they exist in `seed_dir` and
    match their declared hashes (falling back to atomic copy on cross-volume
    errors, or skipping gracefully if missing/corrupt/unwritable).
    """
    summary = {
        "linked": [],
        "copied": [],
        "already_present": [],
        "mismatch": [],
        "missing": [],
        "skipped": [],
        "bytes_reused": 0,
    }
    if seed_dir is None:
        return summary
    seed_path = Path(seed_dir)
    dest_path = Path(dest_cache)
    if not seed_path.is_dir():
        print(f"seed cache not found, skipping: {seed_path}")
        return summary
    if seed_path.resolve() == dest_path.resolve():
        return summary

    entries = parse_download_entries(ini_paths, chromium_version=chromium_version)
    if not entries:
        return summary

    dest_path.mkdir(parents=True, exist_ok=True)
    seen_files: set[str] = set()
    for entry in entries:
        filename = entry["filename"]
        if filename in seen_files:
            continue
        seen_files.add(filename)

        dst = dest_path / filename
        if dst.exists():
            summary["already_present"].append(filename)
            continue

        src = seed_path / filename
        if not src.is_file():
            summary["missing"].append(filename)
            continue

        expected_hashes = dict(entry["hashes"])
        hash_filename = entry["hash_filename"]
        companion_hash_src = (
            seed_path / hash_filename if hash_filename is not None else None
        )
        if not expected_hashes and companion_hash_src is not None:
            if not companion_hash_src.is_file():
                summary["mismatch"].append(filename)
                continue
            expected_hashes = _parse_chromium_hashes_file(companion_hash_src)
            if not expected_hashes:
                summary["mismatch"].append(filename)
                continue

        if expected_hashes:
            if not _verify_file_hashes(src, expected_hashes):
                summary["mismatch"].append(filename)
                continue
        else:
            try:
                if src.stat().st_size <= 0:
                    summary["mismatch"].append(filename)
                    continue
            except OSError:
                summary["skipped"].append(filename)
                continue

        outcome = _place_cached_file(src, dst, link_fn=link_fn, copy_fn=copy_fn)
        summary[outcome].append(filename)
        if outcome in ("linked", "copied"):
            with contextlib.suppress(OSError):
                summary["bytes_reused"] += src.stat().st_size
            if companion_hash_src is not None and hash_filename is not None:
                hash_dst = dest_path / hash_filename
                if not hash_dst.exists():
                    _place_cached_file(
                        companion_hash_src, hash_dst, link_fn=link_fn, copy_fn=copy_fn
                    )

    reused_gb = summary["bytes_reused"] / (1024**3)
    print(
        f"seeded download_cache from {seed_path}: "
        f"{len(summary['linked'])} linked, {len(summary['copied'])} copied, "
        f"{len(summary['missing'])} missing, {len(summary['mismatch'])} mismatch"
        f" ({reused_gb:.2f} GB reused)",
        flush=True,
    )
    return summary


def built_tree_at(path: Path) -> Path | None:
    """The folder, path or one of its parents, that holds a built browser.

    Staging is only ever for a new folder; one with a built chrome.exe is
    a tree someone builds from. No fixed path to keep up to date.
    """
    path = Path(path).resolve()
    for folder in (path, *path.parents):
        if (folder / "build" / "src" / "out" / "Default" / "chrome.exe").exists():
            return folder
    return None


def run(args, **kwargs):
    print("+", " ".join(str(a) for a in args), flush=True)
    result = subprocess.run(args, **kwargs)
    if result.returncode != 0:
        sys.exit(f"failed ({result.returncode}): {' '.join(str(a) for a in args)}")
    return result


def head_sha(repo: Path) -> str | None:
    """The commit a checkout is on, or None if git cannot say."""
    r = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    sha = r.stdout.strip()
    return sha if r.returncode == 0 and SHA_RE.match(sha) else None


def pick_tag_sha(ls_remote: str, tag: str) -> str | None:
    """The commit a tag names, from `git ls-remote` lines. An annotated tag
    lists its own object first and the commit it points at as tag^{}."""
    direct = peeled = None
    for line in ls_remote.splitlines():
        sha, _, ref = line.partition("\t")
        if not SHA_RE.match(sha):
            continue
        if ref == f"refs/tags/{tag}^{{}}":
            peeled = sha
        elif ref == f"refs/tags/{tag}":
            direct = sha
    return peeled or direct


def remote_tag_sha(tag: str) -> str | None:
    """The commit the tag points at on GitHub right now, or None if unreadable."""
    try:
        r = subprocess.run(
            ["git", "ls-remote", REPO, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return pick_tag_sha(r.stdout, tag) if r.returncode == 0 else None


def clone(tag: str, dest: Path, expect_sha: str | None = None) -> str | None:
    """Checks out the ungoogled-chromium-windows repo at one tag.

    Shallow, and with its submodule, because the only thing wanted here
    is that tag's patches and download list. Tags can be moved, so the
    commit it lands on is returned, and refused if it is not expect_sha.
    """
    if not (dest / "build.py").exists():
        _clone(tag, dest)
    else:
        print("already cloned:", dest)
    sha = head_sha(dest)
    if expect_sha and sha != expect_sha:
        sys.exit(
            f"refusing: {dest} is at commit {sha}, but tag {tag} was pinned at "
            f"{expect_sha} when this bump began. The tag was moved or the clone changed."
        )
    print("tag commit:", sha)
    return sha


def _clone(tag: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--branch",
            tag,
            "--recurse-submodules",
            "--shallow-submodules",
            REPO,
            str(dest),
        ]
    )


def assemble_rust_toolchain(source_tree: Path) -> None:
    """Build third_party/rust-toolchain out of the per-arch downloads.

    The download list unpacks Rust into rust-toolchain-x64, -x86 and
    -arm, each a full install tree. The build wants one merged
    rust-toolchain holding the host's bin and every arch's lib, and
    nothing creates it but this step. Missing it, the build gets a long
    way in and then stops on a missing bindgen.exe.

    Same rules as ungoogled's build.py: lib from all three, bin from the
    host architecture only.
    """
    dst = source_tree / "third_party" / "rust-toolchain"
    flag = dst / "INSTALLED_VERSION"
    if flag.exists():
        print("rust toolchain already assembled")
        return

    host_is_64bit = sys.maxsize > 2**32
    x64 = source_tree / "third_party" / "rust-toolchain-x64"
    sources = [
        x64,
        source_tree / "third_party" / "rust-toolchain-x86",
        source_tree / "third_party" / "rust-toolchain-arm",
    ]

    print("assembling the rust toolchain ...", flush=True)
    for src in sources:
        for part in ("bin", "lib"):
            if part == "bin" and host_is_64bit != (src == x64):
                continue
            target = dst / part
            target.mkdir(parents=True, exist_ok=True)
            for item in src.glob(f"*/{part}/*"):
                out = target / item.name
                if item.is_dir():
                    shutil.copytree(item, out, dirs_exist_ok=True)
                else:
                    shutil.copy2(item, out)

    with open(flag, "w") as f:
        subprocess.run(
            [str(x64 / "rustc" / "bin" / "rustc.exe"), "--version"],
            stdout=f,
            check=True,
        )
    print("rust toolchain at", dst)


def add_rustc_dev(source_tree: Path) -> None:
    """build.py's "Add rustc-dev" step, which Crubit needs.

    From 157 the download list carries rust-toolchain-x64-dev, the
    rustc_private crates, and build.py copies its lib folders into the
    merged toolchain. Missing them, Crubit stops on "can't find crate
    rustc_middle". Same copy as build.py; a marker keeps a rerun cheap.
    """
    dev = source_tree / "third_party" / "rust-toolchain-x64-dev"
    lib = source_tree / "third_party" / "rust-toolchain" / "lib"
    marker = lib.parent / ".boring-rustc-dev"
    if marker.exists() or not dev.is_dir():
        return
    for item in dev.glob("*/lib/*"):
        shutil.copytree(item, lib / item.name, dirs_exist_ok=True)
    marker.write_text("rustc-dev copied\n", encoding="utf-8")
    print("rustc-dev crates added to", lib)


def write_minibranch(source_tree: Path) -> None:
    """build/util/MINIBRANCH, which ninja wants and clone.py never writes.

    build.py runs the 'minibranch' DEPS hook by hand after a clone; a
    tree without the file stops on the first ninja step. Chromium removed
    --minibranch-out in 159.0.8154.112, so skip when lastchange.py does not
    support that option.
    """
    out = source_tree / "build" / "util" / "MINIBRANCH"
    lastchange = source_tree / "build" / "util" / "lastchange.py"
    if out.exists() or not lastchange.exists():
        return
    if "--minibranch-out" not in lastchange.read_text(
        encoding="utf-8", errors="replace"
    ):
        return
    run([sys.executable, str(lastchange), "--minibranch-out", str(out)])


HUNSPELL_REPO = (
    "https://chromium.googlesource.com/chromium/deps/hunspell_dictionaries.git"
)


def _hunspell_rev(deps_text: str) -> str:
    """Reads the git revision pinned for src/third_party/hunspell_dictionaries."""
    match = re.search(
        r"'src/third_party/hunspell_dictionaries'\s*:\s*[^,\n]+'@'\s*\+\s*'([0-9a-f]{40})'",
        deps_text,
    )
    if not match:
        raise RuntimeError("DEPS has no src/third_party/hunspell_dictionaries pin")
    return match.group(1)


def _hunspell_en_us_bdic(spellcheck_common_text: str) -> str:
    """Reads the en-US .bdic filename from spellcheck_common.cc."""
    match = re.search(r'\{"en-US",\s*"(-[^"]+)"\}', spellcheck_common_text)
    if not match:
        raise RuntimeError("spellcheck_common.cc has no en-US dictionary version")
    return f"en-US{match.group(1)}.bdic"


def fetch_hunspell_en_us(source_tree: Path) -> None:
    """Ensure en-US .bdic and README_en_US.txt exist in third_party/hunspell_dictionaries.

    Chromium's -lite.tar.xz tarball strips dictionary binaries and per-locale
    READMEs from third_party/hunspell_dictionaries/, leaving only COPYING/LICENSE.
    When absent, fetch the exact DEPS-pinned files from chromium.googlesource.com.
    """
    dst = source_tree / "third_party" / "hunspell_dictionaries"
    sc_path = (
        source_tree / "components" / "spellcheck" / "common" / "spellcheck_common.cc"
    )
    deps_path = source_tree / "DEPS"
    if not (sc_path.is_file() and deps_path.is_file()):
        return
    bdic = _hunspell_en_us_bdic(sc_path.read_text(encoding="utf-8"))
    needed = [name for name in ("README_en_US.txt", bdic) if not (dst / name).is_file()]
    if not needed:
        return
    rev = _hunspell_rev(deps_path.read_text(encoding="utf-8"))
    dst.mkdir(parents=True, exist_ok=True)
    for name in needed:
        url = f"{HUNSPELL_REPO}/+/{rev}/{name}?format=TEXT"
        print("fetching hunspell file:", url, flush=True)
        with urllib.request.urlopen(url, timeout=60) as response:
            data = base64.b64decode(response.read())
        (dst / name).write_bytes(data)
        print("wrote", dst / name, f"({len(data)} bytes)")


# clone.py writes the output folder into .gclient with str(path), which
# on Windows is E:\ung-154\build\src. gclient reads .gclient as
# Python, where "\u" starts a unicode escape, so the sync stops with a
# syntax error. Upstream bug; the same path with forward slashes is fine.
_GCLIENT_WRITE = ".write_text(GC_CONFIG.replace('UC_OUT', str(args.output)))"
_GCLIENT_WRITE_FIXED = (
    ".write_text(GC_CONFIG.replace('UC_OUT', args.output.as_posix()))"
)


def fix_gclient_path(clone_py: Path) -> None:
    """Makes clone.py write a forward slash path into .gclient."""
    text = clone_py.read_text(encoding="utf-8")
    if _GCLIENT_WRITE_FIXED in text:
        return
    if text.count(_GCLIENT_WRITE) != 1:
        raise RuntimeError(
            f"{clone_py}: the .gclient line changed upstream; check whether "
            "the backslash fix is still needed"
        )
    clone_py.write_text(
        text.replace(_GCLIENT_WRITE, _GCLIENT_WRITE_FIXED), encoding="utf-8"
    )
    print("clone.py: .gclient gets a forward slash path")


def fetch_source(root: Path, source: str, arch: str = DEFAULT_ARCH) -> None:
    """Puts Chromium's source under build/src, by whichever route."""
    pgo_target = pgo_target_for_arch(arch)
    source_tree = root / "build" / "src"
    # A git checkout has BUILD.gn long before its dependencies are synced,
    # so the clone route only counts as done once clone.py has finished.
    clone_done = root / "build" / ".boring-clone-done"
    if source == "clone" and clone_done.exists():
        print("source already cloned:", source_tree)
        return
    if source != "clone" and (source_tree / "BUILD.gn").exists():
        print("source already unpacked:", source_tree)
        return
    if source == "clone":
        # ungoogled's own clone path: a depth 2 git checkout at the tag
        # plus a gclient sync of the dependencies, then the same
        # generated files the tarball would have shipped with.
        print("cloning the chromium source (this is the long one) ...", flush=True)
        fix_gclient_path(root / "ungoogled-chromium" / "utils" / "clone.py")
        # Relative on purpose. gclient names each GCS dependency
        # "<path>:<object>" and splits on the first colon, so an absolute
        # E:/... path sends node_modules to <root>\E instead.
        run(
            [
                sys.executable,
                str(root / "ungoogled-chromium" / "utils" / "clone.py"),
                "-o",
                "build/src",
                "-p",
                pgo_target,
            ],
            cwd=root,
        )
        # clone.py is safe to run again over a partial checkout (it
        # fetches and resets), so only a finished run is marked done.
        clone_done.write_text("clone.py finished\n", encoding="utf-8")
        return
    raise RuntimeError("fetch_source: tarball route is handled by prepare()")


NODE_MODULES_DEP = "src/third_party/node/node_modules"


def _gcs_pin(deps_text: str, dep: str) -> dict:
    """Reads bucket, object, sha256 and file name of one GCS dep in DEPS."""
    start = deps_text.find(f"'{dep}': {{")
    if start < 0:
        raise RuntimeError(f"DEPS has no {dep} entry")
    end = deps_text.find("\n  '", start + 1)
    block = deps_text[start:end]
    pin = {}
    for key in ("bucket", "object_name", "sha256sum", "output_file"):
        match = re.search(rf"'{key}': '([^']+)'", block)
        if not match:
            raise RuntimeError(f"DEPS {dep}: no {key}")
        pin[key] = match.group(1)
    return pin


def fetch_node_modules(source_tree: Path) -> None:
    """Makes sure third_party/node/node_modules is there.

    WebUI cannot compile without it. Chromium gates it on non_git_source,
    which clone.py turns off, and ungoogled's gclient patch lets this one
    through anyway. If that ever fails (it did once, from an absolute
    output path), fetch the object DEPS pins, check its sha256 and unpack
    it where gclient would have, tarball included, since the clone
    pruning list removes that tarball.
    """
    pin = _gcs_pin((source_tree / "DEPS").read_text(encoding="utf-8"), NODE_MODULES_DEP)
    out = source_tree / NODE_MODULES_DEP.removeprefix("src/")
    tarball = out / pin["output_file"]
    if (out / ".package-lock.json").exists():
        print("node_modules already there")
        return

    url = f"https://storage.googleapis.com/{pin['bucket']}/{pin['object_name']}"
    print("fetching node_modules:", url, flush=True)
    out.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=300) as response:
        data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != pin["sha256sum"]:
        sys.exit(f"node_modules sha256 {digest}, DEPS pins {pin['sha256sum']}")
    tarball.write_bytes(data)
    with tarfile.open(tarball) as tar:
        tar.extractall(out, filter="data")
    if not (out / ".package-lock.json").exists():
        sys.exit(f"node_modules unpacked, but {out} has no .package-lock.json")
    print("node_modules at", out)


# Headers clone.py writes with lastchange.py. Their include guard is the
# path after the last "src/", so a Windows path with a drive letter and
# backslashes gives "E:_UNG-154_..." instead: the preprocessor reads that
# as a guard named E, the first header defines it and every later one is
# skipped, and the build fails on SKIA_COMMIT_HASH hours in.
GENERATED_HEADERS = (
    "gpu/webgpu/dawn_commit_hash.h",
    "gpu/config/gpu_lists_version.h",
    "skia/ext/skia_commit_hash.h",
)


def fix_header_guards(source_tree: Path) -> None:
    """Gives the generated headers the guard the tarball ships with."""
    for relative in GENERATED_HEADERS:
        header = source_tree / relative
        text = header.read_text(encoding="utf-8")
        match = re.search(r"^#ifndef (\S+)$", text, re.MULTILINE)
        if not match:
            sys.exit(f"{header}: no include guard")
        guard = match.group(1)
        if re.fullmatch(r"[A-Za-z_]\w*", guard):
            continue
        wanted = re.sub(r"[/.]", "_", relative.upper()) + "_"
        header.write_text(text.replace(guard, wanted), encoding="utf-8")
        print(f"{relative}: include guard {wanted}")


def prepare(
    dest: Path,
    disable_ssl_verification: bool,
    source: str = "tarball",
    seed_cache: Path | None = None,
    *,
    arch: str = DEFAULT_ARCH,
    pgo: bool = False,
    pgo_profile: Path | None = None,
) -> None:
    """Downloads, prunes and patches the source, then stops.

    Mirrors the source preparation half of ungoogled's build.py. The
    compile half is deliberately left out.
    """
    arch = normalize_arch(arch)
    if pgo_profile is not None:
        validate_pgo_profile(pgo_profile)
    root = dest.resolve()
    utils = root / "ungoogled-chromium" / "utils"
    if not utils.is_dir():
        sys.exit(f"no ungoogled-chromium submodule under {root}")

    sys.path.insert(0, str(utils))
    import domain_substitution  # noqa: E402
    import downloads  # noqa: E402
    import patches  # noqa: E402
    import prune_binaries  # noqa: E402
    from _common import ENCODING, USE_REGISTRY, ExtractorEnum  # noqa: E402

    sys.path.pop(0)

    source_tree = root / "build" / "src"
    cache = root / "build" / "download_cache"
    source_tree.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)

    if seed_cache is not None:
        ini_paths = [root / "downloads.ini"]
        if source != "clone":
            ini_paths.append(root / "ungoogled-chromium" / "downloads.ini")
        seed_download_cache(
            seed_cache,
            cache,
            ini_paths,
            chromium_version=read_chromium_version(root),
        )

    extractors = {
        ExtractorEnum.SEVENZIP: USE_REGISTRY,
        ExtractorEnum.WINRAR: USE_REGISTRY,
    }

    if source == "clone":
        fetch_source(root, source, arch=arch)
        fetch_node_modules(source_tree)
        fix_header_guards(source_tree)
    elif (source_tree / "BUILD.gn").exists():
        print("source already unpacked:", source_tree)
    else:
        print("downloading the chromium tarball ...", flush=True)
        info = downloads.DownloadInfo([root / "ungoogled-chromium" / "downloads.ini"])
        downloads.retrieve_downloads(info, cache, None, True, disable_ssl_verification)
        downloads.check_downloads(info, cache, None)
        print("unpacking ...", flush=True)
        downloads.unpack_downloads(info, cache, None, source_tree, extractors)

    print("downloading the windows extras ...", flush=True)
    win_info = downloads.DownloadInfo([root / "downloads.ini"])
    downloads.retrieve_downloads(win_info, cache, None, True, disable_ssl_verification)
    downloads.check_downloads(win_info, cache, None)

    # Pruning and patching cannot run twice over the same files, so a rerun
    # after a failure resumes from markers instead of starting over.
    prune_started = root / "build" / ".boring-prune-started"
    pruned = root / "build" / ".boring-pruned"
    patched = root / "build" / ".boring-patched"
    if patched.exists():
        print("already pruned, patched and substituted:", source_tree)
        assemble_rust_toolchain(source_tree)
        add_rustc_dev(source_tree)
        write_minibranch(source_tree)
        fetch_hunspell_en_us(source_tree)
        if pgo or pgo_profile is not None:
            resolve_pgo_profile(
                source_tree,
                arch=arch,
                pgo=pgo,
                pgo_profile=pgo_profile,
                fetch=True,
            )
        return

    if pruned.exists():
        print("already pruned")
    else:
        print("pruning binaries ...", flush=True)
        # A clone carries files the tarball never had, so ungoogled keeps a
        # longer pruning list in the windows repo for exactly this route.
        # build.py picks between them the same way.
        pruning_list = (
            root / "pruning.list"
            if source == "clone"
            else root / "ungoogled-chromium" / "pruning.list"
        )
        resumed = prune_started.exists()
        prune_started.write_text("pruning started\n", encoding="utf-8")
        unremovable = prune_binaries.prune_files(
            source_tree, pruning_list.read_text(encoding=ENCODING).splitlines()
        )
        if unremovable and not resumed:
            sys.exit(f"could not prune: {unremovable}")
        if unremovable:
            # Deleted by the earlier, interrupted run.
            print(f"{len(unremovable)} listed files were already gone")
        pruned.write_text("pruned\n", encoding="utf-8")

    for relative in (
        Path("third_party/microsoft_dxheaders/src"),
        Path("third_party/devtools-frontend/src/third_party/esbuild"),
    ):
        path = source_tree / relative
        if path.exists():
            shutil.rmtree(path)
            path.mkdir()

    print("unpacking the windows extras ...", flush=True)
    downloads.unpack_downloads(win_info, cache, None, source_tree, extractors)

    patch_bin = source_tree / "third_party/git/usr/bin/patch.exe"
    print("applying the ungoogled patches ...", flush=True)
    patches.apply_patches(
        patches.generate_patches_from_series(
            root / "ungoogled-chromium" / "patches", resolve=True
        ),
        source_tree,
        patch_bin_path=patch_bin,
    )
    print("applying the windows patches ...", flush=True)
    patches.apply_patches(
        patches.generate_patches_from_series(root / "patches", resolve=True),
        source_tree,
        patch_bin_path=patch_bin,
    )

    print("substituting domains ...", flush=True)
    domain_substitution.apply_substitution(
        root / "ungoogled-chromium" / "domain_regex.list",
        root / "domain_substitution.list",
        source_tree,
        None,
    )
    patched.write_text("patched and substituted\n", encoding="utf-8")

    assemble_rust_toolchain(source_tree)
    add_rustc_dev(source_tree)
    write_minibranch(source_tree)
    fetch_hunspell_en_us(source_tree)
    if pgo or pgo_profile is not None:
        resolve_pgo_profile(
            source_tree,
            arch=arch,
            pgo=pgo,
            pgo_profile=pgo_profile,
            fetch=True,
        )

    version = (source_tree / "chrome" / "VERSION").read_text(encoding=ENCODING)
    print("\nstaged source is ready at", source_tree)
    print(version.strip().replace("\n", " "))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True, help="ungoogled-chromium-windows tag")
    ap.add_argument("--dir", required=True, help="where to stage it: a new folder")
    ap.add_argument("--clone-only", action="store_true")
    ap.add_argument(
        "--expect-sha", help="refuse unless the tag's checkout is on this commit"
    )
    ap.add_argument(
        "--source",
        choices=("tarball", "clone"),
        default="tarball",
        help="where Chromium's source comes from. Use clone when Google "
        "never published the tarball for the tag.",
    )
    ap.add_argument("--disable-ssl-verification", action="store_true")
    ap.add_argument(
        "--seed-cache",
        default=None,
        help="previous tree's build/download_cache to hardlink matching toolchain archives from",
    )
    ap.add_argument(
        "--arch",
        choices=SUPPORTED_ARCHES,
        default=DEFAULT_ARCH,
        help="target Windows architecture (default: x64)",
    )
    ap.add_argument(
        "--pgo",
        action="store_true",
        help="fetch and validate the version-matched official Chromium PGO profile",
    )
    ap.add_argument(
        "--pgo-profile",
        type=Path,
        default=None,
        metavar="FILE",
        help="validate a local LLVM indexed .profdata profile instead of fetching from GCS",
    )
    args = ap.parse_args()

    dest = Path(args.dir).resolve()
    built = built_tree_at(dest)
    if built:
        sys.exit(f"refusing to stage inside {built}: it holds a built browser")

    if args.pgo_profile is not None:
        try:
            validate_pgo_profile(args.pgo_profile)
        except PgoProfileError as exc:
            sys.exit(f"stage_upstream: {exc}")

    os.environ.setdefault("TMP", r"E:\tmp")
    os.environ.setdefault("TEMP", r"E:\tmp")
    Path(os.environ["TMP"]).mkdir(parents=True, exist_ok=True)

    clone(args.tag, dest, args.expect_sha)
    if args.clone_only:
        return
    seed_cache = Path(args.seed_cache) if args.seed_cache else None
    prepare_kwargs: dict = {"seed_cache": seed_cache}
    if args.arch != DEFAULT_ARCH or args.pgo or args.pgo_profile is not None:
        prepare_kwargs["arch"] = args.arch
        prepare_kwargs["pgo"] = bool(args.pgo or args.pgo_profile is not None)
        prepare_kwargs["pgo_profile"] = args.pgo_profile
    try:
        prepare(dest, args.disable_ssl_verification, args.source, **prepare_kwargs)
    except PgoProfileError as exc:
        sys.exit(f"stage_upstream: {exc}")


if __name__ == "__main__":
    main()
