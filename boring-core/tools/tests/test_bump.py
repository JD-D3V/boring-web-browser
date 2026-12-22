"""bump.py's pure logic: patch sorting, state and resume, disk check,
args.gn from a build.py, build step detection, compile log reading.

Offline; nothing here touches a Chromium tree. Run with pytest.
"""

import os
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bump  # noqa: E402
import rebase_patch  # noqa: E402

# ------------------------------------------------------------ sorting

ORIGINAL = "one\ntwo\nthree\n"
PATCH = """diff --git a/f.txt b/f.txt
--- a/f.txt
+++ b/f.txt
@@ -1,3 +1,3 @@
 one
-two
+TWO
 three
"""
GONE = PATCH.replace("f.txt", "gone.txt")


@pytest.fixture
def tree(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "f.txt").write_text(ORIGINAL, encoding="utf-8", newline="\n")
    patches = tmp_path / "patches"
    (patches / "160").mkdir(parents=True)
    for name in ("applies", "refresh", "cannot", "drift"):
        (patches / f"{name}.patch").write_text(PATCH, encoding="utf-8", newline="\n")
    (patches / "gone.patch").write_text(GONE, encoding="utf-8", newline="\n")
    monkeypatch.setattr(rebase_patch, "PATCHES", str(patches))
    monkeypatch.setattr(rebase_patch, "CORE", str(tmp_path))
    return src, patches


def fake_git(placed):
    """git apply that answers per patch name: placed[name] is what -C1 writes."""

    def git_apply(src, patch, extra):
        name = os.path.basename(patch)
        stem = name[: -len(".patch")]
        ok = types.SimpleNamespace(returncode=0, stderr="")
        bad = types.SimpleNamespace(returncode=1, stderr="error: patch failed: f.txt:1")
        if "--reverse" in extra:
            return bad
        if extra == []:
            # The rebased copy written into patches/160 applies strictly.
            in_set = os.path.basename(os.path.dirname(patch)) == "160"
            return ok if stem == "applies" or in_set else bad
        if extra == ["-C1"]:
            if stem not in placed:
                return bad
            Path(src, "f.txt").write_text(placed[stem], encoding="utf-8", newline="\n")
            return ok
        return bad

    return git_apply


def test_sort_buckets_from_fake_git_results(tree, monkeypatch):
    src, patches = tree
    monkeypatch.setattr(
        rebase_patch,
        "git_apply",
        fake_git(
            {"refresh": "one\nTWO\nthree\n", "drift": "one\nTWO and more\nthree\n"}
        ),
    )

    def read(name):
        return Path(rebase_patch.patch_path(name, "160")).read_text(encoding="utf-8")

    def one(name):
        (src / "f.txt").write_text(ORIGINAL, encoding="utf-8", newline="\n")
        return rebase_patch.rebase_one(str(src), name, "160", False)

    names = [
        "applies.patch",
        "refresh.patch",
        "cannot.patch",
        "drift.patch",
        "gone.patch",
    ]
    rows = {r["patch"]: r for r in bump.sort_series(names, one, read)}

    assert rows["applies.patch"]["bucket"] == "applies"
    assert rows["refresh.patch"]["bucket"] == "refreshed", rows["refresh.patch"]
    assert (patches / "160" / "refresh.patch").exists()
    assert rows["cannot.patch"]["bucket"] == "conflict"
    assert rows["cannot.patch"]["state"] == "CANNOT PLACE"
    assert rows["drift.patch"]["bucket"] == "conflict"
    assert "changed lines differ" in rows["drift.patch"]["detail"]
    assert rows["gone.patch"]["bucket"] == "conflict"
    assert rows["gone.patch"]["state"] == "file gone"


def test_sort_treats_a_crash_and_unknown_states_as_conflicts():
    def one(name):
        if name == "boom":
            raise UnicodeDecodeError("utf-8", b"", 0, 1, "bad")
        return {"a": ("already in the tree", ""), "b": ("no change", "no-op")}[name]

    rows = bump.sort_series(["a", "b", "boom"], one, lambda n: PATCH)
    assert [r["bucket"] for r in rows] == ["applies", "conflict", "conflict"]
    assert rows[2]["state"] == "ERROR"


def test_changed_lines_ignore_context_and_headers():
    moved = PATCH.replace("@@ -1,3 +1,3 @@", "@@ -40,3 +40,3 @@").replace(
        " one", " uno"
    )
    assert bump.changed_lines(moved) == bump.changed_lines(PATCH) == ["+TWO", "-two"]


def test_a_port_that_creates_a_file_applies(tmp_path):
    (tmp_path / "old.ts").write_text("", encoding="utf-8")
    (tmp_path / "new.ts").write_text("a\nb\n", encoding="utf-8", newline="\n")
    rel = "page/new.ts"
    text = rebase_patch.unified(
        str(tmp_path / "old.ts"), str(tmp_path / "new.ts"), rel, True
    )
    src = tmp_path / "src"
    src.mkdir()
    port = tmp_path / "port.patch"
    port.write_text(text, encoding="utf-8", newline="\n")
    r = rebase_patch.git_apply(str(src), str(port), [])
    assert r.returncode == 0, r.stderr
    assert (src / rel).read_text(encoding="utf-8") == "a\nb\n"


def test_patch_files_tells_created_from_changed():
    created = "--- /dev/null\n+++ b/new.cc\n@@ -0,0 +1 @@\n+x\n"
    assert bump.patch_files(PATCH + created) == (["f.txt"], ["new.cc"])


# -------------------------------------------------------- state, resume


def test_state_resumes_at_the_first_stage_not_done(tmp_path):
    state = bump.new_state(
        "160.0.8200.10-1.1", tmp_path, tmp_path / "old", "r4/x", "tarball"
    )
    assert state["major"] == 160
    assert bump.next_stage(state) == "stage"
    for name in ("stage", "patchset", "pristine"):
        bump.mark(state, name, "done", "ok")
    bump.mark(state, "sort", "needs-human", "2 conflicts")
    path = tmp_path / "state.json"
    bump.save_state(path, state)
    again = bump.load_state(path)
    assert bump.next_stage(again) == "sort"
    assert again["stages"]["stage"]["note"] == "ok"


def test_redo_reruns_the_stage_and_everything_after(tmp_path):
    state = bump.new_state(
        "160.0.8200.10-1.1", tmp_path, tmp_path / "old", "b", "clone"
    )
    for name in bump.NAMES:
        bump.mark(state, name, "done")
    assert bump.next_stage(state) is None
    bump.redo(state, "gn")
    assert bump.next_stage(state) == "gn"
    assert state["stages"]["layer"]["status"] == "done"
    assert all(state["stages"][n]["status"] == "pending" for n in ("compile", "record"))


def test_no_state_file_means_a_new_bump(tmp_path):
    assert bump.load_state(tmp_path / "missing.json") is None


# ---------------------------------------------------------------- disk


def test_disk_need_shrinks_as_stages_finish(tmp_path):
    total = sum(gb for _, gb, _ in bump.STAGES)
    assert bump.disk_need_gb(None) == total
    state = bump.new_state("160.0.8200.10-1.1", tmp_path, tmp_path, "b", "tarball")
    bump.mark(state, "stage", "done")
    assert bump.disk_need_gb(state) == total - 45


def test_check_disk_compares_free_space(tmp_path):
    def usage(free_gb):
        return lambda _p: types.SimpleNamespace(free=free_gb * 2**30)

    ok, msg = bump.check_disk(tmp_path / "not" / "yet", 80, usage(120))
    assert ok and "120 GB free" in msg
    ok, _ = bump.check_disk(tmp_path, 80, usage(30))
    assert not ok


# ------------------------------------------------------------- args.gn

BUILD_PY = """
import importlib.util
import sys
from pathlib import Path

def main():
    if not args.ci or not (source_tree / 'out/Default').exists():
        # Output args.gn
        (source_tree / 'out/Default').mkdir(parents=True)
        gn_flags = (_ROOT_DIR / 'ungoogled-chromium' / 'flags.gn').read_text(encoding=ENCODING)
        gn_flags += '\\n'
        windows_flags = (_ROOT_DIR / 'flags.windows.gn').read_text(encoding=ENCODING)
        if args.x86:
            windows_flags = windows_flags.replace('x64', 'x86')
            windows_flags += '\\nv8_enable_drumbrake=false\\n'
        elif args.arm:
            windows_flags = windows_flags.replace('x64', 'arm64')
        if args.tarball:
            windows_flags += '\\nchrome_pgo_phase=0\\n'
        clang_spec = importlib.util.find_spec('clang')
        if clang_spec is None or not clang_spec.submodule_search_locations:
            get_logger().error('Python clang bindings not found. Install them with: pip install clang')
            sys.exit(1)
        libclang_so = source_tree / 'third_party' / 'llvm-build' / 'Release+Asserts' / 'bin' / 'libclang.dll'
        libclang_bindings_dir = Path(list(clang_spec.submodule_search_locations)[0]).parent
        windows_flags += f'\\nv8_metagen_libclang_so="{libclang_so.resolve().as_posix()}"\\n'
        windows_flags += f'v8_metagen_libclang_bindings_dir="{libclang_bindings_dir.resolve().as_posix()}"\\n'
        gn_flags += windows_flags
        (source_tree / 'out/Default/args.gn').write_text(gn_flags, encoding=ENCODING)

    if not args.ci or not os.path.exists('out\\\\Default\\\\gn.exe'):
        _run_build_process(
            sys.executable, 'tools\\\\gn\\\\bootstrap\\\\bootstrap.py', '-o', 'out\\\\Default\\\\gn.exe',
            '--skip-generate-buildfiles')
        _run_build_process('out\\\\Default\\\\gn.exe', 'gen', 'out\\\\Default', '--fail-on-unused-args')
    _run_build_process(sys.executable, 'tools\\\\rust\\\\build_bindgen.py', '--skip-test')
    _run_build_process(*ninja_commandline)
"""


@pytest.fixture
def ung(tmp_path):
    (tmp_path / "ungoogled-chromium").mkdir()
    (tmp_path / "ungoogled-chromium" / "flags.gn").write_text(
        "is_official_build=true\n"
    )
    (tmp_path / "flags.windows.gn").write_text('target_cpu="x64"\n')
    site = tmp_path / "site" / "clang"
    spec = types.SimpleNamespace(submodule_search_locations=[str(site)])
    return tmp_path, (lambda name: spec if name == "clang" else None)


def test_args_gn_is_what_build_py_writes(ung):
    root, find_spec = ung
    out = bump.args_gn_from_build_py(BUILD_PY, root, False, find_spec)
    lib = (
        root / "build/src/third_party/llvm-build/Release+Asserts/bin/libclang.dll"
    ).resolve()
    assert out == (
        "is_official_build=true\n\n"
        'target_cpu="x64"\n\n'
        f'v8_metagen_libclang_so="{lib.as_posix()}"\n'
        f'v8_metagen_libclang_bindings_dir="{(root / "site").resolve().as_posix()}"\n'
    )
    assert "chrome_pgo_phase=0" in bump.args_gn_from_build_py(
        BUILD_PY, root, True, find_spec
    )


def test_args_gn_stops_where_build_py_would_exit(ung):
    root, _ = ung
    with pytest.raises(bump.NeedsHuman, match="pip install clang"):
        bump.args_gn_from_build_py(BUILD_PY, root, False, lambda _n: None)


def test_args_gn_stops_on_a_line_it_does_not_know(ung):
    root, find_spec = ung
    changed = BUILD_PY.replace(
        "gn_flags += windows_flags", "gn_flags += windows_flags + os.environ['EXTRA']"
    )
    with pytest.raises(bump.NeedsHuman, match="new to bump.py"):
        bump.args_gn_from_build_py(changed, root, False, find_spec)


def test_args_gn_refuses_to_read_outside_the_tree(ung, tmp_path_factory):
    root, find_spec = ung
    other = tmp_path_factory.mktemp("elsewhere") / "flags.gn"
    other.write_text("x=1\n")
    changed = BUILD_PY.replace(
        "(_ROOT_DIR / 'ungoogled-chromium' / 'flags.gn')", f"Path({str(other)!r})"
    )
    with pytest.raises(bump.NeedsHuman, match="outside"):
        bump.args_gn_from_build_py(changed, root, False, find_spec)


def with_line(line):
    """BUILD_PY with one more statement in the args.gn block."""
    marker = "        clang_spec = importlib.util.find_spec('clang')\n"
    assert marker in BUILD_PY
    return BUILD_PY.replace(marker, f"        {line}\n" + marker)


@pytest.mark.parametrize(
    "line",
    [
        "(_ROOT_DIR / 'victim.txt').replace(Path(str(_ROOT_DIR / 'moved.txt')))",
        "(_ROOT_DIR / 'victim.txt').rename(_ROOT_DIR / 'moved.txt')",
        "(_ROOT_DIR / 'victim.txt').unlink()",
        "(_ROOT_DIR / 'victim.txt').write_text('x')",
        "(_ROOT_DIR / 'victim.txt').write_bytes(b'x')",
        "(_ROOT_DIR / 'new.txt').touch()",
        "(_ROOT_DIR / 'victim.txt').chmod(0)",
        "(_ROOT_DIR / 'victim.txt').symlink_to(_ROOT_DIR / 'moved.txt')",
        "(_ROOT_DIR / 'newdir').rmdir()",
        "x = (_ROOT_DIR / 'newdir').mkdir()",
        "x = (_ROOT_DIR / 'victim.txt').open('w')",
        "x = open(str(_ROOT_DIR / 'moved.txt'), 'w')",
        "Path.replace(_ROOT_DIR / 'victim.txt', _ROOT_DIR / 'moved.txt')",
    ],
)
def test_args_gn_never_writes_or_moves_a_file(ung, line):
    root, find_spec = ung
    (root / "victim.txt").write_text("keep", encoding="utf-8")
    before = sorted(p.name for p in root.iterdir())
    with pytest.raises(bump.NeedsHuman, match="build.py line"):
        bump.args_gn_from_build_py(with_line(line), root, False, find_spec)
    assert sorted(p.name for p in root.iterdir()) == before
    assert (root / "victim.txt").read_text(encoding="utf-8") == "keep"


def test_args_gn_names_the_write_in_its_stop(ung):
    root, find_spec = ung
    line = "(_ROOT_DIR / 'victim.txt').replace(_ROOT_DIR / 'moved.txt')"
    with pytest.raises(bump.NeedsHuman, match=r"writes, moves or runs.*replace"):
        bump.args_gn_from_build_py(with_line(line), root, False, find_spec)


def test_args_gn_still_allows_replace_on_a_string(ung):
    root, find_spec = ung
    line = "gn_flags = gn_flags.replace('official', 'official')"
    out = bump.args_gn_from_build_py(with_line(line), root, False, find_spec)
    assert out.startswith("is_official_build=true\n")


def test_args_gn_mkdir_statement_creates_nothing(ung):
    root, find_spec = ung
    out = bump.args_gn_from_build_py(BUILD_PY, root, False, find_spec)
    assert out
    assert not (root / "build").exists()  # build.py's own mkdir line was skipped


def test_args_gn_write_text_to_another_file_is_not_args_gn(ung):
    root, find_spec = ung
    other = "(_ROOT_DIR / 'other.txt').write_text(gn_flags, encoding=ENCODING)"
    with pytest.raises(bump.NeedsHuman, match="build.py line"):
        bump.args_gn_from_build_py(with_line(other), root, False, find_spec)
    assert not (root / "other.txt").exists()


@pytest.mark.parametrize(
    "name", ["smoke_all.x", "antigravity.x", "clang.cindex", "os", "", "..", "clang "]
)
def test_args_gn_looks_up_only_plain_allowed_modules(ung, name):
    root, _ = ung
    asked = []

    def spy(n):
        asked.append(n)
        return types.SimpleNamespace(
            submodule_search_locations=[str(root / "site" / "clang")]
        )

    changed = BUILD_PY.replace("find_spec('clang')", f"find_spec({name!r})")
    with pytest.raises(bump.NeedsHuman, match="looks up module"):
        bump.args_gn_from_build_py(changed, root, False, spy)
    assert asked == []


def test_args_gn_has_no_way_to_reach_dunders(ung):
    root, find_spec = ung
    with pytest.raises(bump.NeedsHuman, match="build.py line"):
        bump.args_gn_from_build_py(
            with_line("x = args.__class__"), root, False, find_spec
        )


PREV_ARGS = (
    "chrome_pgo_phase=2\nis_official_build=true\nchrome_pgo_phase=0\n"
    'v8_metagen_libclang_so="E:/ung-157/x/libclang.dll"\n'
)


def test_args_diff_ignores_only_the_machine_paths():
    new = (
        "is_official_build=true\nchrome_pgo_phase=0\n"
        'v8_metagen_libclang_so="E:/ung-160/y/libclang.dll"\n'
        'v8_metagen_libclang_bindings_dir="C:/site"\n'
    )
    assert bump.args_gn_diff(PREV_ARGS, new) == []
    flipped = new.replace("is_official_build=true", "is_official_build=false")
    flipped += "dcheck_always_on=true\n"
    assert bump.args_gn_diff(PREV_ARGS, flipped) == [
        "ADDED   dcheck_always_on=true",
        "CHANGED is_official_build: true -> false",
    ]
    removed = "chrome_pgo_phase=0\n"
    assert bump.args_gn_diff(PREV_ARGS, removed) == ["REMOVED is_official_build=true"]


@pytest.fixture
def args_bump(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    root, prev = tmp_path / "ung-160", tmp_path / "ung-157"
    (root / "build" / "src").mkdir(parents=True)
    (root / "boring-bump").mkdir()
    (root / "build.py").write_text(BUILD_PY, encoding="utf-8")
    (prev / "build" / "src" / "out" / "Default").mkdir(parents=True)
    state = {"major": 160, "prev": str(prev), "source": "tarball"}
    ns = types.SimpleNamespace(accept_args=False)
    monkeypatch.setattr(
        bump, "args_gn_from_build_py", lambda *a, **k: "is_official_build=false\n"
    )
    return bump.Bump(root, state, ns), prev, root, ns


NEW_FILE_PATCH = """diff --git a/ours/new.ts b/ours/new.ts
new file mode 100644
--- /dev/null
+++ b/ours/new.ts
@@ -0,0 +1 @@
+ours
"""


@pytest.fixture
def pristine_bump(args_bump, tmp_path, monkeypatch):
    import apply

    b, _prev, root, _ns = args_bump
    patch = tmp_path / "new.patch"
    patch.write_text(
        NEW_FILE_PATCH + PATCH.replace("f.txt", "theirs.cc"), encoding="utf-8"
    )
    store = tmp_path / "store"
    store.mkdir()
    monkeypatch.setattr(b, "patches", lambda: [("new.patch", patch)])
    monkeypatch.setattr(b, "store", lambda: store)
    monkeypatch.setattr(b, "call", lambda *a, **k: 0)
    monkeypatch.setattr(apply, "seed_pristine", lambda *a, **k: [])
    return b, root / "build" / "src", store


def test_pristine_keeps_created_files_when_redone_after_sort(pristine_bump):
    # After sort the series is in, so the files our patches create exist.
    # A --redo pristine must still list them, or sort's rewind leaves them
    # and the new-file patch cannot go on again.
    b, src, _store = pristine_bump
    (src / "ours").mkdir()
    (src / "ours" / "new.ts").write_text("ours\n", encoding="utf-8")
    b.do_pristine()
    assert b.state["ours_new"] == ["ours/new.ts"]


def test_pristine_never_lists_a_created_path_chromium_has(pristine_bump):
    # A store copy means the file is Chromium's own; rewind must not delete it.
    b, _src, store = pristine_bump
    (store / "ours").mkdir()
    (store / "ours" / "new.ts").write_text("chromium\n", encoding="utf-8")
    b.do_pristine()
    assert b.state["ours_new"] == []


def test_do_args_stops_for_a_changed_key_and_writes_nothing(args_bump, capsys):
    b, prev, root, _ns = args_bump
    (prev / "build/src/out/Default/args.gn").write_text(PREV_ARGS, encoding="utf-8")
    with pytest.raises(bump.NeedsHuman, match="--accept-args"):
        b.do_args()
    assert "CHANGED is_official_build: true -> false" in capsys.readouterr().out
    assert not (root / "build/src/out/Default/args.gn").exists()
    assert (
        "CHANGED is_official_build" in (root / "boring-bump/args-diff.txt").read_text()
    )


def test_do_args_goes_on_when_accepted_or_unchanged(args_bump):
    b, prev, root, ns = args_bump
    (prev / "build/src/out/Default/args.gn").write_text(PREV_ARGS, encoding="utf-8")
    ns.accept_args = True
    b.do_args()
    written = (root / "build/src/out/Default/args.gn").read_text(encoding="utf-8")
    assert written == bump.append_bloat_trim_args("is_official_build=false\n")
    vals = bump.args_gn_values(written)
    for flag in bump.BLOAT_TRIM_ARGS:
        key, _, expected = flag.partition("=")
        assert vals[key] == expected
    ns.accept_args = False
    (prev / "build/src/out/Default/args.gn").write_text(written, encoding="utf-8")
    b.do_args()  # nothing differs


def test_do_args_stops_when_there_is_no_previous_args_to_compare(args_bump):
    b, _prev, root, _ns = args_bump
    with pytest.raises(bump.NeedsHuman, match="no args.gn in the previous tree"):
        b.do_args()
    assert not (root / "build/src/out/Default/args.gn").exists()


# ------------------------------------------------------ compile lock handover


def test_handover_leaves_no_moment_when_the_tree_looks_free(tmp_path):
    import joblock

    path = tmp_path / "boring-build.lock"
    ours = joblock.JobLock("bump", path=path, owner="bump-160")
    ours.acquire()
    ours.hand_over("bump-160-compile", "bump compile", 60)
    # the operating system lock is free, but the tree is claimed
    other = joblock.JobLock("intruder", path=path, owner="other")
    with pytest.raises(joblock.TreeBusy) as busy:
        other.acquire()
    assert "bump compile" in str(busy.value)
    # the compile job, passing as the named owner, walks straight in
    compile_job = joblock.JobLock("bump compile", path=path, owner="bump-160-compile")
    compile_job.acquire()
    holder = joblock.read_holder(path)
    assert holder["owner"] == "bump-160-compile" and joblock.lease_is_live(holder)
    compile_job.release()


def test_a_handover_that_never_starts_runs_out(tmp_path):
    import joblock

    path = tmp_path / "boring-build.lock"
    ours = joblock.JobLock("bump", path=path, owner="bump-160")
    ours.acquire()
    ours.hand_over("bump-160-compile", "bump compile", -1)
    joblock.JobLock("next", path=path, owner="other").acquire()  # no TreeBusy
    with pytest.raises(RuntimeError):
        ours.hand_over("x", "y", 1)  # nothing held any more


class FakeProc:
    def __init__(self, pid=4242, code=None):
        self.pid, self.code = pid, code

    def poll(self):
        return self.code


def write_holder(path, **fields):
    import json

    import joblock

    joblock._holder_path(path).write_text(json.dumps(fields), encoding="utf-8")


def test_confirm_handover_waits_for_the_compile_job_itself(tmp_path):
    path = tmp_path / "boring-build.lock"
    write_holder(path, owner="o", pid=4242)
    bump.confirm_handover(path, "o", FakeProc(4242))
    write_holder(path, owner="o", pid=1)  # the note bump.py left, not the job's
    ticks = iter(range(100))
    with pytest.raises(bump.NeedsHuman, match="has not taken the build lock"):
        bump.confirm_handover(
            path, "o", FakeProc(4242), wait=3, poll=0, clock=lambda: next(ticks)
        )


def test_confirm_handover_stops_when_the_job_lost_the_tree(tmp_path):
    import joblock

    path = tmp_path / "boring-build.lock"
    write_holder(path, owner="other", pid=7)
    with pytest.raises(bump.NeedsHuman, match="someone else has the tree"):
        bump.confirm_handover(path, "o", FakeProc(code=joblock.BUSY_EXIT))
    with pytest.raises(bump.NeedsHuman, match="exited with 1"):
        bump.confirm_handover(path, "o", FakeProc(code=1))


def test_do_compile_hands_the_lock_over_before_the_job_launches(tmp_path, monkeypatch):
    import joblock

    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    root = tmp_path / "ung-160"
    (root / "boring-bump").mkdir(parents=True)
    state = {
        "major": 160,
        "prev": str(tmp_path / "p"),
        "source": "tarball",
        "tag": "160.0.1.2-1.1",
    }
    b = bump.Bump(root, state, types.SimpleNamespace(vcvars="vcvars64.bat"))
    b.take_lock()
    seen = {}

    def fake_popen(cmd, **_kw):
        # the moment between "bump.py lets go" and "joblock.py starts"
        intruder = joblock.JobLock("intruder", path=root / bump.LOCK_NAME, owner="x")
        with pytest.raises(joblock.TreeBusy):
            intruder.acquire()
        seen["cmd"] = [str(c) for c in cmd]
        write_holder(root / bump.LOCK_NAME, owner="bump-160-compile", pid=555)
        return FakeProc(555)

    monkeypatch.setattr(bump.subprocess, "Popen", fake_popen)
    assert b.do_compile() == "started"
    assert b.lock is None
    assert "bump-160-compile" in seen["cmd"] and "joblock.py" in " ".join(seen["cmd"])
    b.release_lock()  # nothing left to release, and no error


SHA_A, SHA_B = "a" * 40, "b" * 40


def test_tag_pin_checks_the_clone_and_github():
    bump.check_tag_pin("t", SHA_A, SHA_A, SHA_A)
    with pytest.raises(bump.NeedsHuman, match="source changed under us"):
        bump.check_tag_pin("t", SHA_A, SHA_B, SHA_A)
    with pytest.raises(bump.NeedsHuman, match="moved tag t"):
        bump.check_tag_pin("t", SHA_A, SHA_A, SHA_B)
    with pytest.raises(bump.NeedsHuman, match="could not ask GitHub"):
        bump.check_tag_pin("t", SHA_A, SHA_A, None)


@pytest.fixture
def record_bump(tmp_path, monkeypatch):
    import stage_upstream

    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    core = tmp_path / "core"
    core.mkdir()
    (core / "UPSTREAM_VERSION").write_text(
        "# comment\n157.0.8103.38-1.1\n# commit " + SHA_B + "\n# tree E:\\ung-157\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(bump, "CORE", core)
    monkeypatch.setattr(bump, "REPO", tmp_path)  # git grep finds nothing here
    root = tmp_path / "ung-160"
    root.mkdir()
    state = {
        "major": 160,
        "prev": str(tmp_path / "ung-157"),
        "source": "tarball",
        "tag": "160.0.1.2-1.1",
        "tag_sha": SHA_A,
    }
    heads = {"local": SHA_A, "remote": SHA_A}
    monkeypatch.setattr(stage_upstream, "head_sha", lambda _r: heads["local"])
    monkeypatch.setattr(stage_upstream, "remote_tag_sha", lambda _t: heads["remote"])
    b = bump.Bump(root, state, types.SimpleNamespace())
    return b, core / "UPSTREAM_VERSION", heads


def test_record_writes_the_tag_and_its_commit(record_bump):
    import upstream_watch

    b, path, _heads = record_bump
    b.do_record()
    assert path.read_text(encoding="utf-8") == (
        f"# comment\n160.0.1.2-1.1\n# commit {SHA_A}\n# tree {b.root}\n"
    )
    assert bump.recorded_trees(path) == [b.root.resolve()]
    assert upstream_watch.read_current(path) == "160.0.1.2-1.1"


def test_record_refuses_a_tag_that_moved_and_writes_nothing(record_bump):
    b, path, heads = record_bump
    before = path.read_text(encoding="utf-8")
    heads["remote"] = SHA_B
    with pytest.raises(bump.NeedsHuman, match="moved tag"):
        b.do_record()
    heads["remote"], heads["local"] = SHA_A, SHA_B
    with pytest.raises(bump.NeedsHuman, match="changed under us"):
        b.do_record()
    assert path.read_text(encoding="utf-8") == before


# ------------------------------------------------------- live trees


@pytest.fixture
def pre(tmp_path, monkeypatch):
    core = tmp_path / "core"
    core.mkdir()
    monkeypatch.setattr(bump, "CORE", core)
    prev = tmp_path / "ung-157"
    (prev / "build" / "src").mkdir(parents=True)
    (prev / "build" / "src" / "BUILD.gn").write_text("")
    args = types.SimpleNamespace(prev=str(prev), branch="b", live_tree=None)
    return args, tmp_path, core


def test_preflight_refuses_a_folder_inside_a_tree_that_builds_today(pre):
    args, tmp, core = pre
    with pytest.raises(SystemExit, match="is the previous tree"):
        bump.preflight(args, (tmp / "ung-157").resolve(), None)
    with pytest.raises(SystemExit, match="inside .*ung-157"):
        bump.preflight(args, (tmp / "ung-157" / "sub").resolve(), None)
    # a tree named by an argument, and one recorded by the last bump
    args.live_tree = [str(tmp / "other")]
    with pytest.raises(SystemExit, match="inside .*other"):
        bump.preflight(args, (tmp / "other" / "x").resolve(), None)
    (core / "UPSTREAM_VERSION").write_text(
        f"157.0.8103.38-1.1\n# tree {tmp / 'ung-154'}\n", encoding="utf-8"
    )
    with pytest.raises(SystemExit, match="inside .*ung-154"):
        bump.preflight(args, (tmp / "ung-154").resolve(), None)


def test_preflight_refuses_any_folder_holding_a_built_browser(pre):
    args, tmp, _core = pre
    built = tmp / "somewhere" / "ung-x"
    exe = built / "build" / "src" / "out" / "Default" / "chrome.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    with pytest.raises(SystemExit, match="holds a built browser"):
        bump.preflight(args, built.resolve(), None)
    with pytest.raises(SystemExit, match="holds a built browser"):
        bump.preflight(args, (built / "inner").resolve(), None)
    # no fixed path: an ordinary new folder gets past these refusals
    with pytest.raises(SystemExit) as later:
        bump.preflight(args, (tmp / "ung-160").resolve(), None)
    assert "builds today" not in str(later.value)
    assert "built browser" not in str(later.value)


def test_build_steps_know_build_pys_calls_and_flag_new_ones():
    kinds = [k for k, _ in bump.build_steps(BUILD_PY)]
    assert kinds == ["bootstrap", "gen", "bindgen", "ninja"]
    extra = (
        BUILD_PY + "\n    _run_build_process(sys.executable, 'tools\\\\new_step.py')\n"
    )
    assert [k for k, _ in bump.build_steps(extra)][-1] is None


def _active_build_py(upstream_version=None):
    """Resolve `<active_tree>/build.py` via build_config.py / UPSTREAM_VERSION."""
    import build_config

    path = upstream_version or (bump.CORE / "UPSTREAM_VERSION")
    try:
        resolved = build_config.resolve_config(path)
    except (build_config.ConfigError, OSError):
        return None
    tree = resolved.get("UNG")
    return Path(tree) / "build.py" if tree else None


REAL_BUILD_PY = _active_build_py()


def test_active_build_py_resolves_from_upstream_version(tmp_path):
    uv = tmp_path / "UPSTREAM_VERSION"
    uv.write_text(
        "# active\n159.0.8154.112-1.1\n# tree E:\\ung-159-112\n",
        encoding="utf-8",
    )
    assert _active_build_py(uv) == Path(r"E:\ung-159-112\build.py")
    assert _active_build_py(tmp_path / "missing") is None
    no_tree = tmp_path / "NO_TREE"
    no_tree.write_text("159.0.8154.112-1.1\n", encoding="utf-8")
    assert _active_build_py(no_tree) is None


@pytest.mark.skipif(
    REAL_BUILD_PY is None or not REAL_BUILD_PY.exists(),
    reason="active upstream build.py not present on this machine",
)
def test_real_active_build_py_is_understood():
    """Reads only: the active tree's build.py, flags.gn and flags.windows.gn."""
    assert REAL_BUILD_PY is not None
    text = REAL_BUILD_PY.read_text(encoding="utf-8")
    assert all(k is not None for k, _ in bump.build_steps(text))
    assert {"bootstrap", "gen", "bindgen", "crubit", "ninja"} <= {
        k for k, _ in bump.build_steps(text)
    }
    spec = types.SimpleNamespace(submodule_search_locations=[r"C:\site\clang"])
    out = bump.args_gn_from_build_py(text, REAL_BUILD_PY.parent, False, lambda _n: spec)
    assert 'v8_metagen_libclang_bindings_dir="C:/site"' in out
    flags = (REAL_BUILD_PY.parent / "ungoogled-chromium" / "flags.gn").read_text(
        encoding="utf-8"
    )
    assert out.startswith(flags + "\n")


# ------------------------------------------------------------ compile log

LOG = """START Mon 11/09/2026 22:15:20
[1/100] CXX obj/base/a.obj
FAILED: obj/old.obj
DONE RC=1
START Tue 11/10/2026  8:33:46
[5/90] CXX obj/base/b.obj
[6/90] CXX obj/components/boring/lists/list_updater.obj
FAILED: obj/components/boring/lists/list_updater.obj
../../components/boring/lists/list_updater.cc(32,10): fatal error: 'crypto/signature_verifier.h' file not found
FAILED: obj/v8/x.obj
"""


def test_compile_status_reads_only_the_last_run():
    status, progress, failures = bump.compile_status(LOG + "DONE RC=1\n")
    assert status == "failed"
    assert progress == "6/90"
    assert "FAILED: obj/old.obj" not in failures
    assert len(failures) == 3
    assert bump.compile_status(LOG)[0] == "running"
    assert bump.compile_status("START x\n[9/9] LINK chrome.exe\nDONE RC=0\n")[0] == "ok"


def test_failures_in_our_code_are_told_apart():
    _, _, failures = bump.compile_status(LOG + "DONE RC=1\n")
    mine = bump.ours(failures, {"chrome/browser/chrome_content_browser_client.cc"})
    assert len(mine) == 2
    assert all("components/boring" in m for m in mine)
    assert bump.ours(["FAILED: obj/v8/x.obj"], {"x/y.cc"}) == []


# ---------------------------------------------------------- placement


def test_enclosing_function_skips_labels_and_includes():
    lines = ["void Foo() {", "  int a;", " public:", "#include <x>", "  Bar();", "}"]
    assert bump.enclosing(lines, 4) == "void Foo() {"
    assert bump.find_run(lines, ["  Bar();"]) == 4
    assert bump.find_run(lines, ["  Nope();"]) == -1


def test_scratch_dirs_are_only_ever_inside_the_state_dir(tmp_path):
    with pytest.raises(RuntimeError):
        bump.fresh_dir(tmp_path / "build" / "src")
    made = bump.fresh_dir(tmp_path / bump.STATE_DIR / "scan")
    assert made.is_dir()


# ---------------------------------------------- build speedups & env


def test_default_and_override_ninja_jobs(monkeypatch):
    monkeypatch.setattr(bump.os, "cpu_count", lambda: 16)
    assert bump.default_ninja_jobs() == 15
    assert bump.resolve_ninja_jobs(None) == 15
    assert bump.resolve_ninja_jobs(12) == 12

    monkeypatch.setattr(bump.os, "cpu_count", lambda: 1)
    assert bump.default_ninja_jobs() == 1

    monkeypatch.setattr(bump.os, "cpu_count", lambda: None)
    assert bump.default_ninja_jobs() == 15

    with pytest.raises(ValueError, match="--jobs"):
        bump.resolve_ninja_jobs(0)


def test_do_compile_uses_explicit_jobs_and_normal_priority_by_default(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    monkeypatch.setattr(bump.os, "cpu_count", lambda: 16)

    def run_compile(ns):
        root = tmp_path / f"ung-{ns.jobs}-{ns.low_priority}"
        (root / "boring-bump").mkdir(parents=True)
        state = {
            "major": 160,
            "prev": str(tmp_path / "p"),
            "source": "clone",
            "tag": "160.0.1.2-1.1",
        }
        b = bump.Bump(root, state, ns)
        b.take_lock()
        seen = {}

        def fake_popen(cmd, **kw):
            seen["cmd"] = [str(c) for c in cmd]
            seen["creationflags"] = kw.get("creationflags", 0)
            write_holder(root / bump.LOCK_NAME, owner="bump-160-compile", pid=777)
            return FakeProc(777)

        monkeypatch.setattr(bump.subprocess, "Popen", fake_popen)
        assert b.do_compile() == "started"
        bat = (root / bump.STATE_DIR / "compile.bat").read_text(encoding="utf-8")
        return bat, seen["creationflags"]

    bat_default, flags_default = run_compile(
        types.SimpleNamespace(vcvars="vcvars64.bat", jobs=None, low_priority=False)
    )
    assert "-C out\\Default -j 15 chrome chromedriver" in bat_default
    if os.name == "nt":
        assert flags_default == bump.DETACHED
        assert (flags_default & bump.BELOW_NORMAL) == 0

    bat_custom, flags_low = run_compile(
        types.SimpleNamespace(vcvars="vcvars64.bat", jobs=10, low_priority=True)
    )
    assert "-C out\\Default -j 10 chrome chromedriver" in bat_custom
    if os.name == "nt":
        assert flags_low == (bump.DETACHED | bump.BELOW_NORMAL)


def test_call_uses_normal_priority_by_default_and_honors_low_priority(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    root = tmp_path / "ung-160"
    (root / "boring-bump").mkdir(parents=True)
    state = {"major": 160, "prev": str(tmp_path / "p"), "source": "clone"}
    seen_flags = []

    def fake_call(cmd, **kw):
        seen_flags.append(kw.get("creationflags", 0))
        return 0

    monkeypatch.setattr(bump.subprocess, "call", fake_call)

    b_normal = bump.Bump(root, state, types.SimpleNamespace(low_priority=False))
    b_normal.call(["echo", "hi"], root / "boring-bump" / "a.log")
    b_low = bump.Bump(root, state, types.SimpleNamespace(low_priority=True))
    b_low.call(["echo", "hi"], root / "boring-bump" / "b.log")

    assert seen_flags[0] == 0
    if os.name == "nt":
        assert seen_flags[1] == bump.BELOW_NORMAL
    else:
        assert seen_flags[1] == 0


def test_rust_build_env_and_do_layer_set_cargo_target_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    assert bump.rust_build_env({})["CARGO_TARGET_DIR"] == bump.DEFAULT_CARGO_TARGET_DIR
    assert (
        bump.rust_build_env({"CARGO_TARGET_DIR": ""})["CARGO_TARGET_DIR"]
        == bump.DEFAULT_CARGO_TARGET_DIR
    )
    assert (
        bump.rust_build_env({"CARGO_TARGET_DIR": r"D:\custom-rust"})["CARGO_TARGET_DIR"]
        == r"D:\custom-rust"
    )

    root = tmp_path / "ung-160"
    (root / "boring-bump").mkdir(parents=True)
    state = {"major": 160, "prev": str(tmp_path / "p"), "source": "clone"}
    b = bump.Bump(root, state, types.SimpleNamespace(no_rust=False, low_priority=False))

    captured = []

    def fake_call(cmd, log, **kw):
        captured.append((cmd, kw.get("env")))
        return 0

    monkeypatch.setattr(b, "call", fake_call)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    b.do_layer()
    assert captured[0][1]["CARGO_TARGET_DIR"] == bump.DEFAULT_CARGO_TARGET_DIR

    monkeypatch.setenv("CARGO_TARGET_DIR", r"D:\keep-mine")
    b.do_layer()
    assert captured[1][1]["CARGO_TARGET_DIR"] == r"D:\keep-mine"


def test_args_gn_keeps_pgo_phase_2_default_and_tarball_support(ung):
    root, find_spec = ung
    (root / "flags.windows.gn").write_text(
        'chrome_pgo_phase=2\ntarget_cpu="x64"\n', encoding="utf-8"
    )
    clone_out = bump.append_bloat_trim_args(
        bump.args_gn_from_build_py(BUILD_PY, root, False, find_spec)
    )
    clone_vals = bump.args_gn_values(clone_out)
    assert clone_vals["chrome_pgo_phase"] == "2"
    assert clone_vals["enable_vr"] == "false"
    assert clone_vals["enable_openxr"] == "false"
    assert clone_vals["pdf_enable_xfa"] == "false"
    assert clone_vals["enable_pdf_save_to_drive"] == "false"
    # Idempotent when called again on already-trimmed args.gn.
    assert bump.append_bloat_trim_args(clone_out) == clone_out

    tarball_out = bump.append_bloat_trim_args(
        bump.args_gn_from_build_py(BUILD_PY, root, True, find_spec)
    )
    tarball_vals = bump.args_gn_values(tarball_out)
    assert tarball_vals["chrome_pgo_phase"] == "0"
    assert tarball_vals["enable_vr"] == "false"
    assert tarball_vals["enable_openxr"] == "false"
    assert tarball_vals["pdf_enable_xfa"] == "false"
    assert tarball_vals["enable_pdf_save_to_drive"] == "false"


def test_append_bloat_trim_args_overrides_upstream_true():
    base = "is_official_build=true\nenable_vr=true\n"
    trimmed = bump.append_bloat_trim_args(base)
    vals = bump.args_gn_values(trimmed)
    assert vals["is_official_build"] == "true"
    assert vals["enable_vr"] == "false"
    assert vals["enable_openxr"] == "false"
    assert vals["pdf_enable_xfa"] == "false"
    assert vals["enable_pdf_save_to_drive"] == "false"


# ---------------------------------------------- seed-cache & mini_installer


def _sha512(data: bytes) -> str:
    import hashlib

    return hashlib.sha512(data).hexdigest()


def test_seed_download_cache_hardlinks_verifies_and_skips_mismatch_or_missing(
    tmp_path,
):
    import stage_upstream

    prev_cache = tmp_path / "prev_cache"
    dest_cache = tmp_path / "dest_cache"
    prev_cache.mkdir()

    llvm_bytes = b"clang-llvm-23.1.0-archive"
    rust_bytes = b"rust-nightly-2026-09-09"
    dx_bytes = b"directx-headers-zip"
    bad_go_bytes = b"corrupted-go-archive"
    stale_bytes = b"old-ninja-1.12.1"

    (prev_cache / "clang+llvm-23.1.0.tar.xz").write_bytes(llvm_bytes)
    (prev_cache / "rust-nightly-2026-09-09.tar.gz").write_bytes(rust_bytes)
    (prev_cache / "directx-headers-abc123.zip").write_bytes(dx_bytes)
    (prev_cache / "go-1.25.0.zip").write_bytes(bad_go_bytes)
    (prev_cache / "empty-webauthn.zip").write_bytes(b"")
    (prev_cache / "ninja-win-1.12.1.zip").write_bytes(stale_bytes)
    # Already present in destination must stay untouched.
    dest_cache.mkdir()
    (dest_cache / "rust-nightly-2026-09-09.tar.gz").write_bytes(b"existing-rust")

    ini = tmp_path / "downloads.ini"
    ini.write_text(
        "\n".join(
            [
                "[llvm]",
                "version = 23.1.0",
                "download_filename = clang+llvm-%(version)s.tar.xz",
                f"sha512 = {_sha512(llvm_bytes)}",
                "[rust]",
                "version = 2026-09-09",
                "download_filename = rust-nightly-%(version)s.tar.gz",
                f"sha512 = {_sha512(rust_bytes)}",
                "[directx]",
                "version = abc123",
                "download_filename = directx-headers-%(version)s.zip",
                "[webauthn]",
                "download_filename = empty-webauthn.zip",
                "[go]",
                "version = 1.25.0",
                "download_filename = go-%(version)s.zip",
                f"sha512 = {_sha512(b'expected-real-go')}",
                "[ninja]",
                "version = 1.13.2",
                "download_filename = ninja-win-%(version)s.zip",
                f"sha512 = {_sha512(b'ninja-1.13.2')}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    summary = stage_upstream.seed_download_cache(prev_cache, dest_cache, [ini])

    assert set(summary["linked"]) == {
        "clang+llvm-23.1.0.tar.xz",
        "directx-headers-abc123.zip",
    }
    assert summary["copied"] == []
    assert summary["already_present"] == ["rust-nightly-2026-09-09.tar.gz"]
    assert set(summary["mismatch"]) == {"go-1.25.0.zip", "empty-webauthn.zip"}
    assert summary["missing"] == ["ninja-win-1.13.2.zip"]
    assert summary["skipped"] == []
    assert summary["bytes_reused"] == len(llvm_bytes) + len(dx_bytes)

    # Hardlinked file shares the same underlying file identity (st_ino).
    src_stat = (prev_cache / "clang+llvm-23.1.0.tar.xz").stat()
    dst_stat = (dest_cache / "clang+llvm-23.1.0.tar.xz").stat()
    assert src_stat.st_ino == dst_stat.st_ino
    assert src_stat.st_nlink >= 2

    # Mismatched, empty, and stale files were not placed in dest_cache.
    assert not (dest_cache / "go-1.25.0.zip").exists()
    assert not (dest_cache / "empty-webauthn.zip").exists()
    assert not (dest_cache / "ninja-win-1.12.1.zip").exists()
    assert (dest_cache / "rust-nightly-2026-09-09.tar.gz").read_bytes() == (
        b"existing-rust"
    )


def test_seed_download_cache_cross_device_fallback_and_copy_failure_skip(tmp_path):
    import errno

    import stage_upstream

    prev_cache = tmp_path / "prev_cache"
    dest_cache = tmp_path / "dest_cache"
    prev_cache.mkdir()

    data = b"crubit-archive-payload"
    (prev_cache / "crubit-1.zip").write_bytes(data)
    ini = tmp_path / "downloads.ini"
    ini.write_text(
        f"[crubit]\ndownload_filename = crubit-1.zip\nsha512 = {_sha512(data)}\n",
        encoding="utf-8",
    )

    def fail_exdev(_src, _dst):
        raise OSError(errno.EXDEV, "Invalid cross-device link")

    # Cross-device link error falls back cleanly to atomic copy.
    copied = stage_upstream.seed_download_cache(
        prev_cache, dest_cache, [ini], link_fn=fail_exdev
    )
    assert copied["linked"] == []
    assert copied["copied"] == ["crubit-1.zip"]
    assert copied["bytes_reused"] == len(data)
    assert (dest_cache / "crubit-1.zip").read_bytes() == data
    assert not (dest_cache / "crubit-1.zip.seed.tmp").exists()

    # If both hardlink and copy fail, skip gracefully and leave no temp file behind.
    dest_cache_2 = tmp_path / "dest_cache_2"

    def fail_copy(_src, dst):
        Path(dst).write_bytes(b"partial")
        raise OSError(errno.ENOSPC, "No space left on device")

    skipped = stage_upstream.seed_download_cache(
        prev_cache, dest_cache_2, [ini], link_fn=fail_exdev, copy_fn=fail_copy
    )
    assert skipped["skipped"] == ["crubit-1.zip"]
    assert skipped["bytes_reused"] == 0
    assert not (dest_cache_2 / "crubit-1.zip").exists()
    assert not (dest_cache_2 / "crubit-1.zip.seed.tmp").exists()


def test_seed_download_cache_missing_dir_same_dir_and_chromium_hashes(tmp_path):
    import hashlib

    import stage_upstream

    dest_cache = tmp_path / "dest_cache"
    ini = tmp_path / "chromium.ini"
    ini.write_text(
        "[chromium]\n"
        "download_filename = chromium-%(_chromium_version)s-lite.tar.xz\n"
        "hash_url = chromium|chromium-%(_chromium_version)s-lite.tar.xz.hashes|https://example.invalid/h\n",
        encoding="utf-8",
    )

    # Missing seed dir and self-seeding are safe no-ops.
    empty = stage_upstream.seed_download_cache(
        tmp_path / "does-not-exist", dest_cache, [ini], chromium_version="159.0.8154.58"
    )
    assert empty["linked"] == [] and empty["bytes_reused"] == 0

    dest_cache.mkdir()
    same = stage_upstream.seed_download_cache(
        dest_cache, dest_cache, [ini], chromium_version="159.0.8154.58"
    )
    assert same["linked"] == [] and same["bytes_reused"] == 0

    # Matching Chromium tarball + companion .hashes file are both seeded.
    prev_cache = tmp_path / "prev_cache"
    prev_cache.mkdir()
    tarball = b"chromium-lite-tarball-data"
    sha256 = hashlib.sha256(tarball).hexdigest()
    (prev_cache / "chromium-159.0.8154.58-lite.tar.xz").write_bytes(tarball)
    (prev_cache / "chromium-159.0.8154.58-lite.tar.xz.hashes").write_text(
        f"sha256  {sha256}  chromium-159.0.8154.58-lite.tar.xz\n",
        encoding="utf-8",
    )
    seeded = stage_upstream.seed_download_cache(
        prev_cache, dest_cache, [ini], chromium_version="159.0.8154.58"
    )
    assert seeded["linked"] == ["chromium-159.0.8154.58-lite.tar.xz"]
    assert (dest_cache / "chromium-159.0.8154.58-lite.tar.xz.hashes").is_file()

    # Corrupted Chromium tarball vs .hashes is rejected and neither file is placed.
    dest_bad = tmp_path / "dest_bad"
    bad_cache = tmp_path / "bad_cache"
    bad_cache.mkdir()
    (bad_cache / "chromium-159.0.8154.58-lite.tar.xz").write_bytes(b"corrupted")
    (bad_cache / "chromium-159.0.8154.58-lite.tar.xz.hashes").write_text(
        f"sha256  {sha256}  chromium-159.0.8154.58-lite.tar.xz\n",
        encoding="utf-8",
    )
    rejected = stage_upstream.seed_download_cache(
        bad_cache, dest_bad, [ini], chromium_version="159.0.8154.58"
    )
    assert rejected["mismatch"] == ["chromium-159.0.8154.58-lite.tar.xz"]
    assert not (dest_bad / "chromium-159.0.8154.58-lite.tar.xz").exists()
    assert not (dest_bad / "chromium-159.0.8154.58-lite.tar.xz.hashes").exists()

    # Unsafe or .partial filenames in downloads.ini are ignored.
    unsafe_ini = tmp_path / "unsafe.ini"
    unsafe_ini.write_text(
        "[a]\ndownload_filename = ../escape.zip\n"
        "[b]\ndownload_filename = sub/dir.zip\n"
        "[c]\ndownload_filename = archive.tar.xz.partial\n"
        "[ok]\ndownload_filename = good.zip\n",
        encoding="utf-8",
    )
    parsed = stage_upstream.parse_download_entries([unsafe_ini])
    assert [e["filename"] for e in parsed] == ["good.zip"]


def test_stage_upstream_cli_forwards_seed_cache_to_prepare(tmp_path, monkeypatch):
    import stage_upstream

    dest = tmp_path / "ung-new"
    seed = tmp_path / "prev-cache"
    seed.mkdir()
    seen = {}

    monkeypatch.setattr(stage_upstream, "clone", lambda tag, d, sha: SHA_A)
    monkeypatch.setattr(
        stage_upstream,
        "prepare",
        lambda d, ssl_off, source, seed_cache=None: seen.update(
            {"dest": d, "source": source, "seed_cache": seed_cache}
        ),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "stage_upstream.py",
            "--tag",
            "159.0.8154.112-1.1",
            "--dir",
            str(dest),
            "--seed-cache",
            str(seed),
        ],
    )
    stage_upstream.main()
    assert seen["dest"] == dest.resolve()
    assert seen["source"] == "tarball"
    assert seen["seed_cache"] == seed


def test_resolve_seed_cache_and_do_stage_auto_seeding(tmp_path, monkeypatch):
    import stage_upstream

    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    prev = tmp_path / "ung-159-58"
    prev_cache = prev / "build" / "download_cache"
    prev_cache.mkdir(parents=True)
    custom_cache = tmp_path / "shared_cache"
    custom_cache.mkdir()

    assert bump.resolve_seed_cache(prev) == prev_cache
    assert bump.resolve_seed_cache(prev, explicit_seed_cache=str(custom_cache)) == (
        custom_cache
    )
    assert bump.resolve_seed_cache(
        prev, explicit_seed_cache=str(tmp_path / "nope")
    ) is (None)
    assert bump.resolve_seed_cache(prev, no_seed_cache=True) is None
    assert bump.resolve_seed_cache(tmp_path / "no-cache-prev") is None

    # Verify Bump.do_stage passes --seed-cache automatically when prev cache exists.
    root = tmp_path / "ung-159-112"
    (root / "build" / "src" / "chrome").mkdir(parents=True)
    (root / "build" / "src" / "chrome" / "VERSION").write_text(
        "MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=112\n", encoding="utf-8"
    )
    (root / bump.STATE_DIR).mkdir()
    state = {
        "tag": "159.0.8154.112-1.1",
        "major": 159,
        "prev": str(prev),
        "source": "tarball",
        "tag_sha": SHA_A,
    }
    captured_cmds = []

    def fake_call(cmd, _log, **_kw):
        captured_cmds.append([str(c) for c in cmd])
        return 0

    monkeypatch.setattr(stage_upstream, "add_rustc_dev", lambda _src: None)
    monkeypatch.setattr(stage_upstream, "write_minibranch", lambda _src: None)

    b_auto = bump.Bump(
        root, state, types.SimpleNamespace(seed_cache=None, no_seed_cache=False)
    )
    monkeypatch.setattr(b_auto, "call", fake_call)
    assert b_auto.do_stage() == "Chromium 159.0.8154.112"
    assert "--seed-cache" in captured_cmds[0]
    assert captured_cmds[0][captured_cmds[0].index("--seed-cache") + 1] == str(
        prev_cache
    )

    b_disabled = bump.Bump(
        root, state, types.SimpleNamespace(seed_cache=None, no_seed_cache=True)
    )
    monkeypatch.setattr(b_disabled, "call", fake_call)
    b_disabled.do_stage()
    assert "--seed-cache" not in captured_cmds[1]


def test_compile_targets_and_do_compile_with_installer(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    monkeypatch.setattr(bump.os, "cpu_count", lambda: 16)

    assert bump.resolve_compile_targets(False) == ("chrome", "chromedriver")
    assert bump.resolve_compile_targets(True) == (
        "chrome",
        "chromedriver",
        "mini_installer",
    )

    # State persistence and CLI override precedence.
    state_saved = bump.new_state(
        "159.0.8154.112-1.1",
        tmp_path,
        tmp_path / "prev",
        "port/159-112",
        "tarball",
        with_installer=True,
    )
    assert state_saved["with_installer"] is True
    assert bump.resolve_with_installer(types.SimpleNamespace(), state_saved) is True
    assert (
        bump.resolve_with_installer(
            types.SimpleNamespace(no_installer=True), state_saved
        )
        is False
    )

    root = tmp_path / "ung-installer"
    (root / bump.STATE_DIR).mkdir(parents=True)
    state = {
        "major": 159,
        "prev": str(tmp_path / "prev"),
        "source": "tarball",
        "tag": "159.0.8154.112-1.1",
        "with_installer": False,
    }
    b = bump.Bump(
        root,
        state,
        types.SimpleNamespace(
            vcvars="vcvars64.bat", jobs=12, low_priority=False, with_installer=True
        ),
    )
    b.take_lock()

    def fake_popen(_cmd, **_kw):
        write_holder(root / bump.LOCK_NAME, owner="bump-159-compile", pid=888)
        return FakeProc(888)

    monkeypatch.setattr(bump.subprocess, "Popen", fake_popen)
    assert b.do_compile() == "started"
    bat = (root / bump.STATE_DIR / "compile.bat").read_text(encoding="utf-8")
    assert "-C out\\Default -j 12 chrome chromedriver mini_installer" in bat
    assert state["compile"]["targets"] == ["chrome", "chromedriver", "mini_installer"]


def test_cli_rejects_conflicting_installer_and_seed_cache_flags():
    with pytest.raises(SystemExit) as exc1:
        bump.main(["--dir", "x", "--with-installer", "--no-installer"])
    assert exc1.value.code == 2

    with pytest.raises(SystemExit) as exc2:
        bump.main(["--dir", "x", "--seed-cache", "y", "--no-seed-cache"])
    assert exc2.value.code == 2


# ---------------------------------------------------------------- --until


def test_next_stage_and_disk_need_respect_until(tmp_path):
    total = sum(gb for _, gb, _ in bump.STAGES)
    until_gn_total = sum(
        gb for name, gb, _ in bump.STAGES[: bump.NAMES.index("gn") + 1]
    )
    assert until_gn_total == total - 30
    assert bump.disk_need_gb(None, until="gn") == until_gn_total

    state = bump.new_state(
        "159.0.8154.112-1.1", tmp_path, tmp_path / "prev", "phase0/prep-112", "tarball"
    )
    for name in bump.NAMES[: bump.NAMES.index("gn")]:
        bump.mark(state, name, "done", "ok")

    assert bump.next_stage(state, until="gn") == "gn"
    assert bump.disk_need_gb(state, until="gn") == 0
    assert bump.disk_need_gb(state) == 30

    bump.mark(state, "gn", "done", "gn gen and gn check OK")
    assert bump.next_stage(state, until="gn") is None
    assert bump.next_stage(state) == "compile"
    assert bump.next_stage(state, until="compile") == "compile"

    with pytest.raises(ValueError, match="unknown stage"):
        bump.next_stage(state, until="bogus")
    with pytest.raises(ValueError, match="unknown stage"):
        bump.disk_need_gb(state, until="bogus")


def test_main_until_stops_cleanly_before_compile(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    root = tmp_path / "ung-159-112"
    (root / bump.STATE_DIR).mkdir(parents=True)
    state_path = root / bump.STATE_DIR / "state.json"
    state = bump.new_state(
        "159.0.8154.112-1.1",
        root,
        tmp_path / "ung-159-58",
        "phase0/prep-112",
        "tarball",
    )
    for name in bump.NAMES[: bump.NAMES.index("toolchain")]:
        bump.mark(state, name, "done", "ok")
    bump.save_state(state_path, state)

    ran = []
    locks = []

    monkeypatch.setattr(bump, "preflight", lambda *_a, **_kw: None)
    monkeypatch.setattr(bump.Bump, "take_lock", lambda _s: locks.append("take"))
    monkeypatch.setattr(bump.Bump, "release_lock", lambda _s: locks.append("release"))
    monkeypatch.setattr(
        bump.Bump, "do_toolchain", lambda _s: ran.append("toolchain") or "toolchain ok"
    )
    monkeypatch.setattr(
        bump.Bump, "do_gn", lambda _s: ran.append("gn") or "gn gen and gn check OK"
    )
    monkeypatch.setattr(
        bump.Bump,
        "do_compile",
        lambda _s: pytest.fail("do_compile must not run with --until gn"),
    )
    monkeypatch.setattr(
        bump.Bump,
        "do_record",
        lambda _s: pytest.fail("do_record must not run with --until gn"),
    )

    rc = bump.main(["--dir", str(root), "--branch", "phase0/prep-112", "--until", "gn"])
    assert rc == 0
    assert ran == ["toolchain", "gn"]
    assert locks == ["take", "release"]
    out = capsys.readouterr().out
    assert "Stopped after stage 'gn' (--until gn)" in out
    assert "Still to run: compile, record" in out

    saved = bump.load_state(state_path)
    assert saved["stages"]["toolchain"]["status"] == "done"
    assert saved["stages"]["gn"]["status"] == "done"
    assert saved["stages"]["compile"]["status"] == "pending"
    assert saved["stages"]["record"]["status"] == "pending"

    # Re-running with --until gn when gn is already done is a clean no-op.
    ran.clear()
    locks.clear()
    rc2 = bump.main(
        ["--dir", str(root), "--branch", "phase0/prep-112", "--until", "gn"]
    )
    assert rc2 == 0
    assert ran == []
    assert locks == ["take", "release"]

    # --redo gn --until gn reruns only gn and still stops before compile.
    ran.clear()
    rc3 = bump.main(
        [
            "--dir",
            str(root),
            "--branch",
            "phase0/prep-112",
            "--redo",
            "gn",
            "--until",
            "gn",
        ]
    )
    assert rc3 == 0
    assert ran == ["gn"]
    saved3 = bump.load_state(state_path)
    assert saved3["stages"]["gn"]["status"] == "done"
    assert saved3["stages"]["compile"]["status"] == "pending"


def test_main_without_until_keeps_existing_compile_behavior(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    root = tmp_path / "ung-159-112"
    (root / bump.STATE_DIR).mkdir(parents=True)
    state_path = root / bump.STATE_DIR / "state.json"
    state = bump.new_state(
        "159.0.8154.112-1.1",
        root,
        tmp_path / "ung-159-58",
        "phase0/prep-112",
        "tarball",
    )
    for name in bump.NAMES[: bump.NAMES.index("compile")]:
        bump.mark(state, name, "done", "ok")
    bump.save_state(state_path, state)

    ran = []
    monkeypatch.setattr(bump, "preflight", lambda *_a, **_kw: None)
    monkeypatch.setattr(bump.Bump, "take_lock", lambda _s: None)
    monkeypatch.setattr(bump.Bump, "release_lock", lambda _s: None)
    monkeypatch.setattr(
        bump.Bump, "do_compile", lambda _s: ran.append("compile") or "started"
    )

    rc = bump.main(["--dir", str(root), "--branch", "phase0/prep-112"])
    assert rc == 0
    assert ran == ["compile"]
    saved = bump.load_state(state_path)
    assert saved["stages"]["compile"]["status"] == "running"


def test_cli_rejects_invalid_until_and_redo_after_until():
    with pytest.raises(SystemExit) as exc1:
        bump.main(["--dir", "x", "--until", "not-a-stage"])
    assert exc1.value.code == 2

    with pytest.raises(SystemExit) as exc2:
        bump.main(["--dir", "x", "--redo", "compile", "--until", "gn"])
    assert exc2.value.code == 2


def test_write_minibranch_skips_when_lastchange_lacks_flag(tmp_path, monkeypatch):
    import stage_upstream

    util = tmp_path / "build" / "util"
    util.mkdir(parents=True)
    lastchange = util / "lastchange.py"
    called = []
    monkeypatch.setattr(stage_upstream, "run", lambda args, **kw: called.append(args))

    # Chromium >= 159.0.8154.112 removed --minibranch-out from lastchange.py.
    lastchange.write_text("# lastchange without minibranch\n", encoding="utf-8")
    stage_upstream.write_minibranch(tmp_path)
    assert called == []

    # Older trees with --minibranch-out still invoke lastchange.py.
    lastchange.write_text('parser.add_argument("--minibranch-out")\n', encoding="utf-8")
    stage_upstream.write_minibranch(tmp_path)
    assert len(called) == 1
    assert "--minibranch-out" in called[0]


def test_real_active_build_py_arm64_args_gn():
    """Reads only: verifies --arch arm64 produces target_cpu="arm64" on real build.py."""
    if REAL_BUILD_PY is None or not REAL_BUILD_PY.exists():
        pytest.skip("active upstream build.py not present on this machine")
    text = REAL_BUILD_PY.read_text(encoding="utf-8")
    spec = types.SimpleNamespace(submodule_search_locations=[r"C:\site\clang"])
    out = bump.args_gn_from_build_py(
        text, REAL_BUILD_PY.parent, True, lambda _n: spec, arch="arm64"
    )
    vals = bump.args_gn_values(out)
    assert vals["target_cpu"] == '"arm64"'
    assert vals["chrome_pgo_phase"] == "0"
    assert 'target_cpu="x64"' not in out
