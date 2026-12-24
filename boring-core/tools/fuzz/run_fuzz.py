#!/usr/bin/env python3
"""Build and run Boring Browser's standalone C++20 parser fuzz harnesses.

Two execution modes:
  --mode standalone  Compile with clang-cl (Windows) or clang++ (POSIX) using
                     the deterministic SplitMix64 driver in standalone_driver.h
                     and run bounded smoke iterations per target.
  --mode libfuzzer   Compile on Linux/POSIX with
                     clang++ -std=c++20 -O1 -g -fsanitize=fuzzer,address,undefined
                     and run bounded libFuzzer sessions (--max-total-time).

Usage:
  python boring-core/tools/fuzz/run_fuzz.py --mode standalone
  python boring-core/tools/fuzz/run_fuzz.py --mode libfuzzer --max-total-time 30
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

FUZZ_DIR = Path(__file__).resolve().parent
CORE = FUZZ_DIR.parents[1]
SHIMS_DIR = FUZZ_DIR / "shims"


@dataclass(frozen=True)
class FuzzTarget:
    name: str
    harness: str
    sources: tuple[str, ...]
    windows_defines: tuple[str, ...] = ()
    windows_libs: tuple[str, ...] = ()
    posix_standalone_defines: tuple[str, ...] = ()
    posix_include_shims: bool = False
    posix_libs: tuple[str, ...] = ()


TARGETS: tuple[FuzzTarget, ...] = (
    FuzzTarget(
        name="archive_inspector",
        harness="tools/fuzz/fuzz_archive_inspector.cc",
        sources=("components/boring/downloads/archive_inspector.cc",),
    ),
    FuzzTarget(
        name="folder_sync_crypto",
        harness="tools/fuzz/fuzz_folder_sync_crypto.cc",
        sources=("components/boring/folder_copy/folder_sync_crypto.cc",),
        windows_defines=("BORING_FOLDER_SYNC_STANDALONE",),
        windows_libs=("bcrypt.lib",),
        posix_include_shims=True,
        posix_libs=("-lcrypto",),
    ),
    FuzzTarget(
        name="startup_cache",
        harness="tools/fuzz/fuzz_startup_cache.cc",
        sources=("components/boring/adblock/startup_cache.cc",),
    ),
    FuzzTarget(
        name="model_registry",
        harness="tools/fuzz/fuzz_model_registry.cc",
        sources=(
            "components/boring/translate/model_registry.cc",
            "components/boring/translate/language_detector.cc",
        ),
    ),
    FuzzTarget(
        name="session_snapshot",
        harness="tools/fuzz/fuzz_session_snapshot.cc",
        sources=("components/boring/session_guard/session_snapshot.cc",),
    ),
    FuzzTarget(
        name="delta_patch",
        harness="tools/fuzz/fuzz_delta_patch.cc",
        sources=("components/boring/update/delta_patch.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="container_proxy",
        harness="tools/fuzz/fuzz_container_proxy.cc",
        sources=("components/boring/containers/container_proxy.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="binary_inspector",
        harness="tools/fuzz/fuzz_binary_inspector.cc",
        sources=("components/boring/downloads/binary_inspector.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="profile_backup",
        harness="tools/fuzz/fuzz_profile_backup.cc",
        sources=(
            "components/boring/folder_copy/profile_backup.cc",
            "components/boring/folder_copy/folder_sync_crypto.cc",
            "components/boring/sync/pairing_qr.cc",
            "components/boring/sync/self_host_sync_config.cc",
        ),
        windows_defines=("BORING_FOLDER_SYNC_STANDALONE", "BORING_FUZZ_STANDALONE"),
        windows_libs=("bcrypt.lib",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
        posix_include_shims=True,
        posix_libs=("-lcrypto",),
    ),
    FuzzTarget(
        name="bookmarks_html",
        harness="tools/fuzz/fuzz_bookmarks_html.cc",
        sources=("components/boring/importer/bookmarks_html_importer.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="bitb_oauth",
        harness="tools/fuzz/fuzz_bitb_oauth.cc",
        sources=(
            "components/boring/scam/bitb_oauth_guard.cc",
            "components/boring/scam/login_impersonation.cc",
            "components/boring/scam/lookalike_brands.cc",
        ),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="search_bangs",
        harness="tools/fuzz/fuzz_search_bangs.cc",
        sources=("components/boring/search/search_bangs.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="workspace_export",
        harness="tools/fuzz/fuzz_workspace_export.cc",
        sources=(
            "components/boring/workspaces/workspace_export.cc",
            "components/boring/notes/notes_store.cc",
        ),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="link_unwrapper",
        harness="tools/fuzz/fuzz_link_unwrapper.cc",
        sources=("components/boring/privacy/link_unwrapper.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="bookmark_hygiene",
        harness="tools/fuzz/fuzz_bookmark_hygiene.cc",
        sources=("components/boring/bookmarks/bookmark_hygiene.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="named_sessions",
        harness="tools/fuzz/fuzz_named_sessions.cc",
        sources=(
            "components/boring/session_guard/named_sessions_store.cc",
            "components/boring/session_guard/session_snapshot.cc",
        ),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="article_archiver",
        harness="tools/fuzz/fuzz_article_archiver.cc",
        sources=(
            "components/boring/reader/article_archiver.cc",
            "components/boring/reader/reader_prefs.cc",
        ),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="wallet_seed_guard",
        harness="tools/fuzz/fuzz_wallet_seed_guard.cc",
        sources=("components/boring/scam/wallet_seed_guard.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="clickfix_v2",
        harness="tools/fuzz/fuzz_clickfix_v2.cc",
        sources=(
            "components/boring/guards/clickfix_page_guard.cc",
            "components/boring/guards/shell_command.cc",
        ),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="fingerprint_audit",
        harness="tools/fuzz/fuzz_fingerprint_audit.cc",
        sources=("components/boring/privacy/fingerprint_audit.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
    FuzzTarget(
        name="panic_lockdown",
        harness="tools/fuzz/fuzz_panic_lockdown.cc",
        sources=("components/boring/command_palette/panic_lockdown.cc",),
        windows_defines=("BORING_FUZZ_STANDALONE",),
        posix_standalone_defines=("BORING_FUZZ_STANDALONE",),
    ),
)

TARGETS_BY_NAME: dict[str, FuzzTarget] = {t.name: t for t in TARGETS}


def find_compiler(mode: str, explicit: str | None = None) -> str:
    """Locate clang-cl on Windows standalone or clang++ on POSIX/libFuzzer."""
    if explicit:
        return explicit
    if os.name == "nt" and mode == "standalone":
        candidates = [
            Path(
                r"E:\ung-159-112\build\src\third_party\llvm-build\Release+Asserts\bin\clang-cl.exe"
            ),
            Path(
                r"E:\ung-159-58\build\src\third_party\llvm-build\Release+Asserts\bin\clang-cl.exe"
            ),
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        found = shutil.which("clang-cl")
        if found:
            return found
        raise FileNotFoundError("clang-cl.exe not found; pass --compiler explicitly")

    found = shutil.which("clang++")
    if found:
        return found
    raise FileNotFoundError("clang++ not found on PATH; pass --compiler explicitly")


def build_compile_command(
    target: FuzzTarget,
    *,
    mode: str,
    compiler: str,
    out_binary: Path,
) -> list[str]:
    """Construct the compiler command for a single fuzz target."""
    src_files = [
        str(CORE / target.harness),
        *(str(CORE / src) for src in target.sources),
    ]
    is_clang_cl = Path(compiler).stem.lower() == "clang-cl"

    if mode == "libfuzzer":
        cmd = [
            compiler,
            "-std=c++20",
            "-O1",
            "-g",
            "-fno-omit-frame-pointer",
            "-Wall",
            "-Wextra",
            "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
            "-fsanitize=fuzzer,address,undefined",
            f"-I{CORE}",
        ]
        if target.posix_include_shims:
            cmd.append(f"-I{SHIMS_DIR}")
        cmd.extend(src_files)
        cmd.extend(["-o", str(out_binary)])
        cmd.extend(target.posix_libs)
        return cmd

    if is_clang_cl:
        cmd = [
            compiler,
            "/nologo",
            "/std:c++20",
            "/EHsc",
            "/O2",
            "/W3",
            "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
            f"/I{CORE}",
            *(f"/D{macro}" for macro in target.windows_defines),
            *src_files,
            f"/Fe:{out_binary}",
            f"/Fo:{out_binary.parent}{os.sep}",
        ]
        if target.windows_libs:
            cmd.append("/link")
            cmd.extend(target.windows_libs)
        return cmd

    cmd = [
        compiler,
        "-std=c++20",
        "-O1",
        "-g",
        "-Wall",
        "-Wextra",
        "-fsanitize=address,undefined",
        f"-I{CORE}",
        *(f"-D{macro}" for macro in target.posix_standalone_defines),
    ]
    if target.posix_include_shims:
        cmd.append(f"-I{SHIMS_DIR}")
    cmd.extend(src_files)
    cmd.extend(["-o", str(out_binary)])
    cmd.extend(target.posix_libs)
    return cmd


def build_run_command(
    out_binary: Path,
    *,
    mode: str,
    iters: int,
    max_total_time: int,
    max_len: int,
) -> list[str]:
    if mode == "libfuzzer":
        return [
            str(out_binary),
            f"-max_total_time={max_total_time}",
            f"-max_len={max_len}",
            "-timeout=10",
            "-print_final_stats=1",
        ]
    return [str(out_binary), f"--iters={iters}"]


def select_targets(names: list[str] | None) -> list[FuzzTarget]:
    if not names:
        return list(TARGETS)
    selected: list[FuzzTarget] = []
    for name in names:
        if name not in TARGETS_BY_NAME:
            valid = ", ".join(TARGETS_BY_NAME)
            raise ValueError(f"unknown fuzz target {name!r}; expected one of: {valid}")
        selected.append(TARGETS_BY_NAME[name])
    return selected


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Compile and run Boring Browser standalone C++20 fuzz targets."
    )
    ap.add_argument(
        "--mode",
        choices=("standalone", "libfuzzer"),
        default="standalone",
        help="standalone deterministic driver or Linux libFuzzer+ASan+UBSan",
    )
    ap.add_argument(
        "--target",
        action="append",
        dest="targets",
        help="specific target(s) to run (default: all targets)",
    )
    ap.add_argument("--compiler", default=None, help="override compiler path")
    ap.add_argument(
        "--iters",
        type=int,
        default=2000,
        help="mutation iterations per target in standalone mode",
    )
    ap.add_argument(
        "--max-total-time",
        type=int,
        default=30,
        help="max seconds per target in libfuzzer mode",
    )
    ap.add_argument(
        "--max-len",
        type=int,
        default=65536,
        help="max input length in bytes in libfuzzer mode",
    )
    ap.add_argument(
        "--list",
        action="store_true",
        help="list available fuzz targets and exit",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        for t in TARGETS:
            print(t.name)
        return 0

    try:
        targets = select_targets(args.targets)
        compiler = find_compiler(args.mode, args.compiler)
    except (ValueError, FileNotFoundError) as err:
        print(f"run_fuzz: {err}", file=sys.stderr)
        return 2

    exe_suffix = ".exe" if os.name == "nt" else ""
    with tempfile.TemporaryDirectory(prefix="boring-fuzz-") as tmp:
        work = Path(tmp)
        for target in targets:
            target_dir = work / target.name
            target_dir.mkdir(parents=True, exist_ok=True)
            out_bin = target_dir / f"fuzz_{target.name}{exe_suffix}"
            compile_cmd = build_compile_command(
                target,
                mode=args.mode,
                compiler=compiler,
                out_binary=out_bin,
            )
            print(f"[build] {target.name}")
            built = subprocess.run(compile_cmd, check=False)
            if built.returncode != 0:
                print(
                    f"run_fuzz: failed to compile {target.name} (rc={built.returncode})",
                    file=sys.stderr,
                )
                return built.returncode

            run_cmd = build_run_command(
                out_bin,
                mode=args.mode,
                iters=args.iters,
                max_total_time=args.max_total_time,
                max_len=args.max_len,
            )
            print(f"[run]   {target.name}")
            ran = subprocess.run(run_cmd, cwd=target_dir, check=False)
            if ran.returncode != 0:
                print(
                    f"run_fuzz: {target.name} failed (rc={ran.returncode})",
                    file=sys.stderr,
                )
                return ran.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
