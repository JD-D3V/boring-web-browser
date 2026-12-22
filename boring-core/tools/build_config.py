#!/usr/bin/env python3
"""Resolve the active Chromium build tree, patch set, and release version.

Reads the tracked source of truth in boring-core/UPSTREAM_VERSION (and
boring-core/components/boring/core/boring_release.h when computing the default
release version), with optional overrides for manual workflow_dispatch runs.

Writes resolved environment variables to --env-out ($GITHUB_ENV) and/or step
outputs to --github-output ($GITHUB_OUTPUT) so GitHub Actions workflows never
hardcode a Chromium milestone or build tree path.

Usage:
  python boring-core/tools/build_config.py --env-out "$GITHUB_ENV"
  python boring-core/tools/build_config.py --include-release-version \
      --build-tree E:\\ung-159-58 --patch-set 159 --arch arm64
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path, PurePosixPath, PureWindowsPath

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
DEFAULT_UPSTREAM_VERSION = CORE / "UPSTREAM_VERSION"
DEFAULT_RELEASE_HEADER = CORE / "components" / "boring" / "core" / "boring_release.h"
DEFAULT_FALLBACK_TREE = r"E:\ung-159-58"

CONFIG_ERROR = 2

TAG_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)-(\d+)(?:\.(\d+))?$")
PATCH_SET_RE = re.compile(r"^\d+$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$")
RELEASE_LINE_RE = re.compile(
    r"^\s*inline\s+constexpr\s+int\s+kBoringRelease\s*=\s*(\d+)\s*;",
    re.MULTILINE,
)
WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
UNSAFE_PATH_CHARS_RE = re.compile(r"[\r\n\x00-\x1f&|;<>%\"'`$^!]")
TREE_PREFIX = "# tree "

SUPPORTED_ARCHES = ("x64", "arm64")
DEFAULT_ARCH = "x64"
PGO_TARGET_BY_ARCH: dict[str, str] = {
    "x64": "win64",
    "arm64": "win-arm64",
}
PACKAGE_CPU_ARCH_BY_ARCH: dict[str, str] = {
    "x64": "64bit",
    "arm64": "arm",
}
RUST_TARGET_BY_ARCH: dict[str, str] = {
    "x64": "x86_64-pc-windows-msvc",
    "arm64": "aarch64-pc-windows-msvc",
}


class ConfigError(RuntimeError):
    """Raised when build configuration cannot be resolved safely."""


def normalize_arch(raw: str | None) -> str:
    """Validate and normalize a Windows target architecture (x64 or arm64)."""
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return DEFAULT_ARCH
    if cleaned not in SUPPORTED_ARCHES:
        raise ConfigError(
            f"unsupported arch {raw!r}; expected one of {', '.join(SUPPORTED_ARCHES)}"
        )
    return cleaned


def pgo_target_for_arch(arch: str | None = None) -> str:
    """Return Chromium's update_pgo_profiles.py --target name for arch."""
    return PGO_TARGET_BY_ARCH[normalize_arch(arch)]


def package_cpu_arch_for_arch(arch: str | None = None) -> str:
    """Return ungoogled-chromium package.py --cpu-arch value for arch."""
    return PACKAGE_CPU_ARCH_BY_ARCH[normalize_arch(arch)]


def rust_target_for_arch(arch: str | None = None) -> str:
    """Return the Cargo MSVC target triple for arch."""
    return RUST_TARGET_BY_ARCH[normalize_arch(arch)]


def parse_upstream_version(path: Path) -> tuple[str, str, str, str | None]:
    """Return (tag, chromium_version, major, recorded_tree) from UPSTREAM_VERSION."""
    if not path.is_file():
        raise ConfigError(f"UPSTREAM_VERSION file not found: {path}")

    tag: str | None = None
    tree: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith(TREE_PREFIX):
            candidate = line[len(TREE_PREFIX) :].strip()
            if candidate and tree is None:
                tree = candidate
            continue
        if line.startswith("#"):
            continue
        if tag is None:
            if not TAG_RE.fullmatch(line):
                raise ConfigError(f"{path}: {line!r} is not a valid upstream tag")
            tag = line

    if tag is None:
        raise ConfigError(f"{path}: no upstream tag found")

    chromium = tag.split("-", 1)[0]
    major = chromium.split(".", 1)[0]
    return tag, chromium, major, tree


def read_boring_release(path: Path) -> int:
    """Read kBoringRelease from boring_release.h."""
    if not path.is_file():
        raise ConfigError(f"release header not found: {path}")
    found = RELEASE_LINE_RE.findall(path.read_text(encoding="utf-8"))
    if len(found) != 1:
        raise ConfigError(
            f"expected one kBoringRelease line in {path}, found {len(found)}"
        )
    release = int(found[0])
    if release < 1:
        raise ConfigError(f"kBoringRelease must be >= 1, got {release}")
    return release


def normalize_tree_path(raw: str) -> str:
    """Validate and normalize a build tree root path."""
    cleaned = raw.strip()
    if not cleaned:
        raise ConfigError("build tree path is empty")
    if UNSAFE_PATH_CHARS_RE.search(cleaned):
        raise ConfigError(f"build tree path contains unsafe characters: {cleaned!r}")

    if WIN_DRIVE_RE.match(cleaned):
        path_obj = PureWindowsPath(cleaned)
        if len(path_obj.parts) < 2 or ".." in path_obj.parts:
            raise ConfigError(
                f"build tree path must point to a directory under a drive: {cleaned!r}"
            )
        return str(path_obj)

    if cleaned.startswith("/"):
        path_obj = PurePosixPath(cleaned)
        if len(path_obj.parts) < 2 or ".." in path_obj.parts:
            raise ConfigError(
                f"build tree path must point to a non-root directory: {cleaned!r}"
            )
        return str(path_obj)

    raise ConfigError(f"build tree path must be absolute: {cleaned!r}")


def join_tree(tree: str, *parts: str) -> str:
    """Join path segments using the tree's path conventions."""
    if WIN_DRIVE_RE.match(tree):
        return str(PureWindowsPath(tree, *parts))
    return str(PurePosixPath(tree, *parts))


def recorded_tree(upstream_version: Path = DEFAULT_UPSTREAM_VERSION) -> Path | None:
    """Return the '# tree <path>' recorded in UPSTREAM_VERSION, or None."""
    if not upstream_version.is_file():
        return None
    for raw in upstream_version.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith(TREE_PREFIX):
            candidate = line[len(TREE_PREFIX) :].strip()
            if candidate:
                return Path(candidate)
    return None


def tree_root(
    upstream_version: Path = DEFAULT_UPSTREAM_VERSION,
    *,
    use_env: bool = True,
    env: Mapping[str, str] | None = None,
    fallback: str | Path = DEFAULT_FALLBACK_TREE,
) -> Path:
    """Resolve the active Chromium build tree root (e.g. E:\\ung-159-58)."""
    if use_env:
        active_env = os.environ if env is None else env
        from_root = active_env.get("BORING_ROOT", "").strip()
        if from_root:
            return Path(from_root)
    return recorded_tree(upstream_version) or Path(fallback)


def src_dir(
    upstream_version: Path = DEFAULT_UPSTREAM_VERSION,
    *,
    use_env: bool = True,
    env: Mapping[str, str] | None = None,
    fallback: str | Path = DEFAULT_FALLBACK_TREE,
) -> Path:
    """Resolve the active Chromium source directory (<tree>\\build\\src)."""
    if use_env:
        active_env = os.environ if env is None else env
        from_src = active_env.get("BORING_SRC", "").strip()
        if from_src:
            return Path(from_src)
    root = tree_root(upstream_version, use_env=use_env, env=env, fallback=fallback)
    return Path(join_tree(str(root), "build", "src"))


def out_dir(
    upstream_version: Path = DEFAULT_UPSTREAM_VERSION,
    *,
    use_env: bool = True,
    env: Mapping[str, str] | None = None,
    fallback: str | Path = DEFAULT_FALLBACK_TREE,
) -> Path:
    """Resolve the active Chromium build output directory (<src>\\out\\Default)."""
    if use_env:
        active_env = os.environ if env is None else env
        from_out = active_env.get("BORING_OUT", "").strip()
        if from_out:
            candidate = Path(from_out)
            if candidate.is_absolute() or WIN_DRIVE_RE.match(from_out):
                return candidate
            base_src = src_dir(
                upstream_version, use_env=True, env=active_env, fallback=fallback
            )
            return Path(join_tree(str(base_src), from_out))
    base_src = src_dir(upstream_version, use_env=use_env, env=env, fallback=fallback)
    return Path(join_tree(str(base_src), "out", "Default"))


def chromium_version(upstream_version: Path = DEFAULT_UPSTREAM_VERSION) -> str:
    """Return the tracked Chromium version (e.g. '159.0.8154.58')."""
    _, chromium, _, _ = parse_upstream_version(upstream_version)
    return chromium


def chromium_major(upstream_version: Path = DEFAULT_UPSTREAM_VERSION) -> str:
    """Return the tracked Chromium major milestone string (e.g. '159')."""
    _, _, major, _ = parse_upstream_version(upstream_version)
    return major


def version_prefix(upstream_version: Path = DEFAULT_UPSTREAM_VERSION) -> str:
    """Return the tracked MAJOR.MINOR.BUILD. prefix (e.g. '159.0.8154.')."""
    parts = chromium_version(upstream_version).split(".")
    return ".".join(parts[:3]) + "."


def resolve_config(
    upstream_version: Path = DEFAULT_UPSTREAM_VERSION,
    *,
    build_tree: str | None = None,
    patch_set: str | None = None,
    version: str | None = None,
    arch: str | None = None,
    release_header: Path = DEFAULT_RELEASE_HEADER,
    include_release_version: bool = False,
) -> dict[str, str]:
    """Resolve workflow environment variables from UPSTREAM_VERSION + overrides."""
    tag, chromium, major, recorded_tree = parse_upstream_version(upstream_version)

    chosen_tree_raw = (build_tree or "").strip() or (recorded_tree or "").strip()
    if not chosen_tree_raw:
        raise ConfigError(
            f"no '# tree <path>' line in {upstream_version} and no --build-tree override given"
        )
    tree = normalize_tree_path(chosen_tree_raw)

    chosen_patch_set = (patch_set or "").strip() or major
    if not PATCH_SET_RE.fullmatch(chosen_patch_set):
        raise ConfigError(
            f"patch_set must be a Chromium major integer, got {chosen_patch_set!r}"
        )

    chosen_arch = normalize_arch(arch)
    src = join_tree(tree, "build", "src")
    out = join_tree(src, "out", "Default")
    lock = join_tree(tree, "boring-build.lock")

    resolved: dict[str, str] = {
        "UPSTREAM_TAG": tag,
        "UPSTREAM_CHROMIUM": chromium,
        "CHROMIUM_MAJOR": major,
        "PATCH_SET": chosen_patch_set,
        "TARGET_CPU": chosen_arch,
        "BORING_ARCH": chosen_arch,
        "PGO_TARGET": PGO_TARGET_BY_ARCH[chosen_arch],
        "PACKAGE_CPU_ARCH": PACKAGE_CPU_ARCH_BY_ARCH[chosen_arch],
        "RUST_TARGET": RUST_TARGET_BY_ARCH[chosen_arch],
        "UNG": tree,
        "BORING_ROOT": tree,
        "UNG_SRC": src,
        "BORING_SRC": src,
        "OUT": out,
        "BORING_OUT": out,
        "BORING_JOBLOCK": lock,
    }

    override_version = (version or "").strip()
    if include_release_version or override_version:
        if override_version:
            chosen_version = override_version
        else:
            release = read_boring_release(release_header)
            chosen_version = f"{chromium}.{release}"
        if not VERSION_RE.fullmatch(chosen_version):
            raise ConfigError(
                f"version {chosen_version!r} must match <chromium>.<kBoringRelease>[-suffix]"
            )
        resolved["VERSION"] = chosen_version

    for key, value in resolved.items():
        if "\n" in value or "\r" in value:
            raise ConfigError(f"resolved value for {key} contains a newline")

    return resolved


def write_kv_file(
    path: Path, values: dict[str, str], *, lowercase_keys: bool = False
) -> None:
    """Append NAME=value lines to a GITHUB_ENV or GITHUB_OUTPUT file."""
    with open(path, "a", encoding="utf-8", newline="\n") as handle:
        for key, value in values.items():
            out_key = key.lower() if lowercase_keys else key
            if any(ch in out_key for ch in ("\r", "\n", "=")) or any(
                ch in value for ch in ("\r", "\n")
            ):
                raise ConfigError(f"refusing to write unsafe entry for {out_key!r}")
            handle.write(f"{out_key}={value}\n")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Resolve active Chromium build tree and version from UPSTREAM_VERSION."
    )
    ap.add_argument(
        "--upstream-version",
        type=Path,
        default=DEFAULT_UPSTREAM_VERSION,
        help="Path to boring-core/UPSTREAM_VERSION",
    )
    ap.add_argument(
        "--release-header",
        type=Path,
        default=DEFAULT_RELEASE_HEADER,
        help="Path to boring_release.h (used when --include-release-version is set)",
    )
    ap.add_argument(
        "--build-tree",
        default=None,
        help="Optional build tree root override (e.g. E:\\ung-159-58)",
    )
    ap.add_argument(
        "--patch-set",
        default=None,
        help="Optional patch-set major override (defaults to Chromium major in UPSTREAM_VERSION)",
    )
    ap.add_argument(
        "--version",
        default=None,
        help="Optional release version override (<chromium>.<kBoringRelease>[-suffix])",
    )
    ap.add_argument(
        "--arch",
        default=None,
        help="Target Windows architecture: x64 (default) or arm64",
    )
    ap.add_argument(
        "--include-release-version",
        action="store_true",
        help="Emit VERSION from --version or <UPSTREAM_CHROMIUM>.<kBoringRelease>",
    )
    ap.add_argument(
        "--env-out",
        type=Path,
        default=None,
        help="Append UPPERCASE=value entries to this file (e.g. $GITHUB_ENV)",
    )
    ap.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Append lowercase=value entries to this file (e.g. $GITHUB_OUTPUT)",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print resolved values as JSON instead of KEY=value lines",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    try:
        resolved = resolve_config(
            args.upstream_version,
            build_tree=args.build_tree,
            patch_set=args.patch_set,
            version=args.version,
            arch=args.arch,
            release_header=args.release_header,
            include_release_version=args.include_release_version,
        )
        if args.env_out:
            write_kv_file(args.env_out, resolved, lowercase_keys=False)
        if args.github_output:
            write_kv_file(args.github_output, resolved, lowercase_keys=True)
    except (ConfigError, OSError) as err:
        print(f"build_config: {err}", file=sys.stderr)
        return CONFIG_ERROR

    if args.as_json:
        print(json.dumps(resolved, indent=2))
    else:
        for key, value in resolved.items():
            print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
