#!/usr/bin/env python3
"""Generate a Scoop manifest for Boring Browser from a release folder, checksums, or flags.

Examples:
  python packaging/scoop/make_scoop.py --release-dir E:\\tmp\\release
  python packaging/scoop/make_scoop.py --checksums E:\\tmp\\SHA256SUMS.txt --out dist\\boring-browser.json
  python packaging/scoop/make_scoop.py --from-repo --sha256 <64-hex> --out dist\\boring-browser.json
  python packaging/scoop/make_scoop.py --version 159.0.8154.58.1 --sha256 <64-hex>

Scoop installs the portable zip (BoringBrowser_<version>_windows_x64.zip),
extracts its single top-level directory, exposes `boring-browser` on PATH,
and creates a Start Menu shortcut for `chrome.exe`.

Nothing is uploaded or submitted to any Scoop bucket.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
TOOLS = REPO / "boring-core" / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from product_name import ID  # noqa: E402
from rename_release import DEFAULT_RELEASE_HEADER, read_boring_release  # noqa: E402

DEFAULT_TEMPLATE = HERE / "boring-browser.template.json"
DEFAULT_OUT = HERE / "boring-browser.json"
UPSTREAM_VERSION_FILE = REPO / "boring-core" / "UPSTREAM_VERSION"
RELEASES = "https://github.com/JD-D3V/boring-web-browser/releases"

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+\.\d+$")
CHROMIUM_TAG_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)(?:-.+)?$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ZIP_RE = re.compile(rf"^{re.escape(ID)}_(\d+\.\d+\.\d+\.\d+\.\d+)_windows_x64\.zip$")


def fail(message: object) -> int:
    print(f"make_scoop: {message}", file=sys.stderr)
    return 1


def validate_version(version: str) -> str:
    cleaned = version.strip()
    if not VERSION_RE.fullmatch(cleaned):
        raise ValueError(
            f"invalid version {version!r} (expected <major>.<minor>.<build>.<patch>.<release>)"
        )
    return cleaned


def validate_sha256(sha: str) -> str:
    cleaned = sha.strip()
    if not SHA256_RE.fullmatch(cleaned):
        raise ValueError(f"invalid SHA-256 {sha!r} (expected 64 hex characters)")
    return cleaned.lower()


def read_repo_version(
    upstream_file: Path = UPSTREAM_VERSION_FILE,
    release_header: Path = DEFAULT_RELEASE_HEADER,
) -> str:
    """Return the active <chromium>.<kBoringRelease> tracked by the repo."""
    chromium: str | None = None
    for raw in upstream_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = CHROMIUM_TAG_RE.fullmatch(line)
        if not match:
            raise ValueError(f"unrecognized upstream tag {line!r} in {upstream_file}")
        chromium = match.group(1)
        break
    if chromium is None:
        raise ValueError(f"no upstream tag found in {upstream_file}")
    release = read_boring_release(release_header)
    return validate_version(f"{chromium}.{release}")


def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


def find_zip(release_dir: Path) -> tuple[Path, str]:
    found = [
        p for p in release_dir.iterdir() if p.is_file() and ZIP_RE.fullmatch(p.name)
    ]
    if len(found) != 1:
        names = ", ".join(sorted(p.name for p in found)) or "none"
        raise ValueError(f"expected one {ID}_<version>_windows_x64.zip, found {names}")
    match = ZIP_RE.fullmatch(found[0].name)
    assert match is not None
    return found[0], match.group(1)


def checked_sha256(zip_path: Path) -> str:
    sha = sha256_of_file(zip_path)
    sums = zip_path.parent / "SHA256SUMS.txt"
    if not sums.is_file():
        raise ValueError(f"no SHA256SUMS.txt next to {zip_path.name}")
    listed = [
        line.split()[0].lower()
        for line in sums.read_text(encoding="utf-8").splitlines()
        if line.split()[1:] and Path(line.split()[-1].lstrip("*")).name == zip_path.name
    ]
    if listed != [sha]:
        raise ValueError(
            f"SHA256SUMS.txt says {listed} for {zip_path.name}, the file is {sha}"
        )
    return sha


def parse_checksums_file(
    sums_path: Path, expected_version: str | None = None
) -> tuple[str, str]:
    """Read (version, lower_sha256) for the portable zip from SHA256SUMS.txt."""
    if not sums_path.is_file():
        raise ValueError(f"no checksums file at {sums_path}")
    matches: list[tuple[str, str]] = []
    for raw in sums_path.read_text(encoding="utf-8").splitlines():
        parts = raw.strip().split()
        if len(parts) < 2:
            continue
        digest, name = parts[0], Path(parts[-1].lstrip("*")).name
        found = ZIP_RE.fullmatch(name)
        if not found:
            continue
        version = found.group(1)
        if expected_version is not None and version != expected_version:
            continue
        matches.append((version, validate_sha256(digest)))
    if len(matches) != 1:
        label = (
            f"{ID}_{expected_version}_windows_x64.zip"
            if expected_version
            else f"{ID}_<version>_windows_x64.zip"
        )
        raise ValueError(
            f"expected one {label} entry in {sums_path}, found {len(matches)}"
        )
    return matches[0]


def render_manifest(template_path: Path, version: str, sha256: str) -> dict[str, Any]:
    """Fill the Scoop template JSON with a validated version and zip SHA-256."""
    version = validate_version(version)
    sha256 = validate_sha256(sha256)
    manifest = json.loads(template_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError(f"Scoop template {template_path} must be a JSON object")
    arch = manifest.get("architecture")
    if not isinstance(arch, dict) or not isinstance(arch.get("64bit"), dict):
        raise ValueError(
            f"Scoop template {template_path} is missing architecture.64bit"
        )

    zip_stem = f"{ID}_{version}_windows_x64"
    manifest["version"] = version
    arch["64bit"]["url"] = f"{RELEASES}/download/v{version}/{zip_stem}.zip"
    arch["64bit"]["hash"] = sha256
    arch["64bit"]["extract_dir"] = zip_stem

    serialized = json.dumps(manifest)
    for token in ("__VERSION__", "__SHA256__"):
        if token in serialized:
            raise ValueError(f"unreplaced template placeholder {token} in output")
    return manifest


def write_manifest(manifest: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(manifest, indent=4) + "\n"
    out_path.write_text(text, encoding="utf-8", newline="\n")


def resolve_inputs(args: argparse.Namespace) -> tuple[str, str]:
    sources = sum(bool(x) for x in (args.release_dir, args.checksums, args.sha256))
    if sources != 1:
        raise ValueError("pass exactly one of --release-dir, --checksums, or --sha256")
    if args.version and args.from_repo:
        raise ValueError("pass either --version or --from-repo, not both")

    requested_version: str | None = None
    if args.version:
        requested_version = validate_version(args.version)
    elif args.from_repo:
        requested_version = read_repo_version(
            args.upstream_version, args.release_header
        )

    if args.release_dir:
        zip_path, version = find_zip(args.release_dir)
        if requested_version and version != requested_version:
            raise ValueError(
                f"release folder has {version}, expected {requested_version}"
            )
        return version, checked_sha256(zip_path)

    if args.checksums:
        return parse_checksums_file(args.checksums, expected_version=requested_version)

    if not requested_version:
        raise ValueError("--sha256 requires --version or --from-repo")
    return requested_version, validate_sha256(args.sha256)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--release-dir",
        type=Path,
        help="rename_release.py output folder with portable zip + SHA256SUMS.txt",
    )
    parser.add_argument(
        "--checksums",
        type=Path,
        help="SHA256SUMS.txt file containing the portable zip hash",
    )
    parser.add_argument(
        "--version",
        help="explicit 5-part version (<chromium>.<kBoringRelease>), or cross-check",
    )
    parser.add_argument(
        "--from-repo",
        action="store_true",
        help="read active version from boring-core/UPSTREAM_VERSION + boring_release.h",
    )
    parser.add_argument(
        "--sha256",
        help="explicit 64-hex portable zip SHA-256 (requires --version or --from-repo)",
    )
    parser.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--upstream-version",
        type=Path,
        default=UPSTREAM_VERSION_FILE,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--release-header",
        type=Path,
        default=DEFAULT_RELEASE_HEADER,
        help=argparse.SUPPRESS,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        version, sha = resolve_inputs(args)
        manifest = render_manifest(args.template, version, sha)
        write_manifest(manifest, args.out)
    except (OSError, ValueError, RuntimeError) as error:
        return fail(error)
    print(f"{args.out}\n  version {version}\n  sha256  {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
