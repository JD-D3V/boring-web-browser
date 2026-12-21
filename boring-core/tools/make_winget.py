#!/usr/bin/env python3
"""Write the winget manifests for a release from a release folder, checksums, or flags.

Examples:
  python make_winget.py --release-dir E:\\tmp\\release [--release-date 2026-12-18]
  python make_winget.py --checksums E:\\tmp\\SHA256SUMS.txt --release-date 2026-12-18
  python make_winget.py --from-repo --sha256 <64-hex> --release-date 2026-12-18
  python make_winget.py --version 159.0.8154.112.1 --sha256 <64-hex>

With --release-dir, the folder is what rename_release.py wrote: one
<ID>_<chromium>.<release>_installer_x64.exe and SHA256SUMS.txt. The version
comes from the installer's name and the hash is computed from its bytes and
checked against SHA256SUMS.txt (which must exist).

The three manifest files are copied from the newest version folder under
packaging/winget/manifests/j/JD-D3V/BoringBrowser (or from --template) into a
folder named after the version, filling PackageVersion, InstallerUrl,
InstallerSha256, DisplayVersion (Chromium's 4-part version), ReleaseNotesUrl,
and ReleaseDate (when given). Everything else, comments included, is kept.
Run it again on a rebuilt release and only InstallerSha256 changes.

Nothing is uploaded or submitted to microsoft/winget-pkgs.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import re
import sys
from pathlib import Path

from product_name import ID
from rename_release import DEFAULT_RELEASE_HEADER, read_boring_release

REPO = Path(__file__).resolve().parents[2]
MANIFESTS = REPO / "packaging" / "winget" / "manifests"
UPSTREAM_VERSION_FILE = REPO / "boring-core" / "UPSTREAM_VERSION"
PACKAGE_ID = "JD-D3V.BoringBrowser"
PACKAGE_DIR = Path("j", "JD-D3V", "BoringBrowser")
RELEASES = "https://github.com/JD-D3V/boring-web-browser/releases"

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+\.\d+$")
CHROMIUM_TAG_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)(?:-.+)?$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
INSTALLER_RE = re.compile(
    rf"^{re.escape(ID)}_(\d+\.\d+\.\d+\.\d+\.\d+)_installer_x64\.exe$"
)


def fail(message: object) -> int:
    print(f"make_winget: {message}", file=sys.stderr)
    return 1


def version_key(name: str) -> tuple[int, ...]:
    if not VERSION_RE.fullmatch(name):
        raise ValueError(f"not a 5-part Boring Browser version: {name!r}")
    return tuple(int(part) for part in name.split("."))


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
    return cleaned.upper()


def read_upstream_chromium_version(
    upstream_file: Path = UPSTREAM_VERSION_FILE,
) -> str:
    """Read the 4-part Chromium version from boring-core/UPSTREAM_VERSION."""
    for raw in upstream_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = CHROMIUM_TAG_RE.fullmatch(line)
        if not match:
            raise ValueError(f"unrecognized upstream tag {line!r} in {upstream_file}")
        return match.group(1)
    raise ValueError(f"no upstream tag found in {upstream_file}")


def read_repo_version(
    upstream_file: Path = UPSTREAM_VERSION_FILE,
    release_header: Path = DEFAULT_RELEASE_HEADER,
) -> str:
    """Return the active <chromium>.<kBoringRelease> tracked by the repo."""
    chromium = read_upstream_chromium_version(upstream_file)
    release = read_boring_release(release_header)
    return validate_version(f"{chromium}.{release}")


def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_checksums_file(
    sums_path: Path, expected_version: str | None = None
) -> tuple[str, str]:
    """Read (version, UPPER_SHA256) for the installer from SHA256SUMS.txt."""
    if not sums_path.is_file():
        raise ValueError(f"no checksums file at {sums_path}")
    matches: list[tuple[str, str]] = []
    for raw in sums_path.read_text(encoding="utf-8").splitlines():
        parts = raw.strip().split()
        if len(parts) < 2:
            continue
        digest, name = parts[0], parts[-1].lstrip("*")
        name = Path(name).name
        found = INSTALLER_RE.fullmatch(name)
        if not found:
            continue
        version = found.group(1)
        if expected_version is not None and version != expected_version:
            continue
        matches.append((version, validate_sha256(digest)))
    if len(matches) != 1:
        label = (
            f"{ID}_{expected_version}_installer_x64.exe"
            if expected_version
            else f"{ID}_<version>_installer_x64.exe"
        )
        raise ValueError(
            f"expected one {label} entry in {sums_path}, found {len(matches)}"
        )
    return matches[0]


def set_field(
    text: str, key: str, value: str, *, insert_before: str | None = None
) -> str:
    """Replace the value of the one `key:` line, keeping its indent.

    With insert_before, a missing key is added as a top-level line just above
    that top-level key instead.
    """
    pattern = re.compile(rf"^(\s*-?\s*{re.escape(key)}:)[ \t]*\S.*$", re.M)
    found = pattern.findall(text)
    if len(found) == 1:
        return pattern.sub(lambda m: f"{m.group(1)} {value}", text)
    if not found and insert_before:
        anchor = re.compile(rf"^{re.escape(insert_before)}:", re.M)
        if len(anchor.findall(text)) == 1:
            return anchor.sub(lambda m: f"{key}: {value}\n{m.group(0)}", text)
    raise ValueError(f"expected one {key}: line, found {len(found)}")


def drop_field(text: str, key: str) -> str:
    """Remove a top-level `key: ...` line if present."""
    return re.sub(rf"^{re.escape(key)}:[ \t]*\S.*\r?\n", "", text, flags=re.M)


def find_installer(release_dir: Path) -> tuple[Path, str]:
    found = [
        p
        for p in release_dir.iterdir()
        if p.is_file() and INSTALLER_RE.fullmatch(p.name)
    ]
    if len(found) != 1:
        names = ", ".join(sorted(p.name for p in found)) or "none"
        raise ValueError(
            f"expected one {ID}_<version>_installer_x64.exe, found {names}"
        )
    match = INSTALLER_RE.fullmatch(found[0].name)
    assert match is not None
    return found[0], match.group(1)


def checked_sha256(installer: Path) -> str:
    sha = sha256_of_file(installer).upper()
    sums = installer.parent / "SHA256SUMS.txt"
    if not sums.is_file():
        raise ValueError(f"no SHA256SUMS.txt next to {installer.name}")
    listed = [
        line.split()[0].upper()
        for line in sums.read_text(encoding="utf-8").splitlines()
        if line.split()[1:]
        and Path(line.split()[-1].lstrip("*")).name == installer.name
    ]
    if listed != [sha]:
        raise ValueError(
            f"SHA256SUMS.txt says {listed} for {installer.name}, the file is {sha}"
        )
    return sha


def newest_manifest_dir(package_dir: Path) -> Path:
    folders = [
        p for p in package_dir.iterdir() if p.is_dir() and VERSION_RE.fullmatch(p.name)
    ]
    if not folders:
        raise ValueError(f"no existing manifest folders under {package_dir}")
    return max(folders, key=lambda p: version_key(p.name))


def fill(
    template_dir: Path,
    out_dir: Path,
    version: str,
    sha: str,
    release_date: str | None,
) -> None:
    version = validate_version(version)
    sha = validate_sha256(sha)
    chromium = version.rsplit(".", 1)[0]
    url = f"{RELEASES}/download/v{version}/{ID}_{version}_installer_x64.exe"
    same_version = template_dir.resolve() == out_dir.resolve()
    texts: dict[str, str] = {}
    for suffix in ("", ".installer", ".locale.en-US"):
        name = f"{PACKAGE_ID}{suffix}.yaml"
        text = (template_dir / name).read_text(encoding="utf-8")
        text = set_field(text, "PackageVersion", version)
        if suffix == ".installer":
            text = set_field(text, "InstallerUrl", url)
            text = set_field(text, "InstallerSha256", sha)
            text = set_field(text, "DisplayVersion", chromium)
            if release_date:
                text = set_field(
                    text, "ReleaseDate", release_date, insert_before="Installers"
                )
            elif not same_version:
                text = drop_field(text, "ReleaseDate")
        if suffix == ".locale.en-US":
            text = set_field(text, "ReleaseNotesUrl", f"{RELEASES}/tag/v{version}")
        texts[name] = text
    # Written only once all three filled cleanly.
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, text in texts.items():
        (out_dir / name).write_text(text, encoding="utf-8", newline="\n")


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
        installer, version = find_installer(args.release_dir)
        if requested_version and version != requested_version:
            raise ValueError(
                f"release folder has {version}, expected {requested_version}"
            )
        return version, checked_sha256(installer)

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
        help="rename_release.py output folder with installer + SHA256SUMS.txt",
    )
    parser.add_argument(
        "--checksums",
        type=Path,
        help="SHA256SUMS.txt file containing the release installer hash",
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
        help="explicit 64-hex installer SHA-256 (requires --version or --from-repo)",
    )
    parser.add_argument("--manifests", type=Path, default=MANIFESTS)
    parser.add_argument("--template", type=Path, help="version folder to copy from")
    parser.add_argument(
        "--release-date", help="YYYY-MM-DD, the day the release went public"
    )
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
        if args.release_date:
            datetime.date.fromisoformat(args.release_date)
        version, sha = resolve_inputs(args)
        package = args.manifests / PACKAGE_DIR
        out_dir = package / version
        template = args.template
        if template is None:
            template = out_dir if out_dir.is_dir() else newest_manifest_dir(package)
        fill(template, out_dir, version, sha, args.release_date)
    except (OSError, ValueError, RuntimeError) as error:
        return fail(error)
    print(f"{out_dir}\n  version {version}\n  sha256  {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
