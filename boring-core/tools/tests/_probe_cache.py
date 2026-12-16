"""Compile-and-cache helper for standalone C++ unit test probes.

Eight unit tests compile small Chromium-free C++ probes with MSVC (cl.exe) to
exercise real production C++ rules directly. Re-running vcvars64.bat and cl.exe
into a fresh temp dir on every test run burns most of the unit suite's wall
time.

This module:
  1. Hashes the probe + all transitively #included local .cc/.h/.inc files,
     compiler flags, and compiler version/path into a SHA-256 key.
  2. Returns the cached .exe immediately on a cache hit without spawning
     vcvars64.bat or cl.exe.
  3. On a miss, captures the vcvars64.bat environment once per Python process,
     invokes cl.exe directly into a unique per-PID temp dir, and atomically
     renames the linked .exe into the cache (safe under pytest -n auto).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]

DEFAULT_FLAGS = ("/nologo", "/EHsc", "/std:c++20", "/W3", "/O1")
CACHE_FORMAT_VERSION = b"boring-probe-cache-v1\0"

_VCVARS_CANDIDATES = (
    r"C:\Program Files\Microsoft Visual Studio\2022\Community"
    r"\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
    r"\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Professional"
    r"\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
    r"\VC\Auxiliary\Build\vcvars64.bat",
)

_INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)

_ENV_LOCK = threading.Lock()
_VCVARS_ENV_CACHE: dict[str, tuple[dict[str, str], str]] = {}


def find_vcvars() -> str | None:
    """Return the path to vcvars64.bat if Visual Studio 2022 is installed."""
    override = os.environ.get("BORING_VCVARS")
    if override and os.path.isfile(override):
        return override
    for candidate in _VCVARS_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    vswhere = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
    if os.path.isfile(vswhere):
        try:
            res = subprocess.run(
                [
                    vswhere,
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property",
                    "installationPath",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            install_dir = res.stdout.strip()
            if res.returncode == 0 and install_dir:
                candidate = os.path.join(
                    install_dir, "VC", "Auxiliary", "Build", "vcvars64.bat"
                )
                if os.path.isfile(candidate):
                    return candidate
        except OSError:
            pass
    return None


def cache_dir() -> Path:
    """Return (and ensure) the probe binary cache directory."""
    override = os.environ.get("BORING_PROBE_CACHE")
    if override:
        path = Path(override)
    elif Path(r"E:\tmp").is_dir():
        path = Path(r"E:\tmp") / "boring-probe-cache"
    else:
        path = Path(tempfile.gettempdir()) / "boring-probe-cache"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _compiler_identity(vcvars: str) -> str:
    """Cheaply identify the MSVC compiler path and version without spawning cmd."""
    vcvars_path = Path(vcvars).resolve()
    vc_dir = vcvars_path.parents[2]  # ...\VC
    default_ver_file = vcvars_path.parent / "Microsoft.VCToolsVersion.default.txt"
    if default_ver_file.is_file():
        ver = default_ver_file.read_text(encoding="utf-8", errors="ignore").strip()
        cl_exe = vc_dir / "Tools" / "MSVC" / ver / "bin" / "Hostx64" / "x64" / "cl.exe"
        if cl_exe.is_file():
            st = cl_exe.stat()
            return f"{vcvars_path}|{ver}|{cl_exe}|{st.st_size}|{st.st_mtime_ns}"
    st = vcvars_path.stat()
    return f"{vcvars_path}|{st.st_size}|{st.st_mtime_ns}"


def _vcvars_env(vcvars: str) -> tuple[dict[str, str], str]:
    """Capture the vcvars64.bat environment once per Python process."""
    key = os.path.normcase(os.path.abspath(vcvars))
    cached = _VCVARS_ENV_CACHE.get(key)
    if cached is not None:
        return cached
    with _ENV_LOCK:
        cached = _VCVARS_ENV_CACHE.get(key)
        if cached is not None:
            return cached
        cmd = f'cmd /d /c ""{vcvars}" >nul && set"'
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if done.returncode != 0:
            raise AssertionError(f"vcvars64.bat failed:\n{done.stdout}{done.stderr}")
        env: dict[str, str] = {}
        for line in done.stdout.splitlines():
            if "=" in line and not line.startswith("="):
                k, v = line.split("=", 1)
                env[k] = v
        path_val = next((v for k, v in env.items() if k.upper() == "PATH"), "")
        cl_exe = shutil.which("cl", path=path_val)
        if not cl_exe:
            raise AssertionError("cl.exe not found on PATH after vcvars64.bat")
        result = (env, cl_exe)
        _VCVARS_ENV_CACHE[key] = result
        return result


def collect_dependencies(
    sources: list[Path],
    include_dirs: list[Path],
    extra_deps: list[Path] = (),
) -> list[tuple[Path, bytes]]:
    """Collect sources, extra_deps, and all transitively #included local files."""
    inc_paths = [Path(d).resolve() for d in include_dirs]
    seen: dict[str, tuple[Path, bytes]] = {}
    queue = [Path(s).resolve() for s in (*sources, *extra_deps)]
    while queue:
        path = queue.pop()
        norm = os.path.normcase(str(path))
        if norm in seen or not path.is_file():
            continue
        data = path.read_bytes()
        seen[norm] = (path, data)
        text = data.decode("utf-8", errors="ignore")
        for match in _INCLUDE_RE.finditer(text):
            rel = match.group(1)
            for cand in (path.parent / rel, *(d / rel for d in inc_paths)):
                if cand.is_file():
                    queue.append(cand.resolve())
                    break
    return [seen[k] for k in sorted(seen)]


def _rel_label(path: Path, roots: list[Path]) -> str:
    for root in roots:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            continue
    return path.name


def cache_key(
    vcvars: str,
    sources: list[Path],
    include_dirs: list[Path],
    flags: tuple[str, ...],
    extra_deps: list[Path] = (),
) -> str:
    """Compute SHA-256 over compiler identity, flags, sources, and local headers."""
    h = hashlib.sha256(CACHE_FORMAT_VERSION)
    h.update(_compiler_identity(vcvars).encode("utf-8"))
    h.update(b"\0flags\0")
    for flag in flags:
        h.update(flag.encode("utf-8"))
        h.update(b"\0")
    roots = [Path(d).resolve() for d in include_dirs]
    h.update(b"\0sources\0")
    for src in sources:
        h.update(_rel_label(Path(src).resolve(), roots).encode("utf-8"))
        h.update(b"\0")
    h.update(b"\0files\0")
    for path, data in collect_dependencies(sources, include_dirs, extra_deps):
        h.update(_rel_label(path, roots).encode("utf-8"))
        h.update(b"\0")
        h.update(str(len(data)).encode("ascii"))
        h.update(b"\0")
        h.update(data)
        h.update(b"\0")
    return h.hexdigest()


def build_probe(
    name: str,
    sources: list[str | os.PathLike[str]],
    *,
    include_dirs: list[str | os.PathLike[str]] | None = None,
    extra_flags: tuple[str, ...] = (),
    extra_deps: list[str | os.PathLike[str]] = (),
) -> str:
    """Compile (or reuse cached) probe executable and return its path.

    Raises unittest.SkipTest if Visual Studio 2022 is not installed.
    """
    vcvars = find_vcvars()
    if not vcvars:
        raise unittest.SkipTest("Visual Studio 2022 is not installed here")

    src_paths = [Path(s).resolve() for s in sources]
    inc_paths = [
        Path(d).resolve()
        for d in (include_dirs if include_dirs is not None else [CORE])
    ]
    dep_paths = [Path(d).resolve() for d in extra_deps]
    flags = (*DEFAULT_FLAGS, *extra_flags)

    digest = cache_key(vcvars, src_paths, inc_paths, flags, dep_paths)
    cdir = cache_dir()
    cached_exe = cdir / f"{name}-{digest[:24]}.exe"
    if cached_exe.is_file() and cached_exe.stat().st_size > 0:
        return str(cached_exe)

    env, cl_exe = _vcvars_env(vcvars)
    workdir = Path(tempfile.mkdtemp(prefix=f"{name}-{os.getpid()}-", dir=cdir))
    try:
        tmp_exe = workdir / f"{name}-{os.getpid()}.exe"
        cmd = [
            cl_exe,
            *flags,
            *[arg for inc in inc_paths for arg in ("/I", str(inc))],
            f"/Fo{workdir}{os.sep}",
            f"/Fe{tmp_exe}",
            *[str(s) for s in src_paths],
        ]
        done = subprocess.run(
            cmd,
            cwd=str(workdir),
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        if done.returncode != 0 or not tmp_exe.is_file():
            raise AssertionError(f"{name} did not compile:\n{done.stdout}{done.stderr}")

        for attempt in range(5):
            try:
                os.rename(tmp_exe, cached_exe)
                break
            except FileExistsError:
                break
            except PermissionError:
                if cached_exe.is_file() and cached_exe.stat().st_size > 0:
                    break
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    return str(cached_exe)
