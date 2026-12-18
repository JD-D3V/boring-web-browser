@echo off
rem Build the browser (or explicit ninja targets), with the Visual Studio environment in place.
rem Usage: build_chrome.bat [extra ninja flags and/or targets]
rem   No explicit targets -> builds "chrome" only (does not append chromedriver).
rem   Explicit targets (e.g. mini_installer, debounce_test, chrome chromedriver) -> passed as-is.
rem Only ever run one of these at a time against the build tree.
rem
rem BORING_SRC picks the source tree (default from UPSTREAM_VERSION or E:\ung-159-58\build\src).
rem BORING_OUT picks the output directory (default out\Default; e.g. out\Dev).
setlocal
set "TOOLS_DIR=%~dp0"

if "%BORING_SRC%"=="" (
  if exist "%TOOLS_DIR%..\UPSTREAM_VERSION" (
    for /f "usebackq tokens=1,2,* delims= " %%A in ("%TOOLS_DIR%..\UPSTREAM_VERSION") do (
      if "%%A"=="#" if "%%B"=="tree" set "BORING_SRC=%%C\build\src"
    )
  )
)
if "%BORING_SRC%"=="" set BORING_SRC=E:\ung-159-58\build\src
if "%BORING_OUT%"=="" set BORING_OUT=out\Default
if "%SCCACHE_DIR%"=="" set SCCACHE_DIR=E:\sccache

set "ALL_ARGS=%*"
set HAS_TARGET=0
set SKIP_NEXT=0
:scan_args
if "%~1"=="" goto scan_done
if "%SKIP_NEXT%"=="1" (
  set SKIP_NEXT=0
  shift
  goto scan_args
)
set "ARG=%~1"
if "%ARG%"=="-j" set SKIP_NEXT=1
if "%ARG%"=="-k" set SKIP_NEXT=1
if "%ARG%"=="-l" set SKIP_NEXT=1
if "%ARG%"=="-f" set SKIP_NEXT=1
if "%ARG%"=="-C" set SKIP_NEXT=1
if "%ARG%"=="-d" set SKIP_NEXT=1
if "%ARG%"=="-w" set SKIP_NEXT=1
if "%ARG%"=="-t" (
  set SKIP_NEXT=1
  set HAS_TARGET=1
)
if "%ARG:~0,2%"=="-t" set HAS_TARGET=1
if "%ARG%"=="--version" set HAS_TARGET=1
if "%ARG%"=="--help" set HAS_TARGET=1
if "%ARG%"=="-h" set HAS_TARGET=1
if not "%ARG:~0,1%"=="-" set HAS_TARGET=1
shift
goto scan_args
:scan_done

rem A stripped PATH loses vswhere, which vcvars64 shells out to.
set PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;%PATH%
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
set TMP=E:\tmp
set TEMP=E:\tmp
set DEPOT_TOOLS_WIN_TOOLCHAIN=0
set PATH=%LOCALAPPDATA%\Microsoft\WinGet\Links;%PATH%
cd /d "%BORING_SRC%" || exit /b 1

rem Use the ninja inside the tree. A newer ninja on PATH deletes the tree's
rem .ninja_log and forces a full rebuild. ninja_guard.py picks the right
rem one and refuses if the log version would clash.
set BORING_NINJA=
for /f "delims=" %%N in ('python "%TOOLS_DIR%ninja_guard.py" "%BORING_OUT%"') do set BORING_NINJA=%%N
if "%BORING_NINJA%"=="" (
  echo build_chrome: no ninja chosen, not building.
  exit /b 1
)
if "%HAS_TARGET%"=="1" (
  "%BORING_NINJA%" -C "%BORING_OUT%" %ALL_ARGS%
) else (
  "%BORING_NINJA%" -C "%BORING_OUT%" %ALL_ARGS% chrome
)
exit /b %ERRORLEVEL%
