@echo off
rem Write <out>\args.gn, bootstrap gn, run gn gen and build bindgen,
rem for a tree prepared by stage_upstream.py.
rem
rem Usage:
rem   set BORING_ROOT=E:\ung-158-107 && gn_setup.bat
rem   gn_setup.bat --dev           (component build in out\Dev, never touches out\Default)
rem   gn_setup.bat --dev-static    (non-ThinLTO static build in out\Dev)
rem
rem BORING_OUT selects the output directory (default out\Default; forced to
rem out\Dev in --dev / --dev-static if unset or pointing at Default).
rem
rem Careful: gn gen rewrites toolchain.ninja, and everything downstream
rem of it rebuilds. Do not run this against out\Default after it has linked
rem unless the args really changed.
setlocal

set DEV_MODE=0
set DEV_COMPONENT=true
:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--dev" (
  set DEV_MODE=1
  set DEV_COMPONENT=true
  shift
  goto parse_args
)
if /i "%~1"=="--dev-static" (
  set DEV_MODE=1
  set DEV_COMPONENT=false
  shift
  goto parse_args
)
echo gn_setup: unknown argument "%~1"
exit /b 2
:args_done

if "%BORING_ROOT%"=="" (
  if exist "%~dp0..\UPSTREAM_VERSION" (
    for /f "usebackq tokens=1,2,* delims= " %%A in ("%~dp0..\UPSTREAM_VERSION") do (
      if "%%A"=="#" if "%%B"=="tree" set "BORING_ROOT=%%C"
    )
  )
)
if "%BORING_ROOT%"=="" set BORING_ROOT=E:\ung-158-107
set "SRC=%BORING_ROOT%\build\src"

if "%DEV_MODE%"=="1" (
  set "OUT_DIR=out\Dev"
  if not "%BORING_OUT%"=="" (
    for %%I in ("%BORING_OUT%") do set "OUT_LEAF=%%~nxI"
  )
) else (
  if "%BORING_OUT%"=="" (
    set "OUT_DIR=out\Default"
  ) else (
    set "OUT_DIR=%BORING_OUT%"
  )
)
if "%DEV_MODE%"=="1" if not "%BORING_OUT%"=="" if /i not "%OUT_LEAF%"=="Default" (
  set "OUT_DIR=%BORING_OUT%"
)

set PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;%PATH%
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
set TMP=E:\tmp
set TEMP=E:\tmp
set DEPOT_TOOLS_WIN_TOOLCHAIN=0
set PATH=%LOCALAPPDATA%\Microsoft\WinGet\Links;%PATH%

set USE_SCCACHE=0
if "%DEV_MODE%"=="1" (
  if "%SCCACHE_DIR%"=="" set "SCCACHE_DIR=E:\sccache"
  if "%SCCACHE_CACHE_SIZE%"=="" set "SCCACHE_CACHE_SIZE=60G"
  where sccache >nul 2>&1
  if not errorlevel 1 set USE_SCCACHE=1
)

cd /d "%SRC%" || exit /b 1

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if not exist "%OUT_DIR%\args.gn" (
  if "%DEV_MODE%"=="1" (
    if exist "out\Default\args.gn" (
      copy /y "out\Default\args.gn" "%OUT_DIR%\args.gn" >nul || exit /b 1
    ) else (
      copy /b "%BORING_ROOT%\ungoogled-chromium\flags.gn" + "%BORING_ROOT%\flags.windows.gn" "%OUT_DIR%\args.gn" >nul || exit /b 1
    )
    >>"%OUT_DIR%\args.gn" echo.
    >>"%OUT_DIR%\args.gn" echo # Boring Browser dev mode overrides
    >>"%OUT_DIR%\args.gn" echo is_official_build=false
    >>"%OUT_DIR%\args.gn" echo chrome_pgo_phase=0
    >>"%OUT_DIR%\args.gn" echo use_thin_lto=false
    >>"%OUT_DIR%\args.gn" echo symbol_level=0
    >>"%OUT_DIR%\args.gn" echo blink_symbol_level=0
    >>"%OUT_DIR%\args.gn" echo v8_symbol_level=0
    >>"%OUT_DIR%\args.gn" echo is_component_build=%DEV_COMPONENT%
    >>"%OUT_DIR%\args.gn" echo enable_widevine=true
    if "%USE_SCCACHE%"=="1" (
      >>"%OUT_DIR%\args.gn" echo cc_wrapper="sccache"
      echo enabled cc_wrapper="sccache", SCCACHE_DIR=%SCCACHE_DIR%, SCCACHE_CACHE_SIZE=%SCCACHE_CACHE_SIZE%
    )
  ) else (
    copy /b "%BORING_ROOT%\ungoogled-chromium\flags.gn" + "%BORING_ROOT%\flags.windows.gn" "%OUT_DIR%\args.gn" >nul || exit /b 1
  )
  >>"%OUT_DIR%\args.gn" echo.
  >>"%OUT_DIR%\args.gn" echo # Boring Browser unused-bloat trims
  >>"%OUT_DIR%\args.gn" echo enable_vr=false
  >>"%OUT_DIR%\args.gn" echo enable_openxr=false
  >>"%OUT_DIR%\args.gn" echo pdf_enable_xfa=false
  >>"%OUT_DIR%\args.gn" echo enable_pdf_save_to_drive=false
  if "%DEV_MODE%"=="1" (
    echo wrote dev args.gn in %OUT_DIR%
  ) else (
    echo wrote args.gn in %OUT_DIR%
  )
) else (
  echo args.gn already there in %OUT_DIR%, left alone
)

if not exist "%OUT_DIR%\gn.exe" (
  if exist "out\Default\gn.exe" (
    copy /y "out\Default\gn.exe" "%OUT_DIR%\gn.exe" >nul || exit /b 1
  ) else (
    python3 tools\gn\bootstrap\bootstrap.py -o "%OUT_DIR%\gn.exe" --skip-generate-buildfiles || exit /b 1
  )
)
"%OUT_DIR%\gn.exe" gen "%OUT_DIR%" --fail-on-unused-args || exit /b 1

rem bindgen is built from source rather than downloaded, and a build
rem stops on it a long way in if it is missing. build.py does this here
rem too, straight after gn gen.
if not exist "third_party\rust-toolchain\bin\bindgen.exe" (
  python3 tools\rust\build_bindgen.py --skip-test || exit /b 1
)
echo GN_SETUP_OK
if "%USE_SCCACHE%"=="1" (
  endlocal & set "SCCACHE_DIR=%SCCACHE_DIR%" & set "SCCACHE_CACHE_SIZE=%SCCACHE_CACHE_SIZE%" & exit /b 0
)
exit /b 0
