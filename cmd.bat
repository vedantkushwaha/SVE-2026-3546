@echo off
setlocal EnableExtensions
rem =========================================================================
rem  SVE-2026-3546  -  Galaxy A35 5G (SM-A356E, Exynos 1380 / s5e8835)
rem
rem  Executes the full chain for A356E:
rem    1. probe  - static preflight of s5e8835.json against your stock BL
rem    2. resign - re-sign BL.tar.md5 + device.pit  (sign_bl.py)
rem    3. build  - resolve offsets + build the loader (resolve.py,
rem                build_loader.sh - needs bash/Git Bash + clang + binutils)
rem    4. flash  - flash the resigned bundle over USB and fuse KEY2
rem                (flash_and_fuse.py)  ** IRREVERSIBLE - ANSWER Y **
rem
rem  Usage:
rem    cmd.bat              - full run: probe, resign, build, flash
rem    cmd.bat pit          - inspect device.pit only (no BL needed)
rem    cmd.bat probe        - preflight only (safe, no writes)
rem    cmd.bat resign [bit] [nod2] - resign BL + PIT (bit = the device's current
rem                           anti-rollback index, needed to flash an older BL;
rem                           nod2 skips the D2 gate patch, downgrade-only)
rem    cmd.bat build        - resolve offsets + build loader
rem    cmd.bat flash        - flash bundle + fuse KEY2  (IRREVERSIBLE)
rem
rem  Before you start, put your files next to this script:
rem    BL.tar.md5      stock bootloader archive for SM-A356E
rem                    (must match ro.boot.bootloader exactly)
rem    device.pit      stock PIT read from the device (or from the firmware)
rem =========================================================================

cd /d "%~dp0"

set "SOC=s5e8835"
set "BL=BL.tar.md5"
set "PIT=device.pit"
set "BLR=BL_RESIGNED.tar.md5"
set "PITR=device_RESIGNED.pit"

where python >nul 2>nul
if errorlevel 1 (
    echo [FAIL] python not found on PATH. Install Python 3 first.
    exit /b 1
)

set "MODE=%~1"
if "%MODE%"=="" set "MODE=all"

if /i "%MODE%"=="pit" goto :pit
if /i "%MODE%"=="probe" goto :probe
if /i "%MODE%"=="resign" goto :resign
if /i "%MODE%"=="build" goto :build
if /i "%MODE%"=="flash" goto :flash
if /i "%MODE%"=="all" goto :all
echo usage: %~nx0 [all ^| pit ^| probe ^| resign [bit] [nod2] ^| build ^| flash]
echo        resign [bit] [nod2] - current bit allows an older BL;
echo                              nod2 leaves the D2 gate stock (downgrade-only)
exit /b 2

:all
call :probe || exit /b 1
call :resign || exit /b 1
call :build || exit /b 1
call :flash || exit /b 1
echo.
echo [DONE] resign + KEY2 flash chain finished for %SOC%.
exit /b 0

rem -------------------------------------------------------------- pit check
:pit
echo.
echo === PIT check: %PIT% (%SOC%) ===
if not exist "%PIT%" (
    echo [FAIL] %PIT% not found next to %~nx0
    exit /b 1
)
python pit_info.py --soc %SOC% "%PIT%"
if errorlevel 1 (
    echo [FAIL] PIT check reported failures - see above
    exit /b 1
)
exit /b 0

rem --------------------------------------------------------------- preflight
:probe
echo.
echo === [1/4] preflight: s5e8835 profile vs %BL% ===
if not exist "%BL%" (
    echo [FAIL] %BL% not found next to %~nx0
    exit /b 1
)
set "PITARG="
if exist "%PIT%" set "PITARG=--pit %PIT%"
python probe_profile.py --soc %SOC% %PITARG% "%BL%"
if errorlevel 1 (
    echo [FAIL] preflight reported failures - fix s5e8835.json (see above)
    exit /b 1
)
exit /b 0

rem ----------------------------------------------------------------- resign
:resign
echo.
echo === [2/4] resign bootloader + PIT (sign_bl.py) ===
if not exist "%BL%" (
    echo [FAIL] %BL% not found next to %~nx0
    exit /b 1
)
if not exist "%PIT%" (
    echo [FAIL] %PIT% not found next to %~nx0
    exit /b 1
)
set "RBARG="
if not "%~2"=="" set "RBARG=--rollback %~2"
if not "%~2"=="" echo [info] raising rollback index to %~2 (older-BL downgrade)
set "NOD2="
if /i "%~3"=="nod2" set "NOD2=--no-d2"
if defined NOD2 echo [warn] D2 download-mode gate left unpatched (downgrade-only)
python sign_bl.py --soc %SOC% --force %RBARG% %NOD2% "%BL%" "%PIT%"
if errorlevel 1 (
    echo [FAIL] resign failed - re-run "cmd.bat probe" and check its output
    exit /b 1
)
echo [OK] outputs: %BLR%  %PITR%
exit /b 0

rem ----------------------------------------------------------------- build
:build
echo.
echo === [3/4] resolve offsets + build loader ===
if not exist "%BLR%" (
    echo [FAIL] %BLR% missing - run "cmd.bat resign" first
    exit /b 1
)
python resolve.py --soc %SOC% "%BLR%"
if errorlevel 1 (
    echo [FAIL] resolve.py could not derive all offsets for %SOC%.
    echo        Known status for s5e8835: the structural download buffers
    echo        resolve, but several loader rows are not yet ported to this
    echo        LK generation - see A356E.md before proceeding.
    exit /b 1
)
where bash >nul 2>nul
if errorlevel 1 (
    echo [FAIL] bash not found. Run this step from Git Bash / WSL, or install
    echo        Git for Windows so build_loader.sh can run.
    exit /b 1
)
bash build_loader.sh --soc %SOC% "%BLR%" "%PITR%"
if errorlevel 1 (
    echo [FAIL] loader build failed
    exit /b 1
)
echo [OK] loader.bin + loader/bundle.bin ready
exit /b 0

rem ----------------------------------------------------------------- flash
:flash
echo.
echo === [4/4] flash bundle + fuse Secure Boot KEY2 (flash_and_fuse.py) ===
if not exist "loader.bin" (
    echo [FAIL] loader.bin missing - run "cmd.bat build" first
    exit /b 1
)
if not exist "loader\bundle.bin" (
    echo [FAIL] loader\bundle.bin missing - run "cmd.bat build" first
    exit /b 1
)
echo.
echo  *****  IRREVERSIBLE OPERATION  *****
echo  This writes the re-signed bootloader to the phone and burns the
echo  Secure Boot KEY2 OTP fuse.  There is no undo.  The phone must be
echo  in download mode (Vol Down + Power) and connected over USB.
echo  Make sure the battery is above 50%% and do not disconnect the cable.
echo.
choice /c YN /m "Type Y to fuse KEY2 and flash, N to abort"
if errorlevel 2 (
    echo aborted by user
    exit /b 1
)
python flash_and_fuse.py --soc %SOC%
if errorlevel 1 (
    echo [FAIL] flash_and_fuse.py failed - see output above
    exit /b 1
)
echo [OK] KEY2 fuse + flash sequence completed
exit /b 0
