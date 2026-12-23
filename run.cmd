@echo off
rem ---------------------------------------------------------------------------------------------
rem Release Black Box - one double-click entry point for Windows.
rem
rem   Double-click this file, or run:  run.cmd            (installs what is missing, then runs)
rem   Diagnose instead:                run.cmd doctor
rem
rem It installs Node.js (and Python, if the scanners need it) with winget, then runs the demo and
rem the full pipeline without asking anything else, and opens the dashboard in your browser.
rem No administrator rights are needed. Nothing is deployed, pulled or run from an image.
rem ---------------------------------------------------------------------------------------------
setlocal EnableExtensions EnableDelayedExpansion
set "ROOT=%~dp0"
set "NODE_DOWNLOAD=https://nodejs.org/en/download"
set "PY_DOWNLOAD=https://www.python.org/downloads/"
set "OUT=%ROOT%reports\demo"
set "RC=0"

rem --- 0. If a command was given, honour it (run.cmd doctor, run.cmd pipeline, ...) -------------
if not "%~1"=="" goto :dispatch

rem --- 1. Node ---------------------------------------------------------------------------------
call :have_node
if "%HAVE_NODE%"=="1" goto :after_node
call :offer_install "Node.js 20 or newer" "OpenJS.NodeJS.LTS" "%NODE_DOWNLOAD%" "nodejs"
if not "%INSTALLED%"=="1" goto :stop_no_node
call :refresh_path
call :have_node
if not "%HAVE_NODE%"=="1" goto :stop_no_node
:after_node

rem --- 2. Python (only the scanners need it) ---------------------------------------------------
call :have_python
if "%HAVE_PYTHON%"=="1" goto :after_python
call :offer_install "Python 3 (for the optional scanners)" "Python.Python.3.12" "%PY_DOWNLOAD%" "python"
if "%INSTALLED%"=="1" (
  call :refresh_path
  call :have_python
)
:after_python

rem --- 3. Unattended: install the scanners, run the demo, then the full pipeline ---------------
echo.
echo   Everything from here runs on its own. The last step takes a few minutes on a laptop -
echo   that is the scanners working, not a hang.
echo.

if "%HAVE_PYTHON%"=="1" (
  echo   [1/3] Installing the optional scanners ^(blint, capa, unblob, YARA-X^)...
  node "%ROOT%scripts\rbx.mjs" repack > "%TEMP%\rbx-repack.log" 2>&1
  if errorlevel 1 (
    echo         The scanners could not be installed. The rest still works; every scanner
    echo         check will say "blocked" instead of pretending it ran.
    echo         Details: %TEMP%\rbx-repack.log
  )
) else (
  echo   [1/3] Python is not available, so the optional scanners are skipped.
  echo         Their checks will say "blocked", never "pass".
)

echo   [2/3] Running the core demo...
node "%ROOT%scripts\rbx.mjs" demo
if errorlevel 1 (
  echo.
  echo   The core demo failed. See the message above.
  goto :stop_failed
)

echo   [3/3] Running the full pipeline...
node "%ROOT%scripts\rbx.mjs" pipeline
if errorlevel 1 (
  echo.
  echo   The pipeline failed, but the core demo above already wrote a report you can open.
  set "TARGET=%ROOT%reports\demo-core\report.html"
) else (
  set "TARGET=%OUT%\dashboard.html"
)

echo.
echo   Opening %TARGET%
start "" "%TARGET%"
echo.
echo   Done. Everything it produced is in: %ROOT%reports
echo   Leave this window open if you want to read the summary, or close it.
echo.
pause
exit /b 0

rem =============================================================================================
rem Subroutines
rem =============================================================================================

:have_node
set "HAVE_NODE=0"
where node >nul 2>nul || goto :eof
node -e "process.exit(Number(process.versions.node.split('.')[0]) >= 20 ? 0 : 1)" >nul 2>nul || goto :eof
set "HAVE_NODE=1"
goto :eof

:have_python
set "HAVE_PYTHON=0"
py -3 --version >nul 2>nul && set "HAVE_PYTHON=1" && goto :eof
python --version >nul 2>nul && set "HAVE_PYTHON=1"
goto :eof

rem offer_install <what> <winget-id> <download-page> <hint>
:offer_install
set "INSTALLED=0"
echo.
echo   %~1 is not installed.
echo.
where winget >nul 2>nul || goto :offer_no_winget
rem Enter (or no input at all) means yes, so a double-click with nobody watching still installs.
set "ANSWER="
set /p "ANSWER=  Install it now with winget? [Y/n] "
if /i "%ANSWER%"=="n" goto :offer_declined
echo.
echo   Installing %~1 - this can take a couple of minutes...
winget install --id %~2 --accept-package-agreements --accept-source-agreements --silent
if errorlevel 1 goto :offer_failed
set "INSTALLED=1"
goto :eof

:offer_no_winget
echo   winget is not available on this machine, so it cannot be installed automatically.
echo.
echo   Install it once by hand, then run this file again:
echo     %~3
echo.
goto :eof

:offer_declined
echo.
echo   Nothing was installed. Install it once by hand, then run this file again:
echo     %~3
echo.
goto :eof

:offer_failed
echo.
echo   The automatic install did not succeed. Install it once by hand, then run this file again:
echo     %~3
echo   %~4
echo.
goto :eof

rem Re-read PATH from the registry so a fresh install is usable without opening a new window.
:refresh_path
set "SYSPATH="
set "USERPATH="
for /f "tokens=2,*" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v Path 2^>nul ^| findstr /i "REG_"') do set "SYSPATH=%%b"
for /f "tokens=2,*" %%a in ('reg query "HKCU\Environment" /v Path 2^>nul ^| findstr /i "REG_"') do set "USERPATH=%%b"
if defined SYSPATH set "PATH=%SYSPATH%;%PATH%"
if defined USERPATH set "PATH=%PATH%;%USERPATH%"
rem Belt and braces: the default install locations for a fresh Node and Python.
if exist "%ProgramFiles%\nodejs\node.exe" set "PATH=%ProgramFiles%\nodejs;%PATH%"
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PATH=%LOCALAPPDATA%\Programs\Python\Python312;%LOCALAPPDATA%\Programs\Python\Python312\Scripts;%PATH%"
goto :eof

rem =============================================================================================
rem Explicit commands
rem =============================================================================================

:dispatch
where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo   Node.js is not installed. Double-click run.cmd with no arguments to install it, or run:
  echo     winget install OpenJS.NodeJS.LTS
  echo   then open a new terminal. Download page: %NODE_DOWNLOAD%
  echo.
  exit /b 1
)
if not exist "%ROOT%dist\src\cli.js" goto :no_build
node "%ROOT%scripts\rbx.mjs" %*
set "RC=%errorlevel%"
if not "%RC%"=="0" (
  echo.
  echo   That command exited with code %RC%.
  echo   To report it, send: the last 15 lines above, the output of "run.cmd doctor",
  echo   and whether this folder path contains spaces or non-English characters.
  echo.
)
exit /b %RC%

:stop_no_node
echo.
echo   Node.js is still not available in this window, so the run cannot continue.
echo   Close this window, open a new one, and double-click run.cmd again.
echo.
pause
exit /b 1

:stop_failed
echo.
pause
exit /b 1

:no_build
echo.
echo   This copy is incomplete: "%ROOT%dist\src\cli.js" is missing.
echo   Unzip the whole archive again ^(do not copy files one by one^), then run this file again.
echo.
exit /b 1
