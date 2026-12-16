@echo off
setlocal
cd /d "%~dp0"
title SecureCrawler 1.1 - Organization Network Discovery
echo ================================================================
echo                  SECURECRAWLER 1.1 - START HERE
echo ================================================================
echo This tool maps authorized network devices, subnets and relationships.
echo It does NOT assume that one local subnet is the whole organization.
echo.
echo How it works:
echo   1. Automatically prepare a private Python environment.
echo   2. Locate locally configured networks and reported routes.
echo   3. Optionally collect read-only switch or router information.
echo   4. Let YOU review and approve the network ranges to discover.
echo   5. Open the interactive map and clearly report coverage limitations.
echo.
echo No switch login is needed for basic discovery. Optional SSH collection
echo requires the network administrator's existing read-only device account.
echo SSH passwords are not displayed or saved. Never share your Windows login.
echo No ports are scanned for vulnerabilities, no credentials are guessed,
echo and no switch configuration is changed by this tool.
echo.
echo Setup step: Checking for Python 3.10 or newer...
where py.exe >nul 2>&1
if errorlevel 1 goto check_python
py -3 -c "import sys; assert sys.version_info >= (3,10)" >nul 2>&1
if not errorlevel 1 goto use_py
:check_python
where python.exe >nul 2>&1
if errorlevel 1 goto check_standard_path
python -c "import sys; assert sys.version_info >= (3,10)" >nul 2>&1
if not errorlevel 1 goto use_python
:check_standard_path
set "PY313=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if exist "%PY313%" goto use_standard
echo Python 3.10+ could not be located.
where winget.exe >nul 2>&1
if errorlevel 1 goto manual_install
choice /c YN /m "Install official Python 3.13 using Windows Package Manager"
if errorlevel 2 goto manual_install
winget install --id Python.Python.3.13 --exact --source winget
if errorlevel 1 goto manual_install
if exist "%PY313%" goto use_standard
py -3 -c "import sys; assert sys.version_info >= (3,10)" >nul 2>&1
if not errorlevel 1 goto use_py
python -c "import sys; assert sys.version_info >= (3,10)" >nul 2>&1
if not errorlevel 1 goto use_python
echo Python installation may require reopening this launcher to refresh PATH.
goto manual_install
:use_py
py -3 "%~dp0setup_and_run.py"
goto finish
:use_python
python "%~dp0setup_and_run.py"
goto finish
:use_standard
"%PY313%" "%~dp0setup_and_run.py"
goto finish
:manual_install
echo Install Python 3.10 or newer from https://www.python.org/downloads/windows/ and double-click this file again.
pause
exit /b 2
:finish
set "result=%errorlevel%"
echo.
echo Completed reports are saved inside SecureCrawler_Results beside this launcher.
echo Open unified_topology.html for the map, RUN_SUMMARY.txt for a quick summary,
echo and review the Coverage section to see which subnets were not discovered.
pause
exit /b %result%
