@echo off
setlocal

cd /d "%~dp0"

if not exist "Cyclone.exe" (
    call "%~dp0build.bat" --no-pause
    if errorlevel 1 goto :end
)

python "%~dp0test_cyclone.py" "%~dp0Cyclone.exe"
set "TEST_RC=%ERRORLEVEL%"

if exist "__pycache__" rmdir /s /q "__pycache__" 2>nul
if exist "KEYFOUND.txt" del /q "KEYFOUND.txt" 2>nul

:end
if not defined TEST_RC set "TEST_RC=%ERRORLEVEL%"
if not "%~1"=="--no-pause" (
    echo.
    set /p "=Press Enter to exit: "
)
exit /b %TEST_RC%
