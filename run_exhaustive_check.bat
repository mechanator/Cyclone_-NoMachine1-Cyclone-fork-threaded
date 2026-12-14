@echo off
setlocal

cd /d "%~dp0"

if not exist "Cyclone.exe" (
    call "%~dp0build.bat" --no-pause
    if errorlevel 1 goto :end
)

echo ======================================================================
echo Exhaustive Missed-Key Verification (Range 0x100000:0x102712 = 10003 keys)
echo Pass Condition: Every run must report "Total Checked  : 10003"
echo ======================================================================

for %%T in (1 3 4 max) do (
    echo.
    echo --- Running with -t %%T -S ---
    "%~dp0Cyclone.exe" -h 0000000000000000000000000000000000000000 -r 100000:102712 -t %%T -S
    if errorlevel 1 goto :end
)

:end
set "RUN_RC=%ERRORLEVEL%"
if not "%~1"=="--no-pause" (
    echo.
    set /p "=Press Enter to exit: "
)
pause
exit /b %RUN_RC%
