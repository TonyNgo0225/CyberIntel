@echo off
setlocal
cd /d "%~dp0"
python local_runner.py %*
set "exit_code=%ERRORLEVEL%"
echo.
if "%exit_code%"=="0" (
    echo CyberIntel finished successfully.
) else (
    echo CyberIntel finished with errors. See output\local-run.log.
)
exit /b %exit_code%
