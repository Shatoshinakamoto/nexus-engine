@echo off
setlocal
where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    py -3 "%~dp0..\build-all.py" %*
) else (
    python "%~dp0..\build-all.py" %*
)
set "RESULT=%ERRORLEVEL%"
echo.
echo NEXUS build-all exit code: %RESULT%
exit /b %RESULT%
