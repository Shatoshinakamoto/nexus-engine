@echo off
setlocal
where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    py -3 "%~dp0..\validate-all.py" %*
) else (
    python "%~dp0..\validate-all.py" %*
)
set "RESULT=%ERRORLEVEL%"
echo.
echo NEXUS all-language validation exit code: %RESULT%
exit /b %RESULT%
