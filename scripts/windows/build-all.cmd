@echo off
setlocal
rem Use the py launcher only when it can really start Python 3: a stale registration makes "py -3" fail
rem even though py.exe exists (seen on a real PC), so fall back to the python on PATH.
py -3 -c "" >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    py -3 "%~dp0..\build-all.py" %*
) else (
    python "%~dp0..\build-all.py" %*
)
set "RESULT=%ERRORLEVEL%"
echo.
echo NEXUS build-all exit code: %RESULT%
exit /b %RESULT%
