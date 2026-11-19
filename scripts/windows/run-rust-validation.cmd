@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-rust-validation.ps1" %*
set "RESULT=%ERRORLEVEL%"
echo.
echo Rust validation runner exit code: %RESULT%
exit /b %RESULT%
