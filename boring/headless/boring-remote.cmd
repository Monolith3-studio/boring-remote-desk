@echo off
rem boring-remote: Boring Remote's Headless access (1.9.0, ADR 0006). Sits beside BoringRemote.exe,
rem in the folder the installer puts on PATH (ticket 08). Runs the exe's --headless mode: arguments
rem go through as typed and the exit code comes back unchanged (a batch file waits for the exe).
"%~dp0BoringRemote.exe" --headless %*
exit /b %ERRORLEVEL%
