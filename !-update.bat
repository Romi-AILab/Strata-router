@echo off
rem Strata monorepo ROOT updater (v1.1.0): one-key repo update --
rem runs update.py in THIS folder: fast-forwards the public line from
rem origin, REFUSES anything it does not predict (edited tracked files,
rem diverged history, detached HEAD, offline), and never touches your
rem local settings, your keys, or a running router. Read the lines.
rem Keep this file pure ASCII + CRLF: Chinese rem / LF-only breaks cmd parsing under cp950 (review R1-A/F4).
rem '>nul' below is the Windows bit bucket -- never '>dev/null' (bashism, R1-A).
chcp 65001 >nul
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 update.py
) else (
  python update.py
)
echo.
pause
