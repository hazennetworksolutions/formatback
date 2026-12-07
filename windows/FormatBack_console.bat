@echo off
rem FormatBack - console fallback (same steps, no window). Asks for administrator rights.
chcp 65001 >nul
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
set "PYTHONPATH=%~dp0..\tools"
set PYTHONUTF8=1
if exist "%~dp0python\python.exe" (
  "%~dp0python\python.exe" -X utf8 -m winsaver menu
) else (
  where py >nul 2>&1
  if errorlevel 1 (
    python -X utf8 -m winsaver menu
  ) else (
    py -3 -X utf8 -m winsaver menu
  )
)
echo.
pause
