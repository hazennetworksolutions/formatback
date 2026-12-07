@echo off
rem FormatBack - opens the app window (asks for administrator rights once).
rem Uses the Python that comes with the download (python\); otherwise an installed Python 3.11+.
cd /d "%~dp0"
if exist "%~dp0python\pythonw.exe" (
  start "" "%~dp0python\pythonw.exe" "%~dp0FormatBack.pyw"
  exit /b
)
where pyw >nul 2>&1
if errorlevel 1 (
  start "" pythonw "%~dp0FormatBack.pyw"
) else (
  start "" pyw -3 "%~dp0FormatBack.pyw"
)
