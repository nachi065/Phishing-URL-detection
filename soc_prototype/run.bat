@echo off
REM Start the SOC-Lite Streamlit app on Windows. The first run creates .venv and installs packages.
cd /d "%~dp0"
set "PY=py -3"
where py >nul 2>nul || set "PY=python"
if not exist .venv\Scripts\python.exe (
  %PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)" || (echo Python 3.12 or newer is needed. Install it from python.org and tick Add python.exe to PATH. & pause & exit /b 1)
  %PY% -m venv .venv || (echo Could not create the virtual environment. & pause & exit /b 1)
  .venv\Scripts\python.exe -m pip install --upgrade pip
  .venv\Scripts\python.exe -m pip install -r requirements.txt || (echo Package install failed. & pause & exit /b 1)
)
REM serve.py = app.py plus the browser extension endpoint on the same port
.venv\Scripts\python.exe -m streamlit run serve.py
pause
