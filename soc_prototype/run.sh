#!/usr/bin/env sh
# Start the SOC-Lite Streamlit app on macOS/Linux. The first run creates .venv and installs packages.
set -e
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
fi
exec .venv/bin/python -m streamlit run serve.py   # app.py plus the browser extension endpoint
