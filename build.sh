#!/bin/zsh
set -euo pipefail

cd "$(dirname "$0")"
./setup.sh

if command -v uv >/dev/null 2>&1; then
  uv pip install --python .venv/bin/python -r backend/requirements-build.txt
else
  .venv/bin/python -m pip install -r backend/requirements-build.txt
fi

.venv/bin/python -m PyInstaller \
  --noconfirm \
  --onefile \
  --name autossh-desk \
  --add-data "$PWD/frontend/dist:frontend/dist" \
  --collect-submodules uvicorn \
  --specpath build \
  --workpath build/pyinstaller \
  --distpath dist \
  app.py
