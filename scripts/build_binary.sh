#!/usr/bin/env bash
# Build a single-file executable with PyInstaller.
# tpm2-tools remains an external runtime requirement.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VENV="${SILICONSIG_BUILD_VENV:-$ROOT/.build-venv}"
python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q -e . pyinstaller
"$VENV/bin/pyinstaller" --noconfirm --onefile \
  --name siliconsig \
  --paths "$ROOT" \
  --distpath "$ROOT/dist" \
  --specpath "$ROOT/build" \
  "$ROOT/scripts/siliconsig_entry.py"

echo "Binary built at $ROOT/dist/siliconsig"
