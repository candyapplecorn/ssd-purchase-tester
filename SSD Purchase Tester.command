#!/bin/zsh
set -u

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PYTHON_BIN="/opt/homebrew/bin/python3"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="/usr/bin/python3"
fi
SCRIPT_PATH="$SCRIPT_DIR/ssd_purchase_tester.py"

clear

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "ERROR: Python 3 binary not found."
  read -r "?Press Enter to close..."
  exit 1
fi

if [[ ! -f "$SCRIPT_PATH" ]]; then
  echo "ERROR: Tester script not found at $SCRIPT_PATH"
  read -r "?Press Enter to close..."
  exit 1
fi

"$PYTHON_BIN" "$SCRIPT_PATH" "$@"
EXIT_CODE=$?

echo ""
read -r "?Press Enter to close this window..."
exit $EXIT_CODE
