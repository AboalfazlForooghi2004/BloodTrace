#!/usr/bin/env bash
# Install only trusted, extracted build files. No downloads, capabilities or permission changes.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
case "${1:-}" in
  --system) [[ $EUID == 0 ]] || { echo 'Use sudo bash install.sh --system'; exit 2; }; LIB=/usr/local/lib/bloodtrace; BIN=/usr/local/bin;;
  '') [[ $EUID != 0 ]] || { echo 'Use non-root for local install or --system explicitly'; exit 2; }; LIB="$HOME/.local/lib/bloodtrace"; BIN="$HOME/.local/bin";;
  *) echo 'Usage: bash install.sh [--system]'; exit 2;;
esac
[[ -x "$ROOT/bloodtrace" ]] || { echo 'Native Blood binary missing; build or use packaged release'; exit 2; }
"$ROOT/bloodtrace" --help | grep -q '0.4.0' || { echo 'Expected a v0.4.0 native binary'; exit 2; }
DEST="$LIB/0.4.0"
mkdir -p "$LIB" "$BIN"
[[ ! -L "$LIB" && ! -e "$DEST" && ! -L "$DEST" ]] || { echo "Existing installation: $DEST (no overwrite)"; exit 2; }
if [[ -e "$BIN/bloodtrace" || -L "$BIN/bloodtrace" ]]; then
  OLD=$(readlink "$BIN/bloodtrace" || true)
  [[ "$OLD" == "$LIB/"*/cli/bloodtrace ]] || { echo "Existing command $BIN/bloodtrace; move it aside explicitly before installation"; exit 2; }
fi
mkdir -m 755 "$DEST" "$DEST/cli" "$DEST/live"
install -m 755 "$ROOT/bloodtrace" "$DEST/bloodtrace"
install -m 755 "$ROOT/cli/bloodtrace" "$DEST/cli/bloodtrace"
install -m 755 "$ROOT/live/bloodtrace-live" "$DEST/live/bloodtrace-live"
install -m 644 "$ROOT/live/dashboard.py" "$DEST/live/dashboard.py"
ln -sfn "$DEST/cli/bloodtrace" "$BIN/bloodtrace"
echo "Installed $BIN/bloodtrace (0.4.0). Run bloodtrace doctor"
