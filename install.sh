#!/usr/bin/env bash
# Install only trusted, extracted build files. No downloads, capabilities or permission changes.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
case "${1:-}" in
  --system) [[ $EUID == 0 ]] || { echo 'Use sudo bash install.sh --system'; exit 2; }; LIB=/usr/local/lib/bloodtrace; BIN=/usr/local/bin; SHARE=/usr/local/share;;
  '') [[ $EUID != 0 ]] || { echo 'Use non-root for local install or --system explicitly'; exit 2; }; LIB="$HOME/.local/lib/bloodtrace"; BIN="$HOME/.local/bin"; SHARE="${XDG_DATA_HOME:-$HOME/.local/share}";;
  *) echo 'Usage: bash install.sh [--system]'; exit 2;;
esac
[[ -x "$ROOT/bloodtrace" ]] || { echo 'Native Blood binary missing; build or use packaged release'; exit 2; }
"$ROOT/bloodtrace" --help | grep -q '0.5.0' || { echo 'Expected a v0.5.0 native binary'; exit 2; }
DEST="$LIB/0.5.0"
mkdir -p "$LIB" "$BIN"
[[ ! -L "$LIB" && ! -e "$DEST" && ! -L "$DEST" ]] || { echo "Existing installation: $DEST (no overwrite)"; exit 2; }
if [[ -e "$BIN/bloodtrace" || -L "$BIN/bloodtrace" ]]; then
  OLD=$(readlink "$BIN/bloodtrace" || true)
  [[ "$OLD" == "$LIB/"*/cli/bloodtrace ]] || { echo "Existing command $BIN/bloodtrace; move it aside explicitly before installation"; exit 2; }
fi
mkdir -m 755 "$DEST" "$DEST/cli" "$DEST/live" "$DEST/completions"
install -m 755 "$ROOT/bloodtrace" "$DEST/bloodtrace"
install -m 755 "$ROOT/cli/bloodtrace" "$DEST/cli/bloodtrace"
install -m 755 "$ROOT/live/bloodtrace-live" "$DEST/live/bloodtrace-live"
install -m 644 "$ROOT/live/dashboard.py" "$DEST/live/dashboard.py"
install -m 644 "$ROOT/live/analysis_v05.py" "$DEST/live/analysis_v05.py"
install -m 644 "$ROOT/cli/completion.py" "$DEST/cli/completion.py"
install -m 644 "$ROOT"/completions/* "$DEST/completions/"
for pair in "bash-completion/completions/bloodtrace:bloodtrace.bash" "zsh/site-functions/_bloodtrace:_bloodtrace" "fish/vendor_completions.d/bloodtrace.fish:bloodtrace.fish"; do
  target="$SHARE/${pair%%:*}"
  mkdir -p "$(dirname "$target")"
  if [[ -L "$target" || ( -e "$target" && ! -f "$target" ) ]]; then
    echo "Skipping existing non-regular completion: $target" >&2
  elif [[ -e "$target" ]] && ! grep -q 'BloodTrace contextual completion' "$target"; then
    echo "Skipping unrelated completion: $target" >&2
  else
    install -m 644 "$DEST/completions/${pair#*:}" "$target"
  fi
done
ln -sfn "$DEST/cli/bloodtrace" "$BIN/bloodtrace"
echo "Installed $BIN/bloodtrace (0.5.0). Run bloodtrace doctor"
