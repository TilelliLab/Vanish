#!/usr/bin/env bash
# Vanish — super-easy installer + environment checkup.
#
#   ./install.sh              # install vanish (zero required deps) into your current Python
#   ./install.sh --with-demo  # also install torch/transformers for the GPT-2 demo
#   ./install.sh --venv       # create & use a local .venv first
#
# Works offline. If pip can't install (externally-managed / no perms), falls back to a tiny
# `vanish` launcher on your PATH. Always ends by running `vanish doctor`.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WITH_DEMO=0
USE_VENV=0
for arg in "$@"; do
  case "$arg" in
    --with-demo) WITH_DEMO=1 ;;
    --venv) USE_VENV=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[36m▶ %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✔ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }

# ---- 1. find a usable python (>=3.9) ---------------------------------------------------
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; raise SystemExit(0 if sys.version_info[:2]>=(3,9) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
[ -n "$PY" ] || { echo "error: need Python >= 3.9 on PATH" >&2; exit 1; }
ok "Python: $("$PY" --version) ($("$PY" -c 'import sys;print(sys.executable)'))"

# ---- 2. optional local venv ------------------------------------------------------------
if [ "$USE_VENV" = 1 ]; then
  say "creating .venv"
  "$PY" -m venv "$REPO/.venv"
  # shellcheck disable=SC1091
  source "$REPO/.venv/bin/activate"
  PY="python"
  ok "activated $REPO/.venv"
fi

EXTRAS=""
[ "$WITH_DEMO" = 1 ] && EXTRAS="[demo]"

# ---- 3. try pip install -e . (zero required deps -> works offline) ---------------------
INSTALLED=0
say "installing vanish${EXTRAS} (editable)"
if "$PY" -m pip install -e "$REPO$EXTRAS" 2>/tmp/vanish_pip.log; then
  INSTALLED=1; ok "pip installed — the 'vanish' command is available"
elif "$PY" -m pip install --user -e "$REPO$EXTRAS" 2>>/tmp/vanish_pip.log; then
  INSTALLED=1; ok "pip --user installed"
else
  warn "pip install failed (likely externally-managed/offline) — using a PATH launcher instead"
  tail -2 /tmp/vanish_pip.log | sed 's/^/    /' || true
fi

# ---- 4. fallback: a tiny launcher on PATH (no pip needed) ------------------------------
RUN="$PY -m vanish"
if [ "$INSTALLED" = 0 ]; then
  BIN="$HOME/.local/bin"; mkdir -p "$BIN"
  cat > "$BIN/vanish" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="$REPO:\${PYTHONPATH:-}"
exec $PY -m vanish "\$@"
EOF
  chmod +x "$BIN/vanish"
  ok "wrote launcher $BIN/vanish"
  case ":$PATH:" in *":$BIN:"*) ;; *) warn "add $BIN to your PATH:  export PATH=\"$BIN:\$PATH\"";; esac
  RUN="PYTHONPATH=$REPO $PY -m vanish"
fi

# ---- 5. checkup + prove it works -------------------------------------------------------
echo
say "environment checkup"
eval "$RUN doctor" || true
echo
say "self-test"
eval "$RUN selftest"
echo
ok "Done. Try:  vanish attest --help    |    vanish hash-model <checkpoint-or-HF-name>"
