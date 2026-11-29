#!/usr/bin/env sh
set -eu

REPO_URL="${AGY_GUARD_REPO:-https://github.com/q18270781127-ai/agy-guard.git}"
PLUGIN_DIR="${HOME}/.gemini/config/plugins/agy-guard"

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js >= 20 is required. Install Node.js first: https://nodejs.org/" >&2
  exit 1
fi

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
case "$NODE_MAJOR" in
  ''|*[!0-9]*) NODE_MAJOR=0 ;;
esac
if [ "$NODE_MAJOR" -lt 20 ]; then
  echo "Error: Node.js >= 20 is required (found v$(node -p "process.versions.node" 2>/dev/null || echo unknown))." >&2
  exit 1
fi

if [ -f "$0" ]; then
  SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
  if [ -f "${SCRIPT_DIR}/plugin.json" ] && [ -f "${SCRIPT_DIR}/scripts/install.mjs" ]; then
    if [ "$#" -eq 0 ]; then
      exec node "${SCRIPT_DIR}/scripts/install.mjs" install
    fi
    exec node "${SCRIPT_DIR}/scripts/install.mjs" "$@"
  fi
fi

if [ "$#" -gt 0 ] && [ "$1" != "install" ] && [ -f "${PLUGIN_DIR}/scripts/install.mjs" ]; then
  exec node "${PLUGIN_DIR}/scripts/install.mjs" "$@"
fi

if ! command -v git >/dev/null 2>&1; then
  echo "Error: git is required for remote installation." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM
git clone --depth 1 "$REPO_URL" "$TMP_DIR"
if [ "$#" -eq 0 ]; then
  node "${TMP_DIR}/scripts/install.mjs" install
else
  node "${TMP_DIR}/scripts/install.mjs" "$@"
fi
