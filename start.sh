#!/bin/sh
set -eu

REPO="${KAMISM_REPO:-tranlong404/kamism-lite}"
BIN="./kamism-lite"
URL="https://github.com/${REPO}/releases/latest/download/kamism-lite-linux-x86_64"

if [ ! -f "$BIN" ] || [ "${KAMISM_AUTO_UPDATE:-0}" = "1" ]; then
  echo "[kamism-lite] Downloading prebuilt Linux binary from ${URL}..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$URL" -o "${BIN}.tmp"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "${BIN}.tmp" "$URL"
  else
    echo "[kamism-lite] Error: neither curl nor wget is installed." >&2
    exit 1
  fi
  mv "${BIN}.tmp" "$BIN"
fi

chmod +x "$BIN"
exec "$BIN"
