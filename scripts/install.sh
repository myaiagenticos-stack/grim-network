#!/usr/bin/env bash
# GRIM Network installer — builds the Rust binary and installs to ~/.local/bin
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found. Install Rust: https://rustup.rs" >&2
    exit 1
fi

echo "==> Building grimnet (release, zero dependencies)..."
cargo build --release

DEST="${HOME}/.local/bin"
mkdir -p "${DEST}"
install -m 0755 target/release/grimnet "${DEST}/grimnet"
echo "==> Installed: ${DEST}/grimnet"

case ":${PATH}:" in
    *":${DEST}:"*) ;;
    *) echo "warning: ${DEST} is not on your PATH — add it to your shell profile." ;;
esac

if command -v nmap >/dev/null 2>&1; then
    echo "==> Nmap found: $(nmap --version | head -n1)"
else
    echo "warning: Nmap is not installed. GRIM controls your existing Nmap;"
    echo "         install it first, e.g. on Zorin/Ubuntu/Debian:"
    echo "             sudo apt install nmap"
fi

echo "==> Done. Try: grimnet ecosystem"
