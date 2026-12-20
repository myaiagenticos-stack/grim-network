#!/usr/bin/env bash
# GRIM Network Intelligence Engine — user install (no root, no system changes).
# Zero runtime dependencies: Python 3.10+ standard library only.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 not found. Install Python 3.10+ first." >&2
    exit 1
fi

echo "==> Installing grim-network (user site)..."
if python3 -m pip --version >/dev/null 2>&1; then
    python3 -m pip install --user .
else
    echo "pip not available; falling back to a ~/.local/bin symlink."
    mkdir -p "$HOME/.local/bin"
    cat > "$HOME/.local/bin/grimnet" <<EOF
#!/usr/bin/env bash
exec python3 -m grimnet "\$@"
EOF
    chmod +x "$HOME/.local/bin/grimnet"
    echo "Note: run grimnet from this directory, or add it to PYTHONPATH:"
    echo "  export PYTHONPATH=\"$(pwd):\$PYTHONPATH\""
fi

echo "==> Verifying..."
if command -v grimnet >/dev/null 2>&1; then
    grimnet version
else
    python3 -m grimnet version
    echo "Note: ~/.local/bin may not be on your PATH yet."
fi

echo "Done. Try: grimnet diagnostics   |   grimnet scan 127.0.0.1 -p 22,80,443"
echo "Optional: install Nmap yourself (your distro package) to enable the adapter engine."
echo "GRIM Network never bundles or downloads Nmap — see docs/architecture/LICENSE_COMPLIANCE.md"
