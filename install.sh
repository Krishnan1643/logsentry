#!/usr/bin/env bash
set -e

echo "Installing LogSentry..."

# POSIX-compliant redirect works across all shells (bash, dash, zsh)
if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required but not found. Install it first." >&2
    exit 1
fi

# Install LogSentry directly without upgrading system pip
python3 -m pip install . --quiet --break-system-packages

if command -v logsentry >/dev/null 2>&1; then
    echo "Done. 'logsentry' is on your PATH."
    logsentry --version
else
    echo "Installed, but 'logsentry' isn't on PATH yet."
    echo "You may need to add ~/.local/bin to PATH, e.g.:"
    echo '  export PATH="$HOME/.local/bin:$PATH"'
fi
