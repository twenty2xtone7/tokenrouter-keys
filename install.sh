#!/usr/bin/env bash
# Deploy the layout the CLI expects: modules + solver.py into
# ~/.local/lib/tokenrouter/, the venv under ~/.local/lib/EzSolver/, and the
# CLI on PATH in ~/.local/bin/.
#
# usage: ./install.sh [--no-deps]     (--no-deps: skip venv + pip)
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
lib=$HOME/.local/lib/tokenrouter
venv=$HOME/.local/lib/EzSolver/.venv

install -d "$lib" "$HOME/.local/bin"
install -m 644 "$here"/lib/tokenrouter/*.py "$lib/"
# browser_signup.py imports solver from its own directory; ship it beside.
install -m 644 "$here"/lib/ezsolver/solver.py "$lib/"
install -m 755 "$here"/bin/tokenrouter-keys "$HOME/.local/bin/tokenrouter-keys"

if [ -x "$venv/bin/python" ]; then
    echo "install: venv present ($venv)"
elif [ "${1:-}" = "--no-deps" ]; then
    echo "install: venv skipped (--no-deps)"
else
    python3 -m venv "$venv"
    "$venv/bin/pip" install --quiet --upgrade pip
    "$venv/bin/pip" install --quiet nodriver curl_cffi
    echo "install: venv created ($venv)"
fi

echo "install: modules -> $lib"
echo "install: CLI     -> $HOME/.local/bin/tokenrouter-keys"
