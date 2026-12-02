#!/usr/bin/env bash
# Bootstrap script for exitwarden.
#   Copies this project to /opt/exitwarden, creates the `exitwarden` command and starts the
#   interactive deployment wizard. On a host where exitwarden is deployed, the wizard first puts
#   this version into effect: that is how exitwarden is updated.
# Usage (on the host, as root):
#   sudo bash install.sh                                   # the wizard
#   sudo bash install.sh --from-backup FILE [--yes]        # deploy a backup without questions
# Invoked as `sh install.sh` (dash), the script has neither BASH_SOURCE nor pipefail, so it
# re-executes itself with bash.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail

INSTALL_DIR=/opt/exitwarden
BIN=/usr/local/bin/exitwarden

red()  { printf '\033[31m%s\033[0m\n' "$*"; }
grn()  { printf '\033[32m%s\033[0m\n' "$*"; }
ylw()  { printf '\033[33m%s\033[0m\n' "$*"; }

# 1. Root check
if [ "$(id -u)" -ne 0 ]; then
  red "Run this as root: sudo bash install.sh"
  exit 1
fi

# 2. python3 check
if ! command -v python3 >/dev/null 2>&1; then
  ylw "python3 was not found; trying to install it with apt"
  apt-get update -y && apt-get install -y python3 || {
    red "Installing python3 failed. Install python3 by hand, then run this script again."; exit 1; }
fi
# Python 3.9 is the minimum: the oldest version the regression suite runs on in CI.
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
  red "Python 3.9 or later is required (found $(python3 --version 2>&1)). Upgrade python3 and retry."; exit 1
fi
grn "python3: $(python3 --version 2>&1)"

# 3. nft (nftables), for the firewall layer: the kill switch's firewall part, the IPv6 guard and the
#    gateway guard. Without it exitwarden runs, but every apply says that these are missing.
if ! command -v nft >/dev/null 2>&1; then
  ylw "nft was not found; trying to install nftables with apt"
  if ! { apt-get update -y && apt-get install -y --no-install-recommends nftables; }; then
    ylw "Installing nftables failed: the firewall layer is missing until nftables is installed."
  fi
fi

# 4. Copy the project to /opt/exitwarden
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
grn "Install directory: $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
DEST_DIR="$(cd "$INSTALL_DIR" && pwd)"
if [ "$SRC_DIR" = "$DEST_DIR" ]; then
  # The script runs from a checkout or archive unpacked in /opt/exitwarden itself: source and
  # destination are one directory, and the rm -rf of the other branch would delete the source.
  grn "The source directory is the install directory; nothing is copied"
else
  # On an upgrade or reinstall the package, web and docs trees are removed before the copy:
  # cp -r merges into an existing directory, so files that are not in the copied version would
  # stay behind and still be imported, served or read.
  rm -rf "$INSTALL_DIR/exitwarden" "$INSTALL_DIR/web" "$INSTALL_DIR/docs"
  for item in exitwarden web README.md LICENSE docs; do
    [ -e "$SRC_DIR/$item" ] && cp -r "$SRC_DIR/$item" "$INSTALL_DIR/"
  done
fi
find "$INSTALL_DIR" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true

# 5. Create the exitwarden command
cat > "$BIN" <<EOF
#!/bin/sh
exec env PYTHONPATH=$INSTALL_DIR python3 -m exitwarden "\$@"
EOF
chmod +x "$BIN"
grn "Created the command: exitwarden (runs python3 -m exitwarden)"

# 6. Start the deployment wizard, with the options this script was given
grn "Starting the deployment wizard"
echo
exec env PYTHONPATH="$INSTALL_DIR" python3 -m exitwarden install "$@"
