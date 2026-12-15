#!/usr/bin/env bash
# Install netfence. Build first as your normal user, then run this with sudo:
#   ./dev.sh build --release
#   sudo packaging/install.sh            (or: sudo packaging/install.sh uninstall)
# On a server without a desktop, "./dev.sh build --release -p netfence" leaves the window out.
# The output of "./build.sh linux" in dist/linux is used instead if it is newer, so a server needs no Rust.
set -euo pipefail
cd "$(dirname "$0")/.."
# A Mac has no Linux to install this in, except the one inside Docker Desktop.
[ "$(uname)" != Darwin ] || exec packaging/docker-desktop.sh "$@"
[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
user="${SUDO_USER:-}"

if [ "${1:-}" = uninstall ]; then
  systemctl disable --now netfence.service || true
  netfence cleanup || true
  rm -f /usr/local/bin/netfence /usr/local/bin/netfence-gui \
        /etc/systemd/system/netfence.service /usr/local/share/applications/netfence.desktop
  systemctl daemon-reload
  echo "Removed. Your policies are still in /etc/netfence."
  exit 0
fi

for tool in nft ip; do
  command -v $tool >/dev/null || { echo "Missing \"$tool\". Install nftables and iproute2 first." >&2; exit 1; }
done
command -v wg >/dev/null || echo "Note: install wireguard-tools if you want to use WireGuard tunnels."
home="$(getent passwd "${user:-root}" | cut -d: -f6)"
target="${CARGO_TARGET_DIR:-$home/.cache/netfence-target}/release"
if [ dist/linux/netfence -nt "$target/netfence" ]; then target=dist/linux; fi
[ -x "$target/netfence" ] || {
  echo "No build found in $target or dist/linux. Run ./dev.sh build --release first." >&2; exit 1; }
echo "Installing from $target"

install -Dm755 "$target/netfence" -t /usr/local/bin
install -Dm644 packaging/netfence.service -t /etc/systemd/system
if [ -x "$target/netfence-gui" ]; then
  install -Dm755 "$target/netfence-gui" -t /usr/local/bin
  install -Dm644 packaging/netfence.desktop -t /usr/local/share/applications
fi
getent group netfence >/dev/null || groupadd --system netfence
[ -z "$user" ] || usermod -aG netfence "$user"
systemctl daemon-reload
systemctl enable netfence.service
systemctl restart netfence.service
echo "Installed. Log out and back in so that your membership of the netfence group takes effect."
