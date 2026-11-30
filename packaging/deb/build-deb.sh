#!/bin/sh
# Builds controlcenter-daemon_<version>_amd64.deb from a `dotnet publish` output folder.
# Usage: build-deb.sh <publish-dir> <version> <out-dir>
# Uses dpkg-deb when available, otherwise assembles the archive with ar + tar (same format).
set -eu

PUB="$1"
VERSION="$2"
mkdir -p "$3"
OUT="$(cd "$3" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="controlcenter-daemon"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT

mkdir -p "$ROOT/opt/$PKG" "$ROOT/usr/bin" "$ROOT/lib/systemd/system" "$ROOT/DEBIAN" "$OUT"
cp -a "$PUB/." "$ROOT/opt/$PKG/"
chmod 0755 "$ROOT/opt/$PKG/ControlCenter.Daemon"
ln -s "/opt/$PKG/ControlCenter.Daemon" "$ROOT/usr/bin/controlcenter-daemon"
install -m 0644 "$HERE/../aur/controlcenter-daemon.service" "$ROOT/lib/systemd/system/$PKG.service"

SIZE=$(du -sk "$ROOT" | cut -f1)
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: $PKG
Version: $VERSION
Architecture: amd64
Maintainer: WeeXnes <weexnes@weexnes.dev>
Installed-Size: $SIZE
Depends: libc6, zlib1g, util-linux, iproute2
Recommends: libvirt-daemon-system, libvirt-clients, qemu-system-x86, ovmf
Suggests: virtinst, osinfo-db-tools, swtpm-tools, smartmontools, lvm2, docker.io | podman, firewalld | ufw, wireguard-tools
Section: admin
Priority: optional
Homepage: https://code.weexnes.dev/ControlCenter/ControlCenter.Daemon
Description: ControlCenter node daemon
 Connects this server to a ControlCenter panel over an outbound WebSocket and
 serves telemetry, VM management (libvirt), consoles, services, storage,
 containers, accounts, updates, firewall and log shipping.
CTRL

cat > "$ROOT/DEBIAN/postinst" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable --now controlcenter-daemon.service || true
  systemctl try-restart controlcenter-daemon.service || true
fi
echo "If the ControlCenter panel runs on this machine, the daemon joins it automatically."
echo "Otherwise run the join command from the panel (Settings -> Nodes -> Add node)."
SCRIPT
cat > "$ROOT/DEBIAN/prerm" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
  systemctl disable --now controlcenter-daemon.service || true
fi
SCRIPT
cat > "$ROOT/DEBIAN/postrm" <<'SCRIPT'
#!/bin/sh
set -e
[ -d /run/systemd/system ] && systemctl daemon-reload || true
if [ "$1" = "purge" ]; then rm -rf /etc/controlcenter /var/lib/controlcenter-daemon; fi
SCRIPT
chmod 0755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

DEB="$OUT/${PKG}_${VERSION}_amd64.deb"
if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --root-owner-group --build "$ROOT" "$DEB"
else
  W="$(mktemp -d)"
  (cd "$ROOT" && tar --owner=0 --group=0 -czf "$W/control.tar.gz" -C DEBIAN .)
  (cd "$ROOT" && tar --owner=0 --group=0 --exclude=./DEBIAN -czf "$W/data.tar.gz" .)
  printf '2.0\n' > "$W/debian-binary"
  rm -f "$DEB"
  (cd "$W" && ar rc "$DEB" debian-binary control.tar.gz data.tar.gz)
  rm -rf "$W"
fi
echo "Built $DEB"
