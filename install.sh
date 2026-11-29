#!/usr/bin/env bash
# Builds and installs controlcenter-daemon. Joining a panel is a separate step:
#   sudo controlcenter-daemon join https://panel:4382 <token> --fingerprint <sha256>
# Arguments after `--` are passed to `join`, e.g.:
#   curl -fsSL …/install.sh | sudo bash -s -- https://panel:4382 ccj_xxx --fingerprint ABC…
set -euo pipefail

REPO="https://code.weexnes.dev/ControlCenter/ControlCenter.Daemon.git"
INSTALL_DIR="/opt/controlcenter-daemon"

if [ "$EUID" -ne 0 ]; then
  echo "Run as root (sudo): the daemon manages VMs, services, packages and accounts." >&2
  exit 1
fi
for bin in git dotnet; do
  command -v "$bin" >/dev/null || { echo "Missing dependency: $bin (install git and the .NET 10 SDK)" >&2; exit 1; }
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "[+] Cloning $REPO"
git clone --depth 1 "$REPO" "$TMP/src"
echo "[+] Building"
dotnet publish "$TMP/src/ControlCenter.Daemon.csproj" -c Release -o "$TMP/out" --nologo -v quiet
install -d -m 0755 "$INSTALL_DIR"
cp -a "$TMP/out/." "$INSTALL_DIR/"
chmod 0755 "$INSTALL_DIR/ControlCenter.Daemon"
ln -sf "$INSTALL_DIR/ControlCenter.Daemon" /usr/local/bin/controlcenter-daemon

# Upgrades keep the enrollment and restart the running service.
if systemctl is-enabled controlcenter-daemon >/dev/null 2>&1; then
  systemctl restart controlcenter-daemon
  echo "[+] Upgraded and restarted the running service."
fi

if [ "$#" -ge 2 ]; then
  exec /usr/local/bin/controlcenter-daemon join "$@"
fi

echo
echo "Installed $(controlcenter-daemon version)."
echo "Next: create a join command in the panel (Settings → Nodes → Add node) and run it here."
echo "Optional tools the panel uses when present: libvirt (virsh, virt-install, osinfo-db-tools),"
echo "qemu-img, smartmontools, lvm2, docker/podman, firewalld or ufw, wireguard-tools."
