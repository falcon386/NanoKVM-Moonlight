#!/usr/bin/env bash
set -euo pipefail

# Deploy NanoKVM Moonlight to a Sipeed NanoKVM (Cube / PCIe, SG2002) over SSH.
# Usage: ./deploy.sh root@<nanokvm-ip> [--disable-extras]

if [ $# -lt 1 ]; then
    echo "Usage: $0 root@<nanokvm-ip> [--disable-extras]"
    exit 1
fi

TARGET="$1"
DISABLE_EXTRAS="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
STAGE="$SCRIPT_DIR/../dist/nanokvm-moonlight-riscv64.tar.gz"

if [ ! -f "$STAGE" ]; then
    echo "ERROR: Package not found at $STAGE"
    exit 1
fi

echo "[1/4] Uploading bundle to $TARGET:/tmp/ ..."
scp "$STAGE" "$TARGET:/tmp/nanokvm-moonlight-riscv64.tar.gz"

echo "[2/4] Backing up stock S95nanokvm and installing /kvmapp/moonlight ..."
ssh "$TARGET" "sh -s -- '$DISABLE_EXTRAS'" << 'EOF'
set -e
mkdir -p /kvmapp/moonlight/backup /etc/nanokvm-moonlight
if [ -f /etc/init.d/S95nanokvm ] && [ ! -f /kvmapp/moonlight/backup/S95nanokvm.stock ]; then
    cp /etc/init.d/S95nanokvm /kvmapp/moonlight/backup/S95nanokvm.stock
fi
tar -xzf /tmp/nanokvm-moonlight-riscv64.tar.gz -C /kvmapp/moonlight --strip-components=1
rm -f /tmp/nanokvm-moonlight-riscv64.tar.gz
chmod +x /kvmapp/moonlight/nanokvm-moonlight /kvmapp/moonlight/S95nanokvm-moonlight /kvmapp/moonlight/enable-uac1.sh

# Disable stock server autorun and install our init script
if [ -f /etc/init.d/S95nanokvm ]; then
    /etc/init.d/S95nanokvm stop || true
    chmod -x /etc/init.d/S95nanokvm
fi
cp /kvmapp/moonlight/S95nanokvm-moonlight /etc/init.d/S95nanokvm-moonlight
chmod +x /etc/init.d/S95nanokvm-moonlight

if [ "$1" = "--disable-extras" ]; then
    for s in S98tailscaled S96picoclaw; do
        if [ -f "/etc/init.d/$s" ]; then
            "/etc/init.d/$s" stop 2>/dev/null || true
            chmod -x "/etc/init.d/$s"
            echo "Disabled $s"
        fi
    done
fi
EOF

echo "[3/4] Starting nanokvm-moonlight ..."
ssh "$TARGET" "/etc/init.d/S95nanokvm-moonlight restart"

echo "[4/4] Verifying Web UI & Moonlight serverinfo ..."
ssh "$TARGET" "sleep 1 && cat /var/log/nanokvm-moonlight.log | tail -n 15"
echo ""
echo "Done! Open http://<nanokvm-ip>/ to configure & pair Moonlight."
echo "To revert to stock NanoKVM firmware: ./rollback.sh $TARGET"
