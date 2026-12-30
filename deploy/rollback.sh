#!/usr/bin/env bash
set -euo pipefail

# Roll back from NanoKVM Moonlight to stock NanoKVM-Server over SSH.
# Usage: ./rollback.sh root@<nanokvm-ip>

if [ $# -lt 1 ]; then
    echo "Usage: $0 root@<nanokvm-ip>"
    exit 1
fi

TARGET="$1"
ssh "$TARGET" 'sh -s' << 'EOF'
set -e
if [ -x /etc/init.d/S95nanokvm-moonlight ]; then
    /etc/init.d/S95nanokvm-moonlight stop || true
    rm -f /etc/init.d/S95nanokvm-moonlight
fi
if [ -f /kvmapp/moonlight/backup/S95nanokvm.stock ]; then
    cp /kvmapp/moonlight/backup/S95nanokvm.stock /etc/init.d/S95nanokvm
fi
if [ -f /etc/init.d/S95nanokvm ]; then
    chmod +x /etc/init.d/S95nanokvm
    /etc/init.d/S95nanokvm restart
fi
for s in S98tailscaled S96picoclaw; do
    [ -f "/etc/init.d/$s" ] && chmod +x "/etc/init.d/$s" || true
done
echo "Rolled back to stock NanoKVM-Server."
EOF
