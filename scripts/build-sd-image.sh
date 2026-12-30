#!/usr/bin/env bash
set -euo pipefail

# Build a ready-to-flash microSD image for Sipeed NanoKVM (SG2002)
# by remastering Sipeed's official stable 2.5.4 SD image.
# Requires Linux with root/sudo, curl, xz, e2fsprogs, and tar.
#
# Usage:
#   ./scripts/build-sd-image.sh [path-to-nanokvm-moonlight-riscv64.tar.gz] [output-dir]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TARBALL="${1:-$ROOT_DIR/dist/nanokvm-moonlight-riscv64.tar.gz}"
OUT_DIR="${2:-$ROOT_DIR/dist}"

BASE_URL="https://github.com/sipeed/NanoKVM/releases/download/2.5.4"
BASE_IMG_XZ="nanokvm-20261217-2.5.4.img.xz"
BASE_IMG="nanokvm-20261217-2.5.4.img"
OUT_IMG="nanokvm-moonlight-sg2002-sd.img"
OUT_XZ="$OUT_DIR/${OUT_IMG}.xz"

if [ ! -f "$TARBALL" ]; then
    echo "ERROR: Package not found: $TARBALL" >&2
    exit 1
fi

WORK="$(mktemp -d /tmp/nanokvm-sd-build.XXXXXX)"
LOOP=""
MNT="$WORK/mnt"
cleanup() {
    set +e
    if mountpoint -q "$MNT" 2>/dev/null; then
        sudo umount "$MNT"
    fi
    if [ -n "$LOOP" ]; then
        sudo losetup -d "$LOOP" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$MNT" "$OUT_DIR"

echo "[1/5] Downloading Sipeed NanoKVM 2.5.4 SD image..."
curl -fsSL -o "$WORK/$BASE_IMG_XZ" "$BASE_URL/$BASE_IMG_XZ"
curl -fsSL -o "$WORK/sha256.txt" "$BASE_URL/sha256.txt"
if grep -q "$BASE_IMG_XZ" "$WORK/sha256.txt"; then
    (cd "$WORK" && grep "$BASE_IMG_XZ" sha256.txt | sha256sum -c -)
fi

echo "[2/5] Decompressing image..."
xz -d "$WORK/$BASE_IMG_XZ"
mv "$WORK/$BASE_IMG" "$WORK/$OUT_IMG"

echo "[3/5] Mounting rootfs partition..."
LOOP="$(sudo losetup -Pf --show "$WORK/$OUT_IMG")"
sudo partprobe "$LOOP" 2>/dev/null || true
sleep 1

ROOT_PART=""
for p in "${LOOP}"p*; do
    [ -b "$p" ] || continue
    if sudo mount -o ro "$p" "$MNT" 2>/dev/null; then
        if [ -d "$MNT/etc/init.d" ] && [ -d "$MNT/kvmapp" ]; then
            sudo umount "$MNT"
            ROOT_PART="$p"
            break
        fi
        sudo umount "$MNT"
    fi
done

if [ -z "$ROOT_PART" ]; then
    echo "ERROR: Could not locate rootfs partition containing /etc/init.d and /kvmapp" >&2
    exit 1
fi

sudo mount "$ROOT_PART" "$MNT"

echo "[4/5] Installing nanokvm-moonlight into $ROOT_PART..."
sudo mkdir -p "$MNT/kvmapp/moonlight/backup" "$MNT/etc/nanokvm-moonlight"
if [ -f "$MNT/etc/init.d/S95nanokvm" ] && [ ! -f "$MNT/kvmapp/moonlight/backup/S95nanokvm.stock" ]; then
    sudo cp "$MNT/etc/init.d/S95nanokvm" "$MNT/kvmapp/moonlight/backup/S95nanokvm.stock"
fi

sudo tar --no-same-owner -xzf "$TARBALL" -C "$MNT/kvmapp/moonlight" --strip-components=1
sudo chmod 755 "$MNT/kvmapp/moonlight/nanokvm-moonlight" \
    "$MNT/kvmapp/moonlight/S95nanokvm-moonlight" \
    "$MNT/kvmapp/moonlight/enable-uac1.sh"

# Disable stock server, Tailscale, and PicoClaw
for s in S95nanokvm S96picoclaw S98tailscaled; do
    if [ -f "$MNT/etc/init.d/$s" ]; then
        sudo chmod -x "$MNT/etc/init.d/$s"
    fi
done
sudo rm -f "$MNT/kvmapp/kvm_new_app"
sudo cp "$MNT/kvmapp/moonlight/S95nanokvm-moonlight" "$MNT/etc/init.d/S95nanokvm-moonlight"
sudo chmod 755 "$MNT/etc/init.d/S95nanokvm-moonlight"

echo "[5/5] Finalizing, checking filesystem, and compressing..."
sudo dd if=/dev/zero of="$MNT/.zero" bs=1M 2>/dev/null || true
sudo rm -f "$MNT/.zero"
sync
sudo umount "$MNT"
sudo e2fsck -fy "$ROOT_PART"
sudo losetup -d "$LOOP"
LOOP=""

xz -T0 -6 -c "$WORK/$OUT_IMG" > "$OUT_XZ"
(cd "$OUT_DIR" && sha256sum "$(basename "$OUT_XZ")" > "$(basename "$OUT_XZ").sha256")
echo "Done: $OUT_XZ"
cat "$OUT_XZ.sha256"
