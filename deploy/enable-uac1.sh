#!/bin/sh
# Optional helper: attach USB Audio Class 1 (f_uac1) to NanoKVM's composite USB gadget
# so the target PC sees a driverless USB sound card (48 kHz stereo PCM).
# Requires CONFIG_USB_CONFIGFS_F_UAC1 in the NanoKVM kernel (or usb_f_uac1.ko).

set -e
GADGET=/sys/kernel/config/usb_gadget/g0

if [ ! -d "$GADGET" ]; then
    echo "ERROR: USB gadget $GADGET not found" >&2
    exit 1
fi

modprobe usb_f_uac1 2>/dev/null || true

if ! mkdir "$GADGET/functions/uac1.usb0" 2>/dev/null; then
    if [ ! -d "$GADGET/functions/uac1.usb0" ]; then
        echo "UNAVAILABLE: Your kernel does not include CONFIG_USB_CONFIGFS_F_UAC1 / usb_f_uac1.ko." >&2
        echo "Rebuild the SG2002 kernel with CONFIG_USB_CONFIGFS_F_UAC1=m to enable USB audio passthrough." >&2
        exit 2
    fi
fi

# 48 kHz stereo 16-bit playback from target PC -> capture on NanoKVM ALSA
echo 3 > "$GADGET/functions/uac1.usb0/p_chmask"
echo 48000 > "$GADGET/functions/uac1.usb0/p_srate"
echo 2 > "$GADGET/functions/uac1.usb0/p_ssize"
# Disable mic (capture on target) to save dwc2 USB endpoints
echo 0 > "$GADGET/functions/uac1.usb0/c_chmask"

PREV_UDC="$(cat "$GADGET/UDC")"
echo "" > "$GADGET/UDC"
[ -L "$GADGET/configs/c.1/uac1.usb0" ] || ln -s "$GADGET/functions/uac1.usb0" "$GADGET/configs/c.1/"
if [ -n "$PREV_UDC" ]; then
    echo "$PREV_UDC" > "$GADGET/UDC"
else
    ls /sys/class/udc/ | head -n1 > "$GADGET/UDC"
fi

echo "OK: uac1.usb0 attached. Check 'arecord -l' on NanoKVM for the UAC1Gadget ALSA device."
