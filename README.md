# NanoKVM Moonlight

NanoKVM Moonlight is a lightweight, open-source Moonlight IP-KVM host for the Sipeed NanoKVM (SG2002 RISC-V).

It replaces the stock Go `NanoKVM-Server` and browser WebRTC stream with a small Rust daemon and patched SG2002 hardware encoder libraries. You connect with the standard [Moonlight](https://github.com/moonlight-stream/moonlight-qt) client at up to 1080p and 60 FPS.

## Supported Hardware

- Sipeed NanoKVM Cube (Lite and Full, SG2002)
- Sipeed NanoKVM PCIe (SG2002)

## Features

- **Hardware H.265 and H.264 encoding**: Patched `libkvm_mmf.so` and `libkvm.so` enable `PT_H265` on the SG2002 VPU with zero CPU pixel copy. If stock `dl_lib` libraries are installed, the daemon falls back to H.264 automatically.
- **No bundled VPN or agent**: Connect over your LAN, WireGuard, or existing Tailscale subnet. Video RTP stays unencrypted to reduce CPU load on the single RISC-V core. ENet control and input use AES-128-GCM (`SS_ENC_CONTROL_V2`).
- **Moonlight host protocol**: Supports HTTP pairing, mTLS HTTPS (`rustls`), RTSP handshake, ENet control and input, Video RTP with Reed-Solomon FEC, and an Audio RTP listener.
- **USB HID input**: Writes reports directly to `/dev/hidg0` (keyboard), `/dev/hidg1` (relative mouse and wheel), and `/dev/hidg2` (absolute mouse, 0 to 32767).
- **Embedded Web UI**: Serves one local HTML page on port `80` with no external dependencies:
  - Approve or cancel pending Moonlight pairing requests with a 4-digit PIN.
  - List and unpair saved Moonlight clients.
  - Set hostname, codec (`auto`, `hevc`, `h264`), max FPS (`30` or `60`), bitrate cap (`500` to `10000` Kbps), FEC (`0` to `20` percent), mouse mode, and optional Web UI password.
  - Read HDMI signal, resolution, encoder mode, stream counters, memory usage, load average, and PWR/HDD LED state.
  - Trigger Force Keyframe, Reset HDMI, Release Keys, ATX Power (`500 ms` short press or `5 s` force off), and ATX Reset.
- **Safe installation**: Installs into `/kvmapp/moonlight/` on the stock SD card OS. It backs up `/etc/init.d/S95nanokvm` and includes a rollback script.

## Network Ports

| Port | Protocol | Function |
| :--- | :--- | :--- |
| `80` | TCP | Web UI and REST API (override with `web_port` or `--web-port`) |
| `47989` | TCP | Moonlight HTTP (`/serverinfo`, `/pair`) |
| `47984` | TCP | Moonlight HTTPS mTLS (`/applist`, `/launch`, `/resume`, `/cancel`) |
| `48010` | TCP | Moonlight RTSP session setup |
| `47998` | UDP | Video RTP and Reed-Solomon FEC |
| `47999` | UDP | ENet control and HID input (AES-128-GCM) |
| `48000` | UDP | Audio RTP listener (reserved for optional USB audio) |

## Flash MicroSD Card

Use a prebuilt microSD image to flash a fresh card for a Sipeed NanoKVM (SG2002). The image is based on Sipeed's official `2.5.4` SD card image with `nanokvm-moonlight` preinstalled and the stock `NanoKVM-Server` disabled.

### Option 1: Flash the Image

1. Write `dist/nanokvm-moonlight-sg2002-sd.img.xz` to a microSD card (minimum 4 GB) with **balenaEtcher**, **Raspberry Pi Imager** (select **Use custom**), or `dd`:

```bash
xz -dc dist/nanokvm-moonlight-sg2002-sd.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync
```

2. Replace `/dev/sdX` with your microSD card device.
3. Insert the card into the NanoKVM and connect Ethernet and power.
4. On first boot, the root filesystem expands automatically to use the card space (up to 8 GB).
5. Find the device IP on your router DHCP table and open `http://<nanokvm-ip>/`.
6. Default SSH access remains enabled (`root` / `root`) so you can inspect logs or change settings.

### Option 2: Build the MicroSD Image Yourself

Run the build script on a Linux host with `sudo`, `curl`, `xz`, `e2fsprogs`, and `tar`:

```bash
./scripts/build-sd-image.sh
```

The script downloads Sipeed's `2.5.4` base image, installs `dist/nanokvm-moonlight-riscv64.tar.gz`, verifies the ext4 filesystem, and writes `dist/nanokvm-moonlight-sg2002-sd.img.xz` with a `.sha256` file.

## Install Over Existing Stock OS

1. Clone this repository.
2. Run the deploy script from the `deploy` directory:

```bash
cd deploy
./deploy.sh root@<nanokvm-ip> --disable-extras
```

The `--disable-extras` flag stops and disables `S98tailscaled` and `S96picoclaw` to free RAM on the 256 MB board. Omit this flag if you need those services.

## Pair Moonlight

1. Open `http://<nanokvm-ip>/` in a web browser.
2. Open Moonlight on your computer and add `<nanokvm-ip>` as a host.
3. Select the host in Moonlight. Moonlight displays a 4-digit PIN.
4. Enter that 4-digit PIN in the **Moonlight Pairing** section of the Web UI.
5. Select **Pair**.
6. Select **NanoKVM Desktop** in Moonlight to start the stream.

## Roll Back to Stock Firmware

Run the rollback script to stop `nanokvm-moonlight` and restore the stock `NanoKVM-Server`:

```bash
cd deploy
./rollback.sh root@<nanokvm-ip>
```

## Optional USB Audio

The standard SG2002 NanoKVM has no HDMI audio capture path. To check if your kernel supports USB Audio Class 1 (`CONFIG_USB_CONFIGFS_F_UAC1` or `usb_f_uac1.ko`), run on the device:

```sh
/kvmapp/moonlight/enable-uac1.sh
```

The UDP `:48000` audio listener is active, but ALSA capture to Opus encoding is not wired into the daemon yet.

## Package Contents

The release tarball [`dist/nanokvm-moonlight-riscv64.tar.gz`](dist/nanokvm-moonlight-riscv64.tar.gz) (1.6 MB) contains:

- `nanokvm-moonlight`: Stripped `riscv64gc-unknown-linux-musl` dynamic PIE binary (2.1 MB).
- `dl_lib/libkvm_mmf.so` and `dl_lib/libkvm.so`: Patched SG2002 encoder libraries with `PT_H265` and IDR request support.
- `S95nanokvm-moonlight`: SysV init script.
- `enable-uac1.sh`: Helper script to attach `f_uac1` USB audio if the kernel supports it.

The source patch for Sipeed's SG2002 video libraries is in [`firmware/sg2002-h265/sg2002-h265.patch`](firmware/sg2002-h265/sg2002-h265.patch).

## Build and Test

Run unit and protocol tests on your host machine:

```bash
cargo test
```

Run the daemon with simulated HDMI, HID, and GPIO hardware:

```bash
cargo run -- --mock --config-dir /tmp/nkm-test --web-port 18080
```

## Hardware Status

Unit tests, H.265 library symbol checks, and a `qemu-riscv64-static` boot smoke test pass. End-to-end HDMI capture, USB HID output, and live Moonlight-Qt streaming still require testing on a physical NanoKVM board. Check `/var/log/nanokvm-moonlight.log` on the device if video initialization fails.
