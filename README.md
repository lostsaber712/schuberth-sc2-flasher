# Schuberth SC2 (SC2V2) Linux Firmware Flasher

Native, dependency-free Python tool to inspect, verify, and flash official firmware updates on a **Schuberth SC2 (SC2V2)** communication system under Linux — without Windows, Wine, VMs, or `sudo`.

Tested and verified live on **Bazzite Linux (Fedora)** upgrading an **SC2V2** from `v2.3.1` to `v2.5`.

> **Disclaimer:** This is an **unofficial, independent open-source project** and is **not affiliated with, endorsed by, or supported by SCHUBERTH GmbH or Sena Technologies, Inc.** All product names and trademarks belong to their respective owners.
>
> Firmware flashing always carries a small risk of bricking hardware if interrupted or used on unsupported hardware revisions. This tool validates the image magic, product ID (`0x3217`), and MD5 checksums of every partition before touching flash memory, and supports `--dry-run`. Use at your own risk.

## Features

- **Zero external dependencies:** Pure Python 3 standard library + Linux `/dev/hidraw*`.
- **Rootless operation:** Works as a regular user via a single `udev` rule.
- **Official firmware manifest support:** Queries `firmware.sena.com` directly to check/download the latest official SC2V2 firmware image.
- **Full container validation:** Verifies magic bytes, target product ID (`0x3217`), and per-block MD5 digests before flashing.
- **Complete SC2V2 support:**
  - Bluetooth MCU (`092b:3217`): `SC2.img` (`CSR-dfu2`) + `vp.bin` (Voice Prompts) + `BT_RUN_LOADER` reboot & post-flash version verification.
  - Airoha Submesh MCU (`092b:3220`): Automatic version check with skip when already up to date, plus full CRC-16/XMODEM chunk and image verification when an update is needed.

## Supported Hardware

- **Schuberth SC2 (v2 / SC2V2)** — USB VID:PID `092b:3217` (BT) + `092b:3220` (Airoha Submesh 3.0)
- *Not tested on SC2 v1 (`092b:3170`) or SC2 Standard (`092b:321d`). The tool refuses to flash mismatched product IDs.*

## Setup

### 1. Install the `udev` rule (once)

Install [`udev/70-schuberth-sc2.rules`](udev/70-schuberth-sc2.rules) so your user has access to the SC2 `hidraw` devices without `sudo`:

```bash
sudo cp udev/70-schuberth-sc2.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger -s hidraw -s usb
```

*(The filename prefix `70-` is intentional so systemd processes `TAG+="uaccess"` before `73-seat-late.rules`.)*

### 2. Connect the SC2

1. Leave the SC2 **powered off**.
2. Connect it with a **data-capable USB-C cable** directly to a rear motherboard USB port.

> **Important USB Port Note (AMD B450 / 400-series chipsets):**
> The SC2 uses an internal USB 2.0 hub (`1a40:0101` Terminus FE1.1s). On AMD 400-series chipset xHCI controllers, Full-Speed Interrupt OUT transfers to `092b:3217` can time out (`Errno 110` / hanging at ~20% on Windows). If `info` reports a timeout on `092b:3217`, plug the SC2 into a **CPU-attached USB port** on the back of your motherboard (typically the red/blue USB 3 ports directly next to Ethernet/audio).

## Usage

### Read-only device diagnostics
```bash
./sc2_flasher.py info
```

### Check for (and download) the latest official firmware
```bash
./sc2_flasher.py check-latest
./sc2_flasher.py check-latest --download --output-dir firmware
```

### Inspect & MD5-verify a firmware `.img` file
```bash
./sc2_flasher.py inspect firmware/SC2-v2.5-build0.img
```

### Dry-run pre-flight check (writes nothing)
```bash
./sc2_flasher.py flash firmware/SC2-v2.5-build0.img --dry-run
```

### Flash firmware
```bash
# Full update (checks Mesh version first, skips Mesh if already identical, then flashes BT + VP)
./sc2_flasher.py flash firmware/SC2-v2.5-build0.img

# Skip Mesh phase completely (e.g. if Mesh is already verified up to date)
./sc2_flasher.py flash firmware/SC2-v2.5-build0.img --skip-mesh

# Skip Voice Prompts (faster, only updates BT firmware)
./sc2_flasher.py flash firmware/SC2-v2.5-build0.img --skip-vp
```

Do **not** unplug the USB-C cable until the script finishes `BT_RUN_LOADER`, waits for USB re-enumeration, and reports the updated firmware version (~5–6 minutes for BT + Voice Prompts).

## Protocol Documentation

See [`PROTOCOL.md`](PROTOCOL.md) for the reverse-engineered USB-HID packet formats, command tables, and firmware container layout.
