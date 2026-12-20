# Schuberth SC2V2 USB-HID & Firmware Protocol

Technical notes reverse-engineered from **SCHUBERTH Bluetooth Device Manager v1.6.2** and verified against live **SC2V2** hardware (`v2.3.1` -> `v2.5`).

## USB Hardware Topology

The Schuberth SC2 (v2 / SC2V2) contains an internal 4-port USB 2.0 hub (`1a40:0101` Terminus Technology FE1.1s) with two MCU endpoints behind it:

| Port | VID:PID | Speed | Description | Transport |
|------|---------|-------|-------------|-----------|
| Port 1 | `092b:3217` | Full-Speed (12 Mbps) | Sena SC2 Bluetooth MCU (`CSR-dfu2`, `bcdDevice 36.05`) | HID Usage Page `0xFF00` / Usage `0x01`, EP `0x02` Interrupt OUT (64 B), EP `0x81` Interrupt IN (16 B) |
| Port 2 | `092b:3220` | High-Speed (480 Mbps) | MediaTek/Airoha Submesh 3.0 MCU | HID Usage Page `0xFF00` / Usage `0x01`, Control `SET_REPORT` / `GET_REPORT` (Input) |

> **USB Controller Compatibility Note:** On some AMD 400-series chipset xHCI controllers (`03:00.0`), Full-Speed Interrupt OUT transfers to `092b:3217` behind the internal Terminus FE1.1s hub continuously NAK/time out (`ETIMEDOUT`), whereas CPU-integrated xHCI ports work reliably. This is also a common cause of official Windows updater hangs around 20%.

---

## Firmware Image Container (`.img`)

Official manifests and images are hosted at:
- Manifest (latest): `https://firmware.sena.com/senabluetoothmanager/Firmware`
- Manifest (previous): `https://firmware.sena.com/senabluetoothmanager/Revisions`
- Image URL: `https://firmware.sena.com/senabluetoothmanager/<filename>`

### Header Layout (Little-Endian)
- `0x00..0x17` (24 B): Null-terminated version string (e.g. `v2.5-build0`)
- `0x18..0x1B` (`u32`): Magic `0xE6C52819`
- `0x1C..0x1F` (`u32`): Product ID (`0x3217` for SC2V2, `0x3170` for SC2 v1)
- `0x20..0x23` (`u32`): Number of blocks (`nblocks`)
- `0x24..0x24 + nblocks * 32`: Basic block table (`btype, bflag, offset, size, md5[16]`)
- `0x24 + nblocks * 32`: Extended block descriptors (`312` bytes / `0x138` each):
  - `+0x00` (`u32`): `btype` (`0` = BT `SC2.img`, `1` = Voice Prompts `vp.bin`, `3` = Airoha Submesh `.bin`)
  - `+0x04` (`u32`): `bflag` (partition selector passed to BT `CMD 0x05`)
  - `+0x08` (`u32`): Payload file offset
  - `+0x0C` (`u32`): Payload size in bytes
  - `+0x10..0x23` (`5 * u32`): 5-element version tuple (used for Airoha version check)
  - `+0x24` (`u32`): Target PID (`3217` or `3220`)
  - `+0xA8..0x127` (128 B): Null-terminated component filename
  - `+0x128..0x137` (16 B): MD5 digest of payload bytes

---

## Protocol 1: SC2V2 Bluetooth MCU (`092b:3217`)

- **Output Report (ID `0x01`, 1023 bytes / `0x3FF`):** Written via HID Interrupt OUT (`os.write` on `/dev/hidraw*`).
  - `pkt[0] = 0x01` (Report ID)
  - `pkt[1] = cmd`
  - `pkt[2..1022] = payload` (zero-padded)
- **Input Report (ID `0x02`, 67 bytes / `0x43`):** Read via HID Interrupt IN (`os.read` on `/dev/hidraw*`).
  - `resp[0] = 0x02` (Report ID)
  - `resp[1] = last_cmd`
  - `resp[2] = status` (`0` = OK, `1` = BUSY -> keep reading, other = error)
  - `resp[3..66] = response payload`

### Commands
| Cmd | Payload | Response / Function |
|-----|---------|---------------------|
| `0x01` | *(zeros)* | **GET_VERSION:** `resp[3..6]` = `(major, minor, sec_type, sec_val)` (e.g. `2, 3, 2, 1` -> `v2.3.1`; `2, 5, 0, 0` -> `v2.5`) |
| `0x05` | `pkt[2] = bflag` (`0` = BT, `1` = VP) | **ERASE_PARTITION:** Erases target flash region (returns BUSY until complete; ~15 s for BT, ~75 s for VP) |
| `0x06` | `pkt[2..3] = big_endian_u16(len)` (max `1019` / `0x3FB`), `pkt[4..4+len] = data` | **WRITE_CHUNK:** Writes sequential data block (~35 KB/s) |
| `0x07` | *(zeros)* | **VERIFY_BLOCK:** Verifies the previously written partition |
| `0x08` | `pkt[2] = 0x00` | **BT_RUN_LOADER:** Applies flashed `CSR-dfu2` image and reboots the SC2 (~10–25 s) |
| `0x50` | `pkt[2] = 0x00` | **ENTER_MESH_MODE:** Powers up/exposes the Airoha Submesh MCU (`092b:3220`) on Hub Port 2 |

---

## Protocol 2: Airoha Submesh MCU (`092b:3220`)

- **Output Report (ID `0x01`, 62 bytes / `0x3E`):**
  - `pkt[0] = 0x01` (Report ID)
  - `pkt[1] = 0x3C` (60)
  - `pkt[2] = cmd`
  - `pkt[3..61] = payload`
- **Input Report (ID `0x02`, 62 bytes / `0x3E`):** Polled via `HIDIOCGINPUT(0x3E)` (`GET_REPORT(Input, ID=2)`).
  - `buf[0] = 0x02`
  - `buf[1] = chunk_len` (accumulate across reads until `expected_payload_len + 2` bytes received)
  - Reassembled stream: `[cmd, status, payload...]` (`status == 1` = BUSY, `0` = OK)

### Commands
| Cmd | Payload | Expected Payload Len | Function |
|-----|---------|----------------------|----------|
| `0x01` | `pkt[3] = block_type` (`3`) | `5` | **GET_BLOCK_VERSION:** 5-byte version tuple (e.g. `0, 4, 0, 0, 4` for `Submesh_v0.4b4`) |
| `0x02` | *(zeros)* | `6` | **GET_INFO:** 6-byte Bluetooth MAC address |
| `0x05` | *(zeros)* | `0` | **ERASE:** Erase Submesh flash area |
| `0x06` | `pkt[3] = len` (max `58` / `0x3A`), `pkt[4..4+len] = data` | `2` | **WRITE_CHUNK:** Returns little-endian CRC-16/XMODEM (`poly=0x1021, init=0x0000`) of the chunk |
| `0x5B` | `pkt[3] = 0x00, pkt[4] = 0x02, pkt[5..6] = le16(total_crc16)` | `0` | **VERIFY:** Verifies full running CRC-16/XMODEM over all written bytes |
| `0x08` | *(zeros)* | `0` | **RUNLOADER:** Reboots Airoha MCU to apply image |
| `0x0A` | *(zeros)* | `1` | **GET_DFU_RESULT:** Returns 1-byte DFU status code after reboot |
