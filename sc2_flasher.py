#!/usr/bin/env python3
"""
Native Linux Firmware Flasher & Diagnostic Tool for Schuberth SC2 / SC2V2
Reverse-engineered from SCHUBERTH Bluetooth Device Manager v1.6.2.

Supports:
  - SC2V2 Bluetooth MCU (092b:3217): 1023B Output / 67B Input HID protocol
    (Block 0: SC2.img CSR-dfu2, Block 1: vp.bin Voice Prompts)
  - SC2V2 Airoha Submesh MCU (092b:3220): 62B Output / 62B GET_REPORT Input HID protocol
    (Block 2: Submesh_v0.4b4.bin with per-chunk CRC-16/XMODEM and version skip)

Requires udev rule /etc/udev/rules.d/70-schuberth-sc2.rules for rootless hidraw access.
"""

import argparse
import fcntl
import glob
import hashlib
import os
import select
import struct
import sys
import time
import urllib.request

SENA_VID = 0x092B
SC2V2_BT_PID = 0x3217
SC2V2_MESH_PID = 0x3220
IMG_MAGIC = 0xE6C52819
MANIFEST_URL = "https://firmware.sena.com/senabluetoothmanager/Firmware"
FIRMWARE_BASE_URL = "https://firmware.sena.com/senabluetoothmanager/"

# Linux hidraw ioctls (<linux/hidraw.h>)
def _IOC(dir_, type_, nr, size):
    return (dir_ << 30) | (size << 16) | (ord(type_) << 8) | nr

def HIDIOCGINPUT(length):
    return _IOC(3, "H", 0x0A, length)

def HIDIOCSOUTPUT(length):
    return _IOC(3, "H", 0x0B, length)

# Standard CRC-16/XMODEM (poly 0x1021, init 0x0000) matching macOS binary @ 0x10018cdc0
def _build_crc16_table():
    tbl = []
    for i in range(256):
        crc = i << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
        tbl.append(crc)
    return tbl

CRC16_TABLE = _build_crc16_table()

def crc16_xmodem(data: bytes, init: int = 0) -> int:
    crc = init & 0xFFFF
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ CRC16_TABLE[((crc >> 8) ^ b) & 0xFF]
    return crc


# ---------------------------------------------------------------------------
# Firmware Container Parser & Verifier
# ---------------------------------------------------------------------------

class FirmwareBlock:
    def __init__(self, index, btype, bflag, offset, size, version, target_pid, filename, md5_expected, data):
        self.index = index
        self.btype = btype
        self.bflag = bflag
        self.offset = offset
        self.size = size
        self.version = version  # tuple of 5 ints
        self.target_pid = target_pid
        self.filename = filename
        self.md5_expected = md5_expected
        self.data = data

    def verify_md5(self) -> bool:
        return hashlib.md5(self.data).hexdigest() == self.md5_expected


class FirmwareImage:
    def __init__(self, path: str):
        self.path = path
        raw = open(path, "rb").read()
        if len(raw) < 36:
            raise ValueError("File too small to be a valid Sena/Schuberth .img")

        self.version_str = raw[:24].split(b"\x00", 1)[0].decode("latin1", "replace")
        self.magic, self.prod_id, self.nblocks = struct.unpack("<III", raw[24:36])
        if self.magic != IMG_MAGIC:
            raise ValueError(f"Invalid magic: 0x{self.magic:08x} (expected 0x{IMG_MAGIC:08x})")

        self.blocks = []
        ext_base = 36 + self.nblocks * 32
        if ext_base + self.nblocks * 312 > len(raw):
            raise ValueError("Truncated extended block header table")

        for i in range(self.nblocks):
            # Basic 32-byte entry
            b_off = 36 + i * 32
            btype0, bflag0, off0, sz0 = struct.unpack("<IIII", raw[b_off:b_off+16])
            md5_0 = raw[b_off+16:b_off+32].hex()

            # Extended 312-byte entry (0x138)
            e_off = ext_base + i * 312
            e = raw[e_off:e_off+312]
            btype, bflag, boff, bsize = struct.unpack("<IIII", e[0:16])
            vers = struct.unpack("<5I", e[16:36])
            tpid = struct.unpack("<I", e[36:40])[0]
            fname = e[0xA8:0x128].split(b"\x00", 1)[0].decode("latin1", "replace")
            md5_e = e[0x128:0x138].hex()

            if (btype, bflag, boff, bsize) != (btype0, bflag0, off0, sz0) or md5_e != md5_0:
                raise ValueError(f"Header mismatch in block {i}")
            if boff + bsize > len(raw):
                raise ValueError(f"Block {i} exceeds file length")

            chunk = raw[boff:boff+bsize]
            blk = FirmwareBlock(i, btype, bflag, boff, bsize, vers, tpid, fname, md5_e, chunk)
            if not blk.verify_md5():
                raise ValueError(f"MD5 checksum mismatch in block {i} ({fname})!")
            self.blocks.append(blk)

    def summary(self):
        lines = [
            f"Image:      {os.path.basename(self.path)} ({os.path.getsize(self.path):,} bytes)",
            f"Version:    {self.version_str}",
            f"Product ID: 0x{self.prod_id:04X}",
            f"Blocks:     {self.nblocks} (all MD5 verified OK)",
        ]
        for b in self.blocks:
            lines.append(
                f"  [{b.index}] {b.filename:<22s} type={b.btype} flag={b.bflag} "
                f"target={b.target_pid} ver={b.version} size={b.size:>9,} B"
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Linux HIDRAW Discovery & Protocol Drivers
# ---------------------------------------------------------------------------

def find_hidraw(vid: int, pid: int):
    target = f"HID_ID=0003:{vid:08X}:{pid:08X}"
    for syspath in sorted(glob.glob("/sys/class/hidraw/hidraw*")):
        uevent_path = os.path.join(syspath, "device", "uevent")
        try:
            content = open(uevent_path).read()
            if target in content:
                dev = "/dev/" + os.path.basename(syspath)
                phys = ""
                for line in content.splitlines():
                    if line.startswith("HID_PHYS="):
                        phys = line.split("=", 1)[1]
                return dev, phys
        except OSError:
            pass
    return None, None


def wait_for_hidraw(vid: int, pid: int, timeout_s: float = 30.0, poll_s: float = 0.5):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        dev, phys = find_hidraw(vid, pid)
        if dev and os.access(dev, os.R_OK | os.W_OK):
            return dev, phys
        time.sleep(poll_s)
    return None, None


class SC2BluetoothHID:
    """Driver for 092b:3217 (SC2V2 Bluetooth/QCC MCU): 1023B OUT (ID 1), 67B IN (ID 2)."""

    def __init__(self, dev_path: str):
        self.dev_path = dev_path
        self.fd = os.open(dev_path, os.O_RDWR | os.O_NONBLOCK)
        # Drain any stale input reports
        while select.select([self.fd], [], [], 0.02)[0]:
            try:
                os.read(self.fd, 0x43)
            except OSError:
                break

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def write_raw(self, pkt: bytes):
        assert len(pkt) == 0x3FF
        written = os.write(self.fd, pkt)
        if written != 0x3FF:
            raise IOError(f"Short write on {self.dev_path}: {written}/1023")

    def read_status(self, timeout_s: float = 60.0) -> bytes:
        """Read 67-byte Input Report, looping while status (resp[2]) == 1 (BUSY)."""
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            r, _, _ = select.select([self.fd], [], [], 0.25)
            if not r:
                continue
            resp = os.read(self.fd, 0x43)
            if len(resp) < 3:
                continue
            status = resp[2]
            if status == 1:  # BUSY
                continue
            return resp
        raise TimeoutError(f"Timeout ({timeout_s}s) waiting for SC2 BT status response")

    def send_cmd(self, cmd: int, payload: bytes = b"", timeout_s: float = 60.0) -> bytes:
        pkt = bytearray(0x3FF)
        pkt[0] = 0x01
        pkt[1] = cmd
        if payload:
            pkt[2:2+len(payload)] = payload
        self.write_raw(bytes(pkt))
        return self.read_status(timeout_s=timeout_s)

    def get_version(self):
        resp = self.send_cmd(0x01, timeout_s=5.0)
        if resp[2] != 0:
            raise RuntimeError(f"GET_VERSION failed: status={resp[2]} raw={resp[:12].hex()}")
        major, minor, sec_type, sec_val = resp[3], resp[4], resp[5], resp[6]
        if sec_type == 2 and sec_val > 0:
            vstr = f"v{major}.{minor}.{sec_val}"
        elif sec_type == 1 and sec_val > 0:
            vstr = f"v{major}.{minor}b{sec_val}"
        else:
            vstr = f"v{major}.{minor}"
        return vstr, (major, minor, sec_type, sec_val)

    def enter_mesh_mode(self):
        """CMD 0x50: Enable/switch to Airoha Submesh USB device (092b:3220)."""
        resp = self.send_cmd(0x50, b"\x00", timeout_s=10.0)
        if resp[2] != 0:
            raise RuntimeError(f"CMD 0x50 (enter mesh mode) failed: status={resp[2]}")

    def flash_block(self, block: FirmwareBlock, label: str = ""):
        """Flash BT (bflag=0) or VP (bflag=1) block via CMD 0x05 / 0x06 / 0x07."""
        name = label or block.filename
        print(f"\n[BT] Flashing {name} ({block.size:,} bytes, flag={block.bflag})...")

        # 1. CMD 0x05: Erase partition
        print(f"  1/3 Erasing partition (flag={block.bflag})...", flush=True)
        t0 = time.monotonic()
        resp = self.send_cmd(0x05, bytes([block.bflag]), timeout_s=120.0)
        if resp[2] != 0:
            raise RuntimeError(f"CMD 0x05 (ERASE flag={block.bflag}) failed: status={resp[2]} raw={resp[:12].hex()}")
        print(f"      Erase OK ({time.monotonic() - t0:.1f}s)")

        # 2. CMD 0x06: Write 1019-byte (0x3FB) chunks
        print(f"  2/3 Writing data...", flush=True)
        t_write = time.monotonic()
        offset = 0
        total = block.size
        last_pct = -1
        pkt = bytearray(0x3FF)
        pkt[0] = 0x01
        pkt[1] = 0x06

        while offset < total:
            chunk_len = min(0x3FB, total - offset)
            # Big-endian 16-bit chunk length at bytes 2..3
            pkt[2] = (chunk_len >> 8) & 0xFF
            pkt[3] = chunk_len & 0xFF
            pkt[4:4+chunk_len] = block.data[offset:offset+chunk_len]
            if chunk_len < 0x3FB:
                pkt[4+chunk_len:] = bytes(0x3FB - chunk_len)

            self.write_raw(bytes(pkt))
            resp = self.read_status(timeout_s=30.0)
            if resp[2] != 0:
                raise RuntimeError(
                    f"CMD 0x06 (WRITE @ offset 0x{offset:x}) failed: status={resp[2]} raw={resp[:12].hex()}"
                )

            offset += chunk_len
            pct = (offset * 100) // total
            if pct != last_pct and (pct % 2 == 0 or pct == 100):
                dt = max(time.monotonic() - t_write, 0.001)
                kbps = (offset / 1024.0) / dt
                eta = (total - offset) / (offset / dt) if offset > 0 else 0
                sys.stdout.write(f"\r      Progress: {pct:3d}% ({offset:,}/{total:,} B)  {kbps:6.1f} KB/s  ETA {eta:4.0f}s  ")
                sys.stdout.flush()
                last_pct = pct
        print(f"\n      Write OK ({time.monotonic() - t_write:.1f}s)")

        # 3. CMD 0x07: Verify block
        print(f"  3/3 Verifying written block...", flush=True)
        t_ver = time.monotonic()
        resp = self.send_cmd(0x07, timeout_s=120.0)
        if resp[2] != 0:
            raise RuntimeError(f"CMD 0x07 (VERIFY) failed: status={resp[2]} raw={resp[:12].hex()}")
        print(f"      Verify OK ({time.monotonic() - t_ver:.1f}s)")

    def run_loader(self):
        """CMD 0x08: Trigger BT_RUN_LOADER to apply flashed CSR-dfu2 image and reboot."""
        print("\n[BT] Sending CMD 0x08 (BT_RUN_LOADER)...", flush=True)
        resp = self.send_cmd(0x08, b"\x00", timeout_s=30.0)
        if resp[2] != 0:
            raise RuntimeError(f"CMD 0x08 (RUN_LOADER) failed: status={resp[2]} raw={resp[:12].hex()}")
        print("      Runloader accepted!")


class AirohaMeshHID:
    """Driver for 092b:3220 (Airoha Submesh MCU): 62B OUT (ID 1), 62B GET_REPORT Input (ID 2)."""

    RESP_LEN_TABLE = {
        0x01: 5,
        0x02: 6,
        0x03: 58,
        0x05: 0,
        0x06: 2,
        0x08: 0,
        0x0A: 1,
        0x5B: 0,
    }

    def __init__(self, dev_path: str):
        self.dev_path = dev_path
        self.fd = os.open(dev_path, os.O_RDWR | os.O_NONBLOCK)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def send_cmd(self, cmd: int, payload: bytes = b"", timeout_s: float = 30.0) -> bytes:
        pkt = bytearray(0x3E)
        pkt[0] = 0x01
        pkt[1] = 0x3C
        pkt[2] = cmd
        if payload:
            pkt[3:3+len(payload)] = payload

        try:
            os.write(self.fd, bytes(pkt))
        except OSError:
            fcntl.ioctl(self.fd, HIDIOCSOUTPUT(0x3E), pkt)

        expected_payload = self.RESP_LEN_TABLE.get(cmd, 0)
        expected_total = expected_payload + 2  # cmd + status + payload
        time.sleep(0.001)

        acc = bytearray()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            buf = bytearray(0x3E)
            buf[0] = 0x02
            fcntl.ioctl(self.fd, HIDIOCGINPUT(0x3E), buf)
            clen = buf[1]
            if clen > 0:
                acc.extend(buf[2:2+clen])
                if len(acc) >= expected_total:
                    if len(acc) >= 2 and acc[1] == 1:
                        # BUSY -> poll again
                        acc.clear()
                        time.sleep(0.005)
                        continue
                    return bytes(acc)
            time.sleep(0.001)
        raise TimeoutError(f"Airoha timeout on cmd 0x{cmd:02x} (got {len(acc)}B)")

    def get_mac(self) -> str:
        resp = self.send_cmd(0x02, timeout_s=5.0)
        if resp[1] != 0:
            raise RuntimeError(f"Airoha CMD 0x02 failed: status={resp[1]}")
        return ":".join(f"{b:02X}" for b in resp[2:8])

    def get_block_version(self, block_type: int):
        resp = self.send_cmd(0x01, bytes([block_type]), timeout_s=5.0)
        if resp[1] != 0:
            raise RuntimeError(f"Airoha CMD 0x01 failed: status={resp[1]}")
        return tuple(resp[2:7])

    def get_dfu_result(self) -> int:
        resp = self.send_cmd(0x0A, timeout_s=5.0)
        if resp[1] != 0:
            raise RuntimeError(f"Airoha CMD 0x0a failed: status={resp[1]}")
        return resp[2]

    def flash_block_if_needed(self, block: FirmwareBlock) -> bool:
        """Check version; skip if identical; otherwise erase, write with CRC16, verify, reboot."""
        cur_ver = self.get_block_version(block.btype)
        print(f"[MESH] Installed version: {cur_ver}, Image version: {block.version}")
        if cur_ver == block.version:
            print("[MESH] Version is identical -> UPDATE SKIP (matching official updater)!")
            return False

        print(f"[MESH] Flashing {block.filename} ({block.size:,} bytes)...")
        # 1. Erase (CMD 0x05)
        resp = self.send_cmd(0x05, timeout_s=60.0)
        if resp[1] != 0:
            raise RuntimeError(f"Airoha CMD 0x05 (ERASE) failed: status={resp[1]}")

        # 2. Write 58-byte (0x3A) chunks (CMD 0x06) with per-chunk and running CRC-16/XMODEM
        offset = 0
        total = block.size
        total_crc = 0
        last_pct = -1
        t0 = time.monotonic()

        while offset < total:
            clen = min(0x3A, total - offset)
            chunk = block.data[offset:offset+clen]
            chunk_crc = crc16_xmodem(chunk, 0)
            total_crc = crc16_xmodem(chunk, total_crc)

            resp = self.send_cmd(0x06, bytes([clen]) + chunk, timeout_s=15.0)
            if resp[1] != 0:
                raise RuntimeError(f"Airoha CMD 0x06 failed @ {offset}: status={resp[1]}")
            dev_crc = struct.unpack("<H", resp[2:4])[0]
            if dev_crc != chunk_crc:
                raise RuntimeError(
                    f"Airoha chunk CRC mismatch @ {offset}: device=0x{dev_crc:04X} != host=0x{chunk_crc:04X}"
                )

            offset += clen
            pct = (offset * 100) // total
            if pct != last_pct and (pct % 5 == 0 or pct == 100):
                dt = max(time.monotonic() - t0, 0.001)
                sys.stdout.write(f"\r      Progress: {pct:3d}% ({offset:,}/{total:,} B)  {(offset/1024)/dt:5.1f} KB/s  ")
                sys.stdout.flush()
                last_pct = pct
        print()

        # 3. Verify all (CMD 0x5B: payload = [0x00, 0x02, crc_lo, crc_hi])
        # Matches 0x10004d201: rsi[2]=0x5b, rsi[3]=0, rsi[4]=0x02, rsi[5]=crc_lo, rsi[6]=crc_hi
        resp = self.send_cmd(0x5B, bytes([0x00, 0x02, total_crc & 0xFF, (total_crc >> 8) & 0xFF]), timeout_s=60.0)
        if resp[1] != 0:
            raise RuntimeError(f"Airoha CMD 0x5B (VERIFY) failed: status={resp[1]}")
        print(f"[MESH] Verify OK (total CRC16=0x{total_crc:04X})")

        # 4. Runloader / Reboot (CMD 0x08)
        resp = self.send_cmd(0x08, timeout_s=30.0)
        if resp[1] != 0:
            raise RuntimeError(f"Airoha CMD 0x08 (RUNLOADER) failed: status={resp[1]}")
        return True


# ---------------------------------------------------------------------------
# CLI Commands
# ---------------------------------------------------------------------------

def cmd_info(_args):
    bt_dev, bt_phys = find_hidraw(SENA_VID, SC2V2_BT_PID)
    mesh_dev, mesh_phys = find_hidraw(SENA_VID, SC2V2_MESH_PID)

    print("=== Schuberth SC2V2 Status ===")
    print(f"SC2 BT   (092b:3217): {bt_dev or 'NOT FOUND'}  {bt_phys}")
    print(f"SC2 Mesh (092b:3220): {mesh_dev or 'NOT FOUND'}  {mesh_phys}")

    if bt_dev:
        try:
            with SC2BluetoothHID(bt_dev) as bt:
                vstr, raw_v = bt.get_version()
                print(f"  -> BT Firmware Version: {vstr} (raw={raw_v})")
        except Exception as e:
            print(f"  -> [ERROR] BT query failed: {e}")
            if isinstance(e, TimeoutError) or getattr(e, "errno", None) == 110:
                print(
                    "     HINT: USB Interrupt-OUT timed out. Try a different USB host controller "
                    "(e.g. a rear CPU-attached USB port instead of a chipset/front-panel port)."
                )

    if mesh_dev:
        try:
            with AirohaMeshHID(mesh_dev) as mesh:
                print(f"  -> Mesh Bluetooth MAC:  {mesh.get_mac()}")
                print(f"  -> Mesh Block 3 Ver:    {mesh.get_block_version(3)}")
                print(f"  -> Mesh DFU Result:     0x{mesh.get_dfu_result():02X}")
        except Exception as e:
            print(f"  -> [ERROR] Mesh query failed: {e}")


def cmd_inspect(args):
    img = FirmwareImage(args.image)
    print(img.summary())


def cmd_check_latest(args):
    print(f"Fetching {MANIFEST_URL}...")
    text = urllib.request.urlopen(MANIFEST_URL, timeout=15).read().decode("utf-8", "replace")
    found = None
    for line in text.splitlines():
        if line.startswith("SC2V2:"):
            parts = line.strip().split(":")
            if len(parts) >= 3:
                found = (parts[1], parts[2])
                print(f"Latest SC2V2 firmware: {parts[1]} -> {parts[2]}")
                print(f"URL: {FIRMWARE_BASE_URL}{parts[2]}")
    if not found:
        print("No SC2V2 entry found in manifest.")
        return 1
    if args.download:
        ver, fname = found
        out_path = os.path.join(args.output_dir, fname)
        os.makedirs(args.output_dir, exist_ok=True)
        print(f"Downloading to {out_path}...")
        urllib.request.urlretrieve(FIRMWARE_BASE_URL + fname, out_path)
        img = FirmwareImage(out_path)
        print(img.summary())
    return 0


def cmd_flash(args):
    print("=== Schuberth SC2V2 Linux Flasher ===")
    img = FirmwareImage(args.image)
    print(img.summary())
    print()

    if img.prod_id != SC2V2_BT_PID:
        raise SystemExit(f"ERROR: Image product ID 0x{img.prod_id:04X} != SC2V2 (0x{SC2V2_BT_PID:04X})!")

    bt_dev, bt_phys = find_hidraw(SENA_VID, SC2V2_BT_PID)
    if not bt_dev:
        raise SystemExit("ERROR: SC2V2 Bluetooth device (092b:3217) not found!")

    print(f"Connected SC2 BT: {bt_dev} ({bt_phys})")
    with SC2BluetoothHID(bt_dev) as bt:
        cur_vstr, cur_raw = bt.get_version()
        print(f"Current SC2 BT Version: {cur_vstr} (raw={cur_raw})")
        print(f"Target Image Version:   {img.version_str}")

    bt_block = next((b for b in img.blocks if b.btype == 0), None)
    vp_block = next((b for b in img.blocks if b.btype == 1), None)
    mesh_block = next((b for b in img.blocks if b.btype == 3), None)

    if not bt_block:
        raise SystemExit("ERROR: No BT firmware block (type=0) found in image!")

    print("\nPlanned operations:")
    if mesh_block and not args.skip_mesh:
        print(f"  1. Mesh check/update: {mesh_block.filename} (ver={mesh_block.version}, skip if already installed)")
    else:
        print("  1. Mesh update:       SKIPPED (--skip-mesh)")
    print(f"  2. BT firmware flash: {bt_block.filename} ({bt_block.size:,} bytes, flag={bt_block.bflag})")
    if vp_block and not args.skip_vp:
        print(f"  3. Voice prompts:     {vp_block.filename} ({vp_block.size:,} bytes, flag={vp_block.bflag})")
    else:
        print("  3. Voice prompts:     SKIPPED (--skip-vp)")
    print("  4. BT_RUN_LOADER (CMD 0x08) -> reboot & verify new version")

    if args.dry_run:
        print("\n[DRY-RUN] All pre-flight checks passed! No flash memory was modified.")
        return 0

    if not args.yes:
        ans = input("\nType 'FLASH' to proceed with writing firmware to your SC2: ").strip()
        if ans != "FLASH":
            print("Aborted.")
            return 1

    # --- Phase 1: Airoha Submesh Check / Update ---
    if mesh_block and not args.skip_mesh:
        mesh_dev, _ = find_hidraw(SENA_VID, SC2V2_MESH_PID)
        if not mesh_dev:
            print("\n[PHASE 1] Enabling Airoha Submesh via CMD 0x50...")
            with SC2BluetoothHID(bt_dev) as bt:
                bt.enter_mesh_mode()
            time.sleep(2.0)
            mesh_dev, _ = wait_for_hidraw(SENA_VID, SC2V2_MESH_PID, timeout_s=20.0)
            if not mesh_dev:
                raise RuntimeError("Airoha Submesh (092b:3220) did not appear after CMD 0x50!")
        print(f"[PHASE 1] Using Airoha Submesh: {mesh_dev}")
        with AirohaMeshHID(mesh_dev) as mesh:
            did_flash_mesh = mesh.flash_block_if_needed(mesh_block)
        if did_flash_mesh:
            print("[MESH] Waiting for Airoha reboot and verifying DFU result...")
            time.sleep(4.0)
            mesh_dev, _ = wait_for_hidraw(SENA_VID, SC2V2_MESH_PID, timeout_s=20.0)
            if not mesh_dev:
                raise RuntimeError("Airoha Submesh did not reconnect after reboot!")
            with AirohaMeshHID(mesh_dev) as mesh:
                res = mesh.get_dfu_result()
                print(f"[MESH] DFU result = 0x{res:02X}")

        # Re-find BT device
        time.sleep(1.0)
        bt_dev, _ = wait_for_hidraw(SENA_VID, SC2V2_BT_PID, timeout_s=20.0)
        if not bt_dev:
            raise RuntimeError("SC2 BT device (092b:3217) did not reappear after Mesh phase!")

    # --- Phase 2: SC2 BT (+ VP) Flash ---
    print(f"\n[PHASE 2] Opening SC2 BT ({bt_dev}) for flashing...")
    with SC2BluetoothHID(bt_dev) as bt:
        bt.flash_block(bt_block, "Bluetooth Firmware (SC2.img)")
        if vp_block and not args.skip_vp:
            bt.flash_block(vp_block, "Voice Prompts (vp.bin)")
        bt.run_loader()

    # --- Phase 3: Wait for reboot and verify ---
    print("\n[PHASE 3] Waiting 10s for SC2 reboot & CSR-dfu2 installation...", flush=True)
    time.sleep(10.0)
    print("          Waiting for SC2 (092b:3217) to re-enumerate on USB...", flush=True)
    bt_dev, _ = wait_for_hidraw(SENA_VID, SC2V2_BT_PID, timeout_s=45.0)
    if not bt_dev:
        print("WARNING: SC2 did not re-enumerate within 45s. Please check LED / reconnect USB.")
        return 0

    time.sleep(1.0)
    try:
        with SC2BluetoothHID(bt_dev) as bt:
            new_vstr, new_raw = bt.get_version()
            print(f"\n=== UPDATE COMPLETE! New SC2 BT Firmware Version: {new_vstr} (raw={new_raw}) ===")
    except Exception as e:
        print(f"Reconnected on {bt_dev}, but post-reboot version check failed: {e}")
    return 0


def main():
    p = argparse.ArgumentParser(description="Native Linux Firmware Flasher for Schuberth SC2V2")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="Read-only device diagnostics")

    pi = sub.add_parser("inspect", help="Inspect and MD5-verify a firmware .img file")
    pi.add_argument("image", help="Path to SC2 .img file")

    pl = sub.add_parser("check-latest", help="Check (and optionally download) latest SC2V2 firmware")
    pl.add_argument("--download", action="store_true", help="Download the latest .img file")
    pl.add_argument("--output-dir", default="firmware", help="Download destination directory")

    pf = sub.add_parser("flash", help="Flash a verified SC2V2 firmware .img file")
    pf.add_argument("image", help="Path to SC2 .img file")
    pf.add_argument("--dry-run", action="store_true", help="Verify image & device without writing flash")
    pf.add_argument("--skip-mesh", action="store_true", help="Skip Airoha Submesh check/update")
    pf.add_argument("--skip-vp", action="store_true", help="Skip Voice Prompts (vp.bin) block")
    pf.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt")

    args = p.parse_args()
    if args.cmd == "info":
        return cmd_info(args)
    if args.cmd == "inspect":
        return cmd_inspect(args)
    if args.cmd == "check-latest":
        return cmd_check_latest(args)
    if args.cmd == "flash":
        return cmd_flash(args)


if __name__ == "__main__":
    sys.exit(main() or 0)
