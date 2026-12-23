#!/usr/bin/env python3
"""Standalone PIT inspector - validates a device.pit without the BL.

Usage:
  pit_info.py device.pit                 magic / layout / identity / table
  pit_info.py device.pit --soc s5e8835   + profile mapping cross-check

Checks everything that is verifiable without BL.tar.md5:
  * magic 0x12349876 and the exact 0x1C + n*0x84 + 0x310 layout
  * the signed SignerVer03 identity record (firmware/product/keyset/image)
  * the full partition table (name, flash_file, device type, block count)
  * with --soc: every bundled profile image maps to exactly one type-8
    partition with a non-zero block count (sign_bl.py refuses otherwise)

What still needs BL.tar.md5 (run "cmd.bat probe"):
  * PIT signature verifies against the BL's stock REE key
  * PIT product/keyset equals the BL's product/keyset
  * each mapped partition is large enough for its image

Exit status: 0 = all checks passed, 1 = at least one failure.
"""
import argparse
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "signer"))

from layout import SOCS, get  # noqa: E402  (stdlib-only module)

PIT_MAGIC = 0x12349876
PIT_HEADER = 0x1C
PIT_ENTRY = 0x84
ST2_FOOTER = 0x210
INFO_SIZE = 0x100
INFO_MARKER = b"SignerVer03"
BLOCK = 0x1000


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def boundary(buf: bytes) -> int:
    # Mirrors cs.signer_info()/cs.boundary() so the identity offset here is
    # exactly what sign_bl.py and probe_profile.py will compute.
    if len(buf) >= 0x40 and buf[-0x40:-0x3C] == b"AVBf":
        val = struct.unpack_from(">Q", buf, len(buf) - 0x34)[0]
        if not 0 < val <= len(buf):
            raise ValueError("invalid AVB boundary")
        return val
    return len(buf)


def identity(buf: bytes) -> dict[str, str]:
    off = boundary(buf) - ST2_FOOTER - INFO_SIZE
    if off < 0 or bytes(buf[off:off + len(INFO_MARKER)]) != INFO_MARKER:
        raise ValueError("SignerVer03 record missing from trailer")

    def text(start: int, size: int) -> str:
        raw = bytes(buf[off + start:off + start + size]).split(b"\0", 1)[0]
        return raw.decode("ascii", "replace")

    return {
        "firmware": text(0x20, 0x20),
        "product": text(0x50, 0x20),
        "keyset": text(0x70, 0x20),
        "image": text(0x9C, 0x64),
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="pit_info.py",
        description="inspect and validate a Samsung PIT without the BL",
    )
    ap.add_argument("pit", type=Path)
    ap.add_argument("--soc", choices=SOCS,
                    help="cross-check flash_file mappings against a profile")
    a = ap.parse_args()

    pit = a.pit.resolve()
    if not pit.is_file():
        print(f"[FAIL] {pit} not found")
        return 1
    data = pit.read_bytes()
    passed = 0
    fails = 0
    print(f"pit: {pit}  ({len(data)} bytes)\n")

    def report(cond: bool, label: str, detail: str = "") -> None:
        nonlocal passed, fails
        if cond:
            passed += 1
        else:
            fails += 1
        mark = "PASS" if cond else "FAIL"
        print(f"  [{mark}] {label}" + (f"  ({detail})" if detail else ""))

    # -- header ------------------------------------------------------------
    print("== header ==")
    if len(data) < PIT_HEADER + 0x310:
        report(False, "file too small to be a PIT")
        print(f"\nsummary: {passed} pass, {fails} fail")
        return 1
    magic = u32(data, 0)
    report(magic == PIT_MAGIC, f"magic {magic:#010x}",
           f"expected {PIT_MAGIC:#010x}")
    count = u32(data, 4)
    expected = PIT_HEADER + count * PIT_ENTRY + 0x310
    layout_ok = 0 < count <= 128 and expected == len(data)
    report(layout_ok, "layout 0x1C + n*0x84 + 0x310",
           f"n={count}, expected size {expected:#x}")
    if not layout_ok:
        print(f"\nsummary: {passed} pass, {fails} fail"
              " (table/identity not parsed)")
        return 1

    # -- identity ----------------------------------------------------------
    print("\n== identity (signed trailer) ==")
    try:
        ident = identity(data)
    except ValueError as exc:
        report(False, str(exc))
    else:
        report(True, "SignerVer03 record present")
        for key in ("firmware", "product", "keyset", "image"):
            print(f"         {key:9} {ident[key]}")

    # -- partition table ---------------------------------------------------
    print(f"\n== partition table ({count} entries) ==")
    entries = []
    print(f"  {'#':>3}  {'partition':<20} {'flash_file':<20} "
          f"{'dev':>3} {'blocks':>8} {'size':>10}")
    for index in range(count):
        off = PIT_HEADER + index * PIT_ENTRY
        raw = data[off:off + PIT_ENTRY]
        name = raw[0x24:0x44].split(b"\0", 1)[0].decode("ascii", "replace")
        flash = raw[0x44:0x64].split(b"\0", 1)[0].decode("ascii", "replace")
        device = u32(raw, 4)
        blocks = u32(raw, 0x18)
        entries.append((name, flash, device, blocks))
        print(f"  {index:>3}  {name:<20} {flash:<20} "
              f"{device:>3} {blocks:>8} {blocks * BLOCK:>#10x}")

    # -- profile mapping (optional) ---------------------------------------
    if a.soc is not None:
        print(f"\n== profile mapping ({a.soc}) ==")
        layout = get(a.soc)
        bundle = [img for img in layout.images if img.bundle]
        for image in bundle:
            found = [e for e in entries if e[1] == image.name]
            if len(found) != 1:
                report(False,
                       f"{image.name}: unique flash_file mapping",
                       f"found {len(found)} - sign_bl.py would refuse this PIT"
                       " (set bundle=false in the profile if the partition"
                       " genuinely has no flash_file entry)")
                continue
            _, _, device, blocks = found[0]
            report(device == 8 and blocks > 0,
                   f"{image.name}: device={device} blocks={blocks}",
                   "type-8 flashable partition required")
        skipped = [img.name for img in layout.images if not img.bundle]
        if skipped:
            print(f"  (skipped, bundle=false: {', '.join(skipped)})")
        print("  note: image-fits-partition and BL identity are checked by"
              " \"cmd.bat probe\" once BL.tar.md5 is available")

    print(f"\nsummary: {passed} pass, {fails} fail")
    return 1 if fails else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - single-line CLI error report
        print(f"error: {exc}")
        sys.exit(1)
