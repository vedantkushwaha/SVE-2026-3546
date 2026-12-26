#!/usr/bin/env python3
"""Static preflight for an s5e8835 (Galaxy A35, SM-A356E) profile.

Read-only: opens no USB and writes nothing.  It scans a stock BL archive
(and optionally the device PIT) and reports exactly how the selected SoC
profile maps onto the real images:

  * image set (profile vs archive)
  * fld.bin ST1 size word vs the bl1 part boundary
  * every CodeSigner (SignerVer03 / ST2 footer) record found per image
  * whether each part- and image-level signature the profile expects is
    actually present (and with which key kind: tee / ree)
  * the LK BSS descriptor position (resolve.py precondition)
  * top-level AVB descriptors in vbmeta.img vs the profile's avb fields
  * PIT identity, mappings and sizes for every bundled image

Run it on your own BL.tar.md5 before sign_bl.py; fix s5e8835.json wherever
it prints FAIL, then re-run until the summary is clean.

usage:
  ./probe_profile.py --soc s5e8835 BL.tar.md5 [--pit device.pit]
"""
import argparse
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "signer"))

import avb
import cs
import patches
import signer
from layout import SOCS, get

INFO = b"SignerVer03"
PIT_MAGIC = 0x12349876
PIT_HEADER = 0x1C
PIT_ENTRY = 0x84

passed = failed = warned = 0


def report(status, message):
    global passed, failed, warned
    if status == "PASS":
        passed += 1
    elif status == "FAIL":
        failed += 1
    else:
        warned += 1
    print(f"{status:4} {message}")


def ok(condition, message, warn_only=False):
    report("PASS" if condition else ("WARN" if warn_only else "FAIL"), message)
    return condition


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def find_all(data, pattern):
    out, at = [], data.find(pattern)
    while at >= 0:
        out.append(at)
        at = data.find(pattern, at + 1)
    return out


def records(data):
    """CodeSigner INFO+ST2 footer pairs -> [(end, kind, rollback, key_index)]."""
    out = []
    for off in find_all(data, INFO):
        end = off + 0x310
        if end > len(data) or end < 0x210:
            continue
        foot = end - 0x210
        if u32(data, foot + 4) != 4 or u32(data, foot + 8) not in (0, 1):
            continue
        kind = "tee" if u32(data, foot + 8) == 0 else "ree"
        out.append((end, kind, u32(data, foot), f"{u32(data, foot + 12):08x}"))
    return out


def boundary(data, image):
    if image.avb is None:
        return len(data)
    try:
        foot = avb.footer(data)
    except ValueError:
        return None
    return None if foot is None else foot.original


def main():
    ap = argparse.ArgumentParser(prog="probe_profile.py")
    ap.add_argument("--soc", required=True, choices=SOCS)
    ap.add_argument("--pit", type=Path)
    ap.add_argument("--keys", type=Path,
                    help="signing key directory (default: signer/keys)")
    ap.add_argument("bl", type=Path)
    a = ap.parse_args()

    layout = get(a.soc)
    bl = a.bl.resolve()
    images = signer._members(bl, layout)
    print(f"profile: {layout.soc}   archive: {bl}\n")

    # -- image set ----------------------------------------------------------
    print("== image set ==")
    missing = sorted(layout.names - set(images))
    extra = sorted(set(images) - layout.names)
    ok(not missing, f"profile images present in archive ({len(layout.names)})")
    if missing:
        print(f"     missing from archive: {missing}")
    ok(not extra, f"no unexpected archive images", warn_only=True)
    if extra:
        print(f"     not in profile: {extra}")
    common = layout.names & set(images)

    # -- fld.bin / ST1 ------------------------------------------------------
    print("\n== fld.bin (ST1 root) ==")
    fld_name = layout.key_image
    stock_tee = stock_ree = None
    if fld_name in images:
        fld = images[fld_name]
        try:
            stock_tee, stock_ree = cs.stock_keys(fld, layout.signing_type)
            report("PASS", "stock tee/ree keys extracted from fld ST1")
        except ValueError as exc:
            report("FAIL", f"stock FLD: {exc}")
        size = u32(fld, 0) * 512
        fld_image = layout.by_name[fld_name]
        bl1 = fld_image.parts[0] if fld_image.parts else None
        if bl1 is not None:
            ok(size == bl1.end,
               f"ST1 size word {size:#x} vs profile {bl1.name} end {bl1.end:#x}")
        try:
            info = cs.signer_info(fld)
            report("PASS", f"fld CodeSigner info: product={info['product']} "
                          f"keyset={info['keyset']}")
        except ValueError as exc:
            report("FAIL", f"fld signer_info (sign_bl needs it): {exc}")
    else:
        report("FAIL", f"{fld_name} missing")

    # -- CodeSigner records vs profile expectations --------------------------
    print("\n== CodeSigner records / signature expectations ==")
    for name in sorted(common):
        image = layout.by_name[name]
        data = images[name]
        found = records(data)
        ends = {end for end, _, _, _ in found}
        print(f"     {name}: size={len(data):#x} records="
              f"{[(hex(e), k, rb) for e, k, rb, _ in found]}")
        if image.stage == "st2":
            end = boundary(data, image)
            if end is None:
                report("FAIL", f"{name}: unreadable AVB footer (image-level)")
            else:
                match = [rec for rec in found if rec[0] == end]
                if not match:
                    report("FAIL", f"{name}: no image-level ST2 record at "
                                  f"{end:#x} (profile wants {image.key})")
                else:
                    _, kind, _, _ = match[0]
                    ok(kind == image.key,
                       f"{name}: image-level record at {end:#x} is {kind}, "
                       f"profile signs {image.key}")
        for part in image.parts:
            if part.stage == "st2":
                match = [rec for rec in found if rec[0] == part.end]
                if not match:
                    report("FAIL", f"{name}/{part.name}: no ST2 record at "
                                  f"{part.end:#x} (profile wants {part.key})")
                else:
                    _, kind, _, _ = match[0]
                    ok(kind == part.key,
                       f"{name}/{part.name}: record at {part.end:#x} is {kind}, "
                       f"profile signs {part.key}")
            elif part.stage == "st1":
                raw = data[part.start:part.end]
                try:
                    cs.verify_st1(raw)
                    report("PASS", f"{name}/{part.name}: stock ST1 verifies")
                except ValueError as exc:
                    report("FAIL", f"{name}/{part.name}: {exc}")
            elif part.name in ("lk.bin",) or part.avb_keys:
                print(f"     {name}/{part.name}: unsigned part "
                      f"[{part.start:#x}..{part.end}) "
                      f"{'(AVB key replacement)' if part.avb_keys else ''}")

    # -- stock signature re-check (what load_stock would do) -----------------
    print("\n== full stock check (sign_bl.py gate) ==")
    if stock_tee is not None:
        try:
            subset = {name: images[name] for name in common}
            if not missing and not extra:
                signer.check(images, layout)
                report("PASS", "signer.check() passes on the stock archive")
            else:
                report("WARN", "skipped: image set does not match profile")
        except Exception as exc:
            report("FAIL", f"signer.check(): {exc}")

    # -- keystorage AVB key replacement (what resign will do) ---------------
    print("\n== keystorage AVB key replacement ==")
    try:
        keys = cs.Keys.load(a.keys or (ROOT / "signer" / "keys"))
        key_parts = 0
        for image in layout.images:
            for part in image.parts:
                if not part.avb_keys:
                    continue
                key_parts += 1
                raw = bytearray(images[image.name][part.start:part.end])
                # Same order as signer._sign_part: firmware key first, then
                # AVB keys (avoids false duplicate-CRC on multi-key tables).
                cs.provision_fw_key(raw, cs.pub_blob(keys.ree))
                cs.replace_avb_keys(raw, keys.avb_pub)
                report("PASS", f"{image.name}/{part.name}: AVB + firmware "
                               "keys replaceable")
        if not key_parts:
            print("     profile has no AVB-key part")
    except Exception as exc:
        report("FAIL", f"keystorage key replacement: {exc}")

    # -- LK -----------------------------------------------------------------
    print("\n== LK (resolve.py precondition) ==")
    sboot = layout.by_name[layout.lk_image]
    lk_part = next((p for p in sboot.parts if p.name == layout.lk_part), None)
    if lk_part is None or layout.lk_image not in images:
        report("FAIL", "lk part not found in profile/archive")
    else:
        data = images[layout.lk_image]
        slice_ = data[lk_part.start:lk_part.end]
        triple = None
        for off in range(0, min(len(slice_), 0x400) - 0x18 + 1, 8):
            start, duplicate, end = struct.unpack_from("<QQQ", slice_, off)
            if (start == duplicate and 0x80000000 <= start < 0x1000000000
                    and start % 0x1000 == 0 and start < end
                    and end - start < 0x10000000):
                triple = (off, start, end)
                break
        if triple:
            off, start, end = triple
            report("PASS", f"BSS descriptor at {layout.lk_part}+{off:#x} "
                          f"[{start:#x}..{end:#x}) - image_map can run")
        else:
            report("FAIL", "no BSS descriptor in the first 0x400 of the lk "
                           "part; move the lk part start (A356E: 0xf1000)")
        # marker sanity: A356E sboot carries the SoC string before the code
        if data.find(b"s5e8835") >= 0:
            report("PASS", f"s5e8835 marker present at "
                          f"{data.find(b's5e8835'):#x}")
        # D2 download-mode gate: its patch pattern is build-specific, and a
        # mismatch must not make probe look like a failure - resign can skip
        # it for a downgrade-only BL (--no-d2 / cmd.bat "resign <bit> nod2").
        try:
            found = patches.d2(slice_)
        except ValueError:
            report("WARN", "D2 gate present but its patch pattern is not "
                           "ported to this LK; for a downgrade-only BL use "
                           "'cmd.bat resign <bit> nod2'")
        else:
            report("PASS", "D2 download-mode gate absent"
                           if found is None else
                           f"D2 patch pattern recognized at LK+{found[0]:#x}")

    # -- vbmeta AVB descriptors ---------------------------------------------
    print("\n== vbmeta AVB descriptors ==")
    profile_avb = {img.avb for img in layout.images if img.avb}
    vb = images.get(layout.vbmeta_image)
    if vb is None:
        report("FAIL", f"{layout.vbmeta_image} missing")
    else:
        try:
            names = {d.name for d in avb.descs(vb, avb.head(vb)) if d.tag == 2}
        except ValueError as exc:
            report("FAIL", f"vbmeta parse: {exc}")
            names = set()
        if names:
            ok(profile_avb <= names,
               f"profile avb set {sorted(profile_avb)} present in vbmeta")
            stale = sorted(names - profile_avb)
            if stale:
                report("WARN", f"vbmeta also hashes {stale}; their descriptors "
                               "will go stale after resign - consider adding "
                               "an avb field to the profile")
            missing_desc = sorted(profile_avb - names)
            if missing_desc:
                report("FAIL", f"vbmeta lacks descriptors {missing_desc} "
                               "(sign_bl would raise)")

    # -- PIT ----------------------------------------------------------------
    if a.pit is not None:
        print("\n== PIT ==")
        pit = a.pit.read_bytes()
        try:
            if struct.unpack_from("<I", pit)[0] != PIT_MAGIC:
                raise ValueError("bad magic")
            count = struct.unpack_from("<I", pit, 4)[0]
            if not 0 < count <= 128 or PIT_HEADER + count * PIT_ENTRY + 0x310 != len(pit):
                raise ValueError("bad layout")
            if stock_ree is not None:
                cs.verify_st2(pit, stock_ree, "ree", False, layout.signing_type)
                report("PASS", "PIT stock ST2 signature verifies against BL key")
            if fld_name in images:
                bl_id = cs.signer_info(images[fld_name])
                pit_id = cs.signer_info(pit)
                ok((bl_id["product"], bl_id["keyset"]) ==
                   (pit_id["product"], pit_id["keyset"]),
                   "PIT product/keyset identity matches BL")
        except ValueError as exc:
            report("FAIL", f"PIT: {exc}")
        else:
            entries = []
            for index in range(count):
                off = PIT_HEADER + index * PIT_ENTRY
                raw = pit[off:off + PIT_ENTRY]
                entries.append((raw[0x24:0x44].split(b"\0", 1)[0].decode("ascii", "replace"),
                                raw[0x44:0x64].split(b"\0", 1)[0].decode("ascii", "replace"),
                                struct.unpack_from("<I", raw, 4)[0],
                                struct.unpack_from("<I", raw, 0x18)[0]))
            for image in layout.images:
                if not image.bundle:
                    continue
                found = [e for e in entries if e[1] == image.name]
                if len(found) != 1:
                    report("FAIL", f"PIT has no unique flash_file mapping for "
                                   f"{image.name} (bundle=false fixes this)")
                    continue
                _, _, device, blocks = found[0]
                size = len(images.get(image.name, b""))
                ok(device == 8 and blocks and blocks * 0x1000 >= size,
                   f"PIT maps {image.name}: device={device} blocks={blocks} "
                   f"size={size:#x}")

    print(f"\nsummary: {passed} pass, {failed} fail, {warned} warn")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f"error: {exc}")
