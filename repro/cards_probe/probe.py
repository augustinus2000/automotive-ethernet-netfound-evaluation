"""CarDS probe (read-only): verify two already-extracted traces against the zip CRC, then scan their pcapng blocks.

Usage: python repro/cards_probe/probe.py   (CARDS_DIR defaults to ~/tow_ids_sparse_exp/data/external/cards)
Prints: CRC check, block types, per-packet comment fields and label counts, timestamp outliers.
"""
import collections
import datetime as dt
import os
import re
import struct
import subprocess
import zlib
from pathlib import Path

CARDS = Path(os.environ.get("CARDS_DIR", Path.home() / "tow_ids_sparse_exp/data/external/cards"))
FILES = {
    "attack": ("extracted/test/attack/Ethernet-ReverseDriving-University-RearCamera-ReplaceRTP_3.pcapng",
               "Ethernet/ethernet/Ethernet-ReverseDriving-University-RearCamera-ReplaceRTP_3.pcapng"),
    "benign": ("extracted/test/benign/Benign-SlowDriving-University-NA-NA_2.pcapng",
               "Ethernet/benign/Benign-SlowDriving-University-NA-NA_2.pcapng"),
}


def zip_crc(member):
    out = subprocess.run(["unzip", "-v", str(CARDS / "nested_zips/test_Ethernet.zip"), member], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.strip().endswith(member):
            return line.split()[6]


def file_crc(p):
    c = 0
    with open(p, "rb") as h:
        while b := h.read(1 << 24):
            c = zlib.crc32(b, c)
    return f"{c:08x}"


def blocks(path):
    b = open(path, "rb").read()
    off, types = 0, collections.Counter()
    tsres = []
    while off + 12 <= len(b):
        bt, bl = struct.unpack_from("<II", b, off)
        types[hex(bt)] += 1
        if bt == 1:
            o, res = off + 16, 6
            while o + 4 <= off + bl - 4:
                c, l = struct.unpack_from("<HH", b, o)
                o += 4
                if c == 0:
                    break
                if c == 9:
                    res = b[o]
                o += (l + 3) & ~3
            tsres.append(10 ** -res)
        if bt == 6:
            iid, th, tl, cl, _ = struct.unpack_from("<IIIII", b, off + 8)
            o, com = off + 28 + ((cl + 3) & ~3), b""
            while o + 4 <= off + bl - 4:
                c, l = struct.unpack_from("<HH", b, o)
                o += 4
                if c == 0:
                    break
                if c == 1:
                    com = b[o:o + l]
                o += (l + 3) & ~3
            yield types, ((th << 32) | tl) * tsres[iid], b[off + 28:off + 28 + cl], com.decode(errors="replace")
        off += bl


def main():
    for kind, (local, member) in FILES.items():
        p = CARDS / local
        print(f"== {kind}: {local}")
        print("  CRC32 file / zip:", file_crc(p), zip_crc(member))
        rows, types = [], None
        for types, ts, frame, com in blocks(p):
            rows.append((ts, frame, com))
        print("  block types:", dict(types), " packets:", len(rows), " packets with comment:", sum(bool(r[2]) for r in rows))
        fields = collections.Counter(k for r in rows for k in re.findall(r"^(\w[\w ]*):", r[2], re.M))
        print("  comment fields:", dict(fields))
        print("  example comment:", rows[0][2].strip().replace("\n", " / "))
        lab = collections.Counter(re.search(r"Label: (\w+)", r[2]).group(1) for r in rows)
        print("  labels:", dict(lab))
        print("  (interface, label):", dict(collections.Counter((re.search(r"Interface: (Eth \d+)", r[2]).group(1),
                                                                 re.search(r"Label: (\w+)", r[2]).group(1)) for r in rows)))
        print("  direction:", dict(collections.Counter(re.search(r"Direction: (\w+)", r[2]).group(1) for r in rows)))
        ts = sorted(r[0] for r in rows)
        med = ts[len(ts) // 2]
        main_ts = [t for t in ts if abs(t - med) <= 86400]
        out = [(i, r) for i, r in enumerate(rows) if abs(r[0] - med) > 86400]
        utc = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="milliseconds")
        print(f"  main timeline: {utc(min(main_ts))} -> {utc(max(main_ts))} ({max(main_ts) - min(main_ts):.1f} s), "
              f"raw span {max(ts) - min(ts):.0f} s")
        print(f"  outlier packets (> 1 day from median): {len(out)}")
        for i, r in out:
            nxt = rows[i + 1][0] if i + 1 < len(rows) else None
            print(f"    idx {i}: {utc(r[0])} ethertype 0x{r[1][12:14].hex()} len {len(r[1])} | next packet {utc(nxt) if nxt else '-'} | "
                  + r[2].strip().replace("\n", " / "))


if __name__ == "__main__":
    main()
