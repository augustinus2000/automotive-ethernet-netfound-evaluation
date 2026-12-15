"""Shared paths and helpers for step C1 (foundation-model preprocessing coverage on CarDS Ethernet).

Split / evaluation sets: repro/c0_cards_dataset/splits.assign_split_cards only (imported, not copied).
Scope (fixed): P1 train/val/test traces (22) + eval_attack_extra (6). CAN-category traces are out of scope.
Views: V2 merged (main), V1 Tx only (sensitivity), V0 all observations (diagnostic: netFound default on the
raw pcapng, eval sets (a)/(b) traces only).
"""
import hashlib
import json
import os
import struct
import sys
from collections import defaultdict, deque
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "repro/c0_cards_dataset"))

import cards_common as CC   # noqa: E402  C0 paths, catalog
import splits as S          # noqa: E402  official CarDS split
import pcapng as PN         # noqa: E402  C0 pcapng reader

OUT_DIR = Path(os.environ.get("C1_OUT_DIR", PROJECT_ROOT / "results/c1_cards_coverage"))
DERIVED_DIR = Path(os.environ.get("C1_DERIVED_DIR", PROJECT_ROOT / "data/derived/c1_cards_coverage"))
PRE = PROJECT_ROOT / "pre_process_src"
CONF = PROJECT_ROOT / "configs/DefaultConfigNoTCPOptions.json"
PCAPPP_BIN = Path(os.environ.get("PCAPPLUSPLUS_BIN", "/usr/local/pcapplusplus/bin"))
PYTHON = os.environ.get("PYTHON", sys.executable)
NPROC = int(os.environ.get("C1_NPROC", "32"))
EXTERNAL = Path(os.environ.get("EXTERNAL_DIR", Path.home() / "external"))
REPOS = {"ET-BERT": EXTERNAL / "ET-BERT", "YaTC": EXTERNAL / "YaTC", "NetMamba": EXTERNAL / "NetMamba"}

VIEWS = ("V2", "V1", "V0")
VIEW_COL = {"V2": "v2", "V1": "v1", "V0": None}
# netFound Tokenize.py variants (same as step 1b). "larger" is the setting inferred in 1b (no recorded command).
VARIANTS = {
    "default": dict(flow_size_limit=12, burst_size_limit=6, burst_split_border=10000000),
    "larger": dict(flow_size_limit=64, burst_size_limit=8, burst_split_border=10000000),
}
FIRST_N = 5
FRONT_N = (5, 12, 72, 512)          # flow front limits for the 1b-style curve (plus "all")
ATTACKS = ("Nmap sS", "Nmap sA", "Nmap sF", "ReplaceRTP", "RestAPI crash")


def attack_of(name):
    for key, a in (("Nmap_sS", "Nmap sS"), ("Nmap_sA", "Nmap sA"), ("Nmap_sF", "Nmap sF"),
                   ("ReplaceRTP", "ReplaceRTP"), ("RestAPI_Crash", "RestAPI crash")):
        if key in name:
            return a
    return ""


def traces():
    """Scope traces with a short stem (flow file names carry two IPv6 addresses; long stems exceed NAME_MAX)."""
    cat = S.assign_split_cards(CC.catalog())
    sel = cat[(cat.p1_role.astype(str) != "none") | cat.eval_attack_extra].copy().reset_index(drop=True)
    sel["stem"] = [f"c{i:02d}" for i in range(len(sel))]
    sel["role"] = np.where(sel.eval_attack_extra, "attack_extra", sel.p1_role.astype(str))
    sel["attack"] = sel.name.map(attack_of)
    return sel


def views_of(row):
    """V0 (diagnostic) only for traces of eval sets (a)/(b)."""
    return ("V2", "V1", "V0") if row.eval_a_xspur else ("V2", "V1")


def vdir(view, *parts):
    return DERIVED_DIR.joinpath(view, *parts)


def input_ext(view):
    return "pcapng" if view == "V0" else "pcap"


def input_path(view, stem):
    return vdir(view, "input", f"{stem}.{input_ext(view)}")


def map_path(view, stem):
    """Per input record: obs_idx (0-based position in the C0 pcapng / parquet row)."""
    return vdir(view, "map", f"{stem}.npz")


def load_packets(trace, cols=None):
    return pd.read_parquet(CC.packets_path(trace), columns=cols)


# ---------------- pcap / pcapng readers ----------------
def iter_pcap(path):
    """Yield (ts_ns, caplen, wirelen, frame_bytes) for a classic pcap or a pcapng file."""
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            for ts, _, wl, fr, _ in PN.iter_packets(f):
                yield ts, len(fr), wl, fr
            return
        data = f.read()
    end = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nsec = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    hdr = struct.Struct(end + "IIII")
    off = 24
    while off < len(data):
        sec, frac, caplen, wirelen = hdr.unpack_from(data, off)
        off += 16
        yield sec * 1_000_000_000 + frac * (1 if nsec else 1000), caplen, wirelen, data[off:off + caplen]
        off += caplen


def frame_hash(b):
    return hashlib.blake2b(b, digest_size=16).digest()


class KeyIndex:
    """Map output records back to input records by (ts_ns, caplen, wirelen, blake2b-128(bytes)).

    Identical keys can occur (same frame bytes at the same microsecond). Such records are identical in every field
    a tool can see, so every tool that partitions by packet content sends them to the same output file. They are
    matched first-in-first-out in input order; `take` checks that indices within one output file increase.
    """

    def __init__(self, path):
        self.q = defaultdict(deque)
        self.n = 0
        self.dup_keys = 0
        for i, (ts, cl, wl, b) in enumerate(iter_pcap(path)):
            k = (ts, cl, wl, frame_hash(b))
            if self.q[k]:
                self.dup_keys += 1
            self.q[k].append(i)
            self.n += 1

    def take(self, path):
        out = []
        for ts, cl, wl, b in iter_pcap(path):
            dq = self.q.get((ts, cl, wl, frame_hash(b)))
            if not dq:
                raise RuntimeError(f"{path}: record without unused matching input record")
            out.append(dq.popleft())
        a = np.asarray(out, dtype=np.int64)
        if len(a) > 1 and not np.all(np.diff(a) > 0):
            raise RuntimeError(f"{path}: input order not preserved")
        return a

    def unused(self):
        return sum(len(v) for v in self.q.values())


def write_pcap(path, records):
    """Classic pcap, linktype 1, microsecond timestamps. records: iterable of (ts_ns, frame_bytes, wirelen)."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for ts, fr, wl in records:
            if ts % 1000:
                raise ValueError("timestamp below microsecond resolution")
            us = ts // 1000
            f.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(fr), wl))
            f.write(fr)


# ---------------- packet header facts not in the C0 parquet ----------------
EXT_HDRS = {0, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254}


def l2_l3(fr):
    """Return (l3_offset, ethertype) after any 802.1Q / 802.1ad tags."""
    off, et = 12, int.from_bytes(fr[12:14], "big")
    while et in (0x8100, 0x88A8) and len(fr) >= off + 6:
        off += 4
        et = int.from_bytes(fr[off:off + 2], "big")
    return off + 2, et


def ipv6_final_l4(fr):
    """For IPv6 frames: (first next-header, final upper-layer protocol after extension headers). Else (-1, -1)."""
    o, et = l2_l3(fr)
    if et != 0x86DD or len(fr) < o + 40:
        return -1, -1
    nh = fr[o + 6]
    first, p = nh, o + 40
    for _ in range(8):
        if nh not in EXT_HDRS or nh in (50, 59) or len(fr) < p + 2:
            break
        hl = 8 if nh == 44 else (fr[p + 1] + 2) * 4 if nh == 51 else (fr[p + 1] + 1) * 8
        nh, p = fr[p], p + hl
    return first, nh


def l4_info(fr):
    """(ip version, transport proto after IPv6 extension headers, transport offset, src addr, dst addr) or None."""
    o, et = l2_l3(fr)
    if et == 0x0800 and len(fr) >= o + 20:
        return 4, fr[o + 9], o + (fr[o] & 0x0F) * 4, fr[o + 12:o + 16], fr[o + 16:o + 20]
    if et == 0x86DD and len(fr) >= o + 40:
        nh, p = fr[o + 6], o + 40
        for _ in range(8):
            if nh not in EXT_HDRS or nh in (50, 59) or len(fr) < p + 2:
                break
            hl = 8 if nh == 44 else (fr[p + 1] + 2) * 4 if nh == 51 else (fr[p + 1] + 1) * 8
            nh, p = fr[p], p + hl
        return 6, nh, p, fr[o + 8:o + 24], fr[o + 24:o + 40]
    return None


def split_connections(src, out_dir, stem):
    """Bidirectional 5-tuple split (the documented semantics of PcapSplitter -m connection, without its file
    re-open failure): one file per (IP version, TCP/UDP, {(addr, port), (addr, port)}), every other packet in one
    misc file. Files are written whole (no closing / re-opening). Flow ids follow first appearance.
    Returns (flow id per input record, position in flow, file names)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    key_of, recs, flow, pos = {}, [], [], []
    for ts, cl, wl, fr in iter_pcap(src):
        li = l4_info(fr)
        if li and li[1] in (6, 17) and len(fr) >= li[2] + 4:
            sp, dp = struct.unpack(">HH", fr[li[2]:li[2] + 4])
            a, b = (li[3], sp), (li[4], dp)
            k = (li[0], li[1]) + ((a, b) if a <= b else (b, a))
        else:
            k = "misc"
        if k not in key_of:
            key_of[k] = len(recs)
            recs.append([])
        fid = key_of[k]
        flow.append(fid)
        pos.append(len(recs[fid]))
        recs[fid].append((ts, fr, wl))
    names = []
    for k, fid in sorted(key_of.items(), key=lambda kv: kv[1]):
        name = f"{stem}-misc.pcap" if k == "misc" else f"{stem}-connection-{fid:07d}.pcap"
        write_pcap(out_dir / name, recs[fid])
        names.append(name)
    return np.asarray(flow, np.int64), np.asarray(pos, np.int64), names


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")


def md(df, fmt="{:.4f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for v in r:
            if isinstance(v, float) and pd.isna(v):
                cells.append("")
            elif isinstance(v, (float, np.floating)):
                cells.append(fmt.format(v))
            elif isinstance(v, (int, np.integer)) and not isinstance(v, bool):
                cells.append(f"{v:,}")
            else:
                cells.append(str(v))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out)
