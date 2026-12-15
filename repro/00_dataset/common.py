"""Shared paths, pcap parsing and label loading for the TOW-IDS dataset check.

The pcap is parsed with `struct` directly from the original bytes (no third-party
dissector), so every field below is defined explicitly here.
"""
import hashlib
import json
import os
import struct
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
RAW_DIR = Path(os.environ.get("TOWIDS_RAW_DIR", Path.home() / "tow_ids_sparse_exp/data/raw"))
OUT_DIR = Path(os.environ.get("DATASET_OUT_DIR", PROJECT_ROOT / "results/00_dataset"))
REF = json.loads((HERE / "paper_reference.json").read_text())

LABELS = ["Normal", "C_D", "C_R", "M_F", "F_I", "P_I"]
ATTACKS = ["C_D", "C_R", "M_F", "F_I", "P_I"]
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)

ETH_AVTP = 0x22F0
ETH_PTP = 0x88F7

# AVTP (IEC 61883-4 / MPEG-TS) offsets relative to the start of the AVTP PDU.
# AVTP common stream header = 24 bytes, CIP header = 8 bytes, then source packets
# of 4-byte SPH + 188-byte TS packet.
AVTP_TS1 = 24 + 8 + 4          # 36
AVTP_TS2 = AVTP_TS1 + 188 + 4  # 228

INT_COLS = [
    "caplen", "wirelen", "dst_mac", "src_mac", "eth_type", "n_vlan", "vlan_id", "vlan_pcp",
    "inner_type", "ip_ver", "ip_proto", "ip_src", "ip_dst", "ip_frag", "ip_mf", "ip_ttl",
    "sport", "dport", "udp_len", "pl_len", "pl_b0", "pl_data",
    "ptp_type", "ptp_ver", "ptp_len", "ptp_domain", "ptp_flags", "ptp_clock", "ptp_port", "ptp_seq",
    "ptp_ctrl", "ptp_logint",
    "avtp_subtype", "avtp_svver", "avtp_seq", "avtp_stream", "avtp_ts", "avtp_sdl", "avtp_tag",
    "avtp_dbc", "ts1_sync", "ts1_b1", "ts1_pusi", "ts1_pid", "ts1_afc", "ts1_cc",
    "ts2_sync", "ts2_b1", "ts2_pusi", "ts2_pid", "ts2_afc", "ts2_cc",
]
HASH_COLS = ["pl_hash", "avtp_hash"]


def sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _h64(b):
    return int.from_bytes(hashlib.blake2b(b, digest_size=8).digest(), "little", signed=True)


def _ts(pkt, off, prefix, cols, i):
    """Parse a 4-byte MPEG-TS header at `off`."""
    if len(pkt) < off + 4:
        return
    b1, b2, b3 = pkt[off + 1], pkt[off + 2], pkt[off + 3]
    cols[prefix + "_sync"][i] = pkt[off]
    cols[prefix + "_b1"][i] = b1
    cols[prefix + "_pusi"][i] = (b1 >> 6) & 1
    cols[prefix + "_pid"][i] = ((b1 & 0x1F) << 8) | b2
    cols[prefix + "_afc"][i] = (b3 >> 4) & 3
    cols[prefix + "_cc"][i] = b3 & 0x0F


def parse_pcap(path):
    """Return a DataFrame with one row per packet, in file order (idx is 1-based)."""
    data = Path(path).read_bytes()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        raise ValueError(f"not a classic pcap file: {path}")
    nsec = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack_from(end + "I", data, 20)[0]
    if linktype != 1:
        raise ValueError(f"linktype {linktype} != Ethernet")
    hdr = struct.Struct(end + "IIII")
    u16 = struct.Struct(">H").unpack_from
    u32 = struct.Struct(">I").unpack_from

    # first pass: count packets
    n, off = 0, 24
    while off < len(data):
        caplen = hdr.unpack_from(data, off)[2]
        off += 16 + caplen
        n += 1

    cols = {c: np.full(n, -1, dtype=np.int64) for c in INT_COLS + HASH_COLS}
    ts_ns = np.empty(n, dtype=np.int64)
    scale = 1 if nsec else 1000

    off, i = 24, 0
    while off < len(data):
        sec, frac, caplen, wirelen = hdr.unpack_from(data, off)
        off += 16
        pkt = data[off:off + caplen]
        off += caplen
        ts_ns[i] = sec * 1_000_000_000 + frac * scale
        cols["caplen"][i] = caplen
        cols["wirelen"][i] = wirelen
        if caplen >= 14:
            cols["dst_mac"][i] = int.from_bytes(pkt[0:6], "big")
            cols["src_mac"][i] = int.from_bytes(pkt[6:12], "big")
            et = u16(pkt, 12)[0]
            cols["eth_type"][i] = et
            p, nv = 14, 0
            while et in VLAN_TPIDS and len(pkt) >= p + 4:
                tci = u16(pkt, p)[0]
                if nv == 0:
                    cols["vlan_id"][i] = tci & 0x0FFF
                    cols["vlan_pcp"][i] = tci >> 13
                et = u16(pkt, p + 2)[0]
                p += 4
                nv += 1
            cols["n_vlan"][i] = nv
            cols["inner_type"][i] = et

            if et == 0x0800 and len(pkt) >= p + 20:
                vihl = pkt[p]
                ihl = (vihl & 0x0F) * 4
                proto = pkt[p + 9]
                ff = u16(pkt, p + 6)[0]
                cols["ip_ver"][i] = vihl >> 4
                cols["ip_proto"][i] = proto
                cols["ip_ttl"][i] = pkt[p + 8]
                cols["ip_mf"][i] = (ff >> 13) & 1
                cols["ip_frag"][i] = ff & 0x1FFF
                cols["ip_src"][i] = u32(pkt, p + 12)[0]
                cols["ip_dst"][i] = u32(pkt, p + 16)[0]
                q = p + ihl
                if proto in (6, 17) and (ff & 0x1FFF) == 0 and len(pkt) >= q + 4:
                    cols["sport"][i], cols["dport"][i] = struct.unpack_from(">HH", pkt, q)
                if proto == 17 and (ff & 0x1FFF) == 0 and len(pkt) >= q + 8:
                    ulen = u16(pkt, q + 4)[0]
                    cols["udp_len"][i] = ulen
                    pl = pkt[q + 8:q + max(ulen, 8)]
                    cols["pl_len"][i] = len(pl)
                    cols["pl_hash"][i] = _h64(pl)
                    if pl:
                        cols["pl_b0"][i] = pl[0]
                        cols["pl_data"][i] = int.from_bytes(pl[1:9], "big", signed=True)
            elif et == 0x86DD and len(pkt) >= p + 40:
                cols["ip_ver"][i] = 6
                cols["ip_proto"][i] = pkt[p + 6]
            elif et == ETH_PTP and len(pkt) >= p + 34:
                cols["ptp_type"][i] = pkt[p] & 0x0F
                cols["ptp_ver"][i] = pkt[p + 1] & 0x0F
                cols["ptp_len"][i] = u16(pkt, p + 2)[0]
                cols["ptp_domain"][i] = pkt[p + 4]
                cols["ptp_flags"][i] = u16(pkt, p + 6)[0]
                cols["ptp_clock"][i] = int.from_bytes(pkt[p + 20:p + 28], "big", signed=True)
                cols["ptp_port"][i] = u16(pkt, p + 28)[0]
                cols["ptp_seq"][i] = u16(pkt, p + 30)[0]
                cols["ptp_ctrl"][i] = pkt[p + 32]
                cols["ptp_logint"][i] = struct.unpack_from(">b", pkt, p + 33)[0]
            elif et == ETH_AVTP and len(pkt) >= p + 24:
                cols["avtp_subtype"][i] = pkt[p]
                cols["avtp_svver"][i] = pkt[p + 1]
                cols["avtp_seq"][i] = pkt[p + 2]
                cols["avtp_stream"][i] = int.from_bytes(pkt[p + 4:p + 12], "big", signed=True)
                cols["avtp_ts"][i] = u32(pkt, p + 12)[0]
                cols["avtp_sdl"][i] = u16(pkt, p + 20)[0]
                cols["avtp_tag"][i] = pkt[p + 22]
                if len(pkt) >= p + 28:
                    cols["avtp_dbc"][i] = pkt[p + 27]
                cols["avtp_hash"][i] = _h64(pkt[p:])
                _ts(pkt, p + AVTP_TS1, "ts1", cols, i)
                _ts(pkt, p + AVTP_TS2, "ts2", cols, i)
        i += 1

    df = pd.DataFrame(cols)
    df.insert(0, "ts_ns", ts_ns)
    df.insert(0, "idx", np.arange(1, n + 1, dtype=np.int64))
    df["t_rel"] = (df["ts_ns"] - df["ts_ns"].iloc[0]) / 1e9
    df.attrs["nsec"] = nsec
    return df


def load_labels(path):
    y = pd.read_csv(path, header=None, names=["idx", "binary", "attack"], dtype={"idx": np.int64})
    return y


def attach_labels(df, y):
    """Labels map to packets purely by file order: label row i <-> i-th packet."""
    if len(df) != len(y):
        raise RuntimeError(f"packet count {len(df)} != label rows {len(y)}")
    if not np.array_equal(y["idx"].to_numpy(), df["idx"].to_numpy()):
        raise RuntimeError("label idx column is not 1..N in order")
    bad = ((y["attack"] == "Normal") != (y["binary"] == "Normal")).sum()
    if bad:
        raise RuntimeError(f"{bad} rows where binary and attack labels disagree")
    df = df.copy()
    df["label"] = y["attack"].to_numpy()
    return df


def proto_group(df):
    """Coarse protocol group used for sizes / shares."""
    g = np.full(len(df), "other", dtype=object)
    it, et = df["inner_type"].to_numpy(), df["eth_type"].to_numpy()
    g[(it == 0x0800) & (df["ip_proto"].to_numpy() == 17)] = "IPv4/UDP"
    g[(it == 0x0800) & (df["ip_proto"].to_numpy() != 17)] = "IPv4/other"
    g[(et == 0x8100) & (it == ETH_AVTP)] = "VLAN/AVTP"
    g[(et != 0x8100) & (it == ETH_AVTP)] = "AVTP(untagged)"
    g[it == ETH_PTP] = "gPTP"
    g[it == 0x0806] = "ARP"
    g[it == 0x86DD] = "IPv6"
    g[it == 0x22EA] = "0x22ea"
    g[it == 0x88F5] = "0x88f5"
    return g


def mac_str(v):
    return ":".join(f"{(int(v) >> s) & 0xFF:02x}" for s in range(40, -8, -8))


def ip_str(v):
    v = int(v)
    return ".".join(str((v >> s) & 0xFF) for s in (24, 16, 8, 0))


def load_dump(name):
    f = REF["dump_files"][name]
    df = parse_pcap(RAW_DIR / f["pcap"])
    y = load_labels(RAW_DIR / f["labels"])
    df = attach_labels(df, y)
    df["group"] = proto_group(df)
    return df
