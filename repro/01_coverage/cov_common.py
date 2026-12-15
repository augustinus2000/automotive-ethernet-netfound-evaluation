"""Shared paths and helpers for step 1 (preprocessing coverage).

The split always comes from repro/00_dataset/splits.assign_split (imported, not copied).
"""
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "repro/00_dataset"))

import common as C    # noqa: E402  (step-0 parser, labels, RAW_DIR)
import splits as SP   # noqa: E402  (official split)

OUT_DIR = Path(os.environ.get("COVERAGE_OUT_DIR", PROJECT_ROOT / "results/01_coverage"))
DERIVED_DIR = Path(os.environ.get("COVERAGE_DERIVED_DIR", PROJECT_ROOT / "data/derived/01_coverage"))
NETFOUND_FILTER_BIN = PROJECT_ROOT / "pre_process_src/1_filter"
NETFOUND_FILTER_SRC = PROJECT_ROOT / "pre_process_src/packets_processing_src/1_filter/1_filter.cpp"
NETFOUND_FILTER_SH = PROJECT_ROOT / "pre_process_src/1_filter.sh"
DUMPS = ("dump1", "dump2")
METHODS = ("none", "aero_length", "header_protocol", "netfound_filter")
CLASSES = ("Normal", "C_D", "C_R", "P_I", "F_I", "M_F")


def sha256(path):
    return C.sha256(path)


def pcap_path(dump):
    return C.RAW_DIR / C.REF["dump_files"][dump]["pcap"]


def filtered_pcap_path(dump):
    return DERIVED_DIR / f"{dump}_netfound_1_filter.pcap"


def kept_idx_path(dump):
    return DERIVED_DIR / f"{dump}_netfound_1_filter_kept_packet_idx.npy"


def iter_raw(path):
    """Yield (ts_ns, caplen, wirelen, frame_bytes) for every record of a classic pcap."""
    data = Path(path).read_bytes()
    magic = data[:4]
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


def load_split_with_methods(dump):
    """Official split + one boolean column per preprocessing method."""
    import numpy as np
    df = C.load_dump(dump)
    sp = SP.assign_split(df, dump)
    kept = np.load(kept_idx_path(dump))
    nf = np.zeros(len(sp), dtype=bool)
    nf[kept - 1] = True
    sp["m_none"] = True
    sp["m_aero_length"] = sp["keep_length"]
    sp["m_header_protocol"] = sp["keep_protocol"]
    sp["m_netfound_filter"] = nf
    return df, sp


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")
