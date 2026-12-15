"""Shared paths, trace catalogue and constants for step C0 (CarDS Ethernet).

Inputs are the curated CarDS nested zips (read-only):
  $CARDS_DIR/nested_zips/{train,test}_Ethernet.zip   (= curated.zip:curated/{train,test}/Ethernet.zip, same CRC)
"""
import hashlib
import os
import re
import zipfile
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parents[2]
CARDS_DIR = Path(os.environ.get("CARDS_DIR", Path.home() / "tow_ids_sparse_exp/data/external/cards"))
OUT_DIR = Path(os.environ.get("C0_OUT_DIR", REPO / "results/c0_cards_dataset"))
DERIVED_DIR = Path(os.environ.get("C0_DERIVED_DIR", REPO / "data/derived/c0_cards_dataset"))
N_PROC = int(os.environ.get("C0_NPROC", "16"))

ZIPS = {"train": "nested_zips/train_Ethernet.zip", "test": "nested_zips/test_Ethernet.zip"}
CURATED_ZIP = "curated.zip"
CURATED_MEMBERS = {"train": "curated/train/Ethernet.zip", "test": "curated/test/Ethernet.zip"}

# Categories extracted to pcapng (scope of C0). All 9 categories are parsed to parquet.
EXTRACT_CATS = ("benign", "ethernet")
CAN_CATS = ("advanced", "dos", "fuzzing", "replay", "spoofing", "uds", "v_mode")

# Timestamps more than this far from the trace median are "off-timeline" (DoIP packets re-stamped 2026-03-12).
OFF_TIMELINE_NS = 86400 * 10**9

# Rx/Tx pairing: a Tx observation is the relay of an Rx observation with identical bytes, on the same link,
# in the same propagation direction, at most PAIR_WIN_NS later (FIFO per key). PAIR_WIN_DIAG_NS is diagnostic only.
PAIR_WIN_NS = 10 * 10**6
PAIR_WIN_DIAG_NS = 50 * 10**6
# In attack traces an attack device splits one link into two capture interfaces (seen in Rx->Tx pairs):
# Eth 8 <-> Eth 2 (rear camera), Eth 11 <-> Eth 5 (emergency call), Eth 12 <-> Eth 6 (infotainment).
LINK_OF_IFACE = {8: 2, 11: 5, 12: 6}

COMMENT_FIELDS = ("Interface", "Direction", "Port", "Propagation", "Origin", "Label")
NAME_RE = re.compile(r"^(?P<cat_name>[^-]+)-(?P<driving>[^-]+)-(?P<location>[^-]+)-(?P<target>[^-]+)-(?P<variant>.+)$")


def link_of(iface):
    return LINK_OF_IFACE.get(iface, iface)


def scenario(name):
    """Scenario class from the file name (driving state + benign activity)."""
    m = NAME_RE.match(name)
    d = m.groupdict()
    v = d["variant"]
    if d["driving"] != "Standstill":
        act = "driving"
    elif v.startswith(("IgnitionOff", "BusSilence")):
        act = "ignition_off_or_bus_silence"
    elif v.startswith(("T1_", "T2_")):
        act = "diagnostic_tester"
    elif v.startswith("IVI_"):
        act = "ivi_activity"
    else:
        act = "standstill_idle"
    return dict(driving=d["driving"], location=d["location"], target=d["target"], variant=v, activity=act)


def catalog():
    """One row per pcapng member of both nested zips, sorted by (curated_split, category, name)."""
    rows = []
    for split, rel in ZIPS.items():
        with zipfile.ZipFile(CARDS_DIR / rel) as z:
            for i in z.infolist():
                if not i.filename.endswith(".pcapng"):
                    continue
                p = Path(i.filename)
                name = p.stem
                rows.append(dict(trace=f"{split}/{p.parent.name}/{name}", curated_split=split, category=p.parent.name,
                                 name=name, zip=rel, member=i.filename, file_size=i.file_size,
                                 zip_crc32=f"{i.CRC:08x}", **scenario(name)))
    return pd.DataFrame(rows).sort_values(["curated_split", "category", "name"]).reset_index(drop=True)


def packets_path(trace):
    return DERIVED_DIR / "packets" / f"{trace}.parquet"


def pcapng_path(trace):
    return DERIVED_DIR / "pcapng" / f"{trace}.pcapng"


def sha256(path, chunk=1 << 24):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(chunk):
            h.update(b)
    return h.hexdigest()
