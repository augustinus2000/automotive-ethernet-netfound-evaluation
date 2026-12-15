"""Official AERO-style time split for TOW-IDS (used by later steps).

Split and filtering are separate:
  * `assign_split` gives EVERY packet a split name (train / val / test / excluded)
    from the AERO Table II time ranges. No packet is dropped.
  * Filters are only indicator columns:
      keep_length    wire length in {60, 68, 82, 90, 434}
                     (= protocol assignment by wirelen in sallysooo/AERO
                      Modularization/src/utils/data_utils.py "original")
      keep_protocol  protocol_group in {VLAN/AVTP, gPTP, IPv4/UDP, IPv4/other}
      protocol_group header-parsed group (common.proto_group)

Time base: seconds since the first packet of the pcap.
Ranges:    train [5, train_end), val [train_end, val_end), test [test_start, last_packet - 5 s].
           Packets outside these ranges (first 5 s, the dump2 gap 91.88-91.89 s,
           the last 5 s) are "excluded".
"""
import numpy as np
import pandas as pd

import common as C

LENGTH_KEEP = frozenset({60, 68, 82, 90, 434})
PROTOCOL_KEEP = frozenset({"VLAN/AVTP", "gPTP", "IPv4/UDP", "IPv4/other"})
TEST_TAIL_S = 5.0

# AERO Table II time ranges (seconds since first packet). Test end is computed.
SPLIT_RANGES = {
    "dump1": {"train": (5.00, 60.00), "val": (60.00, 71.11), "test": (71.11, None)},
    "dump2": {"train": (5.00, 80.00), "val": (80.00, 91.88), "test": (91.89, None)},
}
SPLIT_NAMES = ("train", "val", "test", "excluded")


def assign_split(df, dump):
    """Return one row per packet with split + indicator columns.

    df   : output of common.load_dump(dump) (original file order, 1-based idx)
    dump : "dump1" or "dump2"
    """
    t = df["t_rel"].to_numpy()
    test_end = float(t[-1] - TEST_TAIL_S)
    split = np.full(len(df), "excluded", dtype=object)
    for name, (a, b) in SPLIT_RANGES[dump].items():
        if name == "test":
            m = (t >= a) & (t <= test_end)
        else:
            m = (t >= a) & (t < b)
        if (split[m] != "excluded").any():
            raise RuntimeError(f"{dump}: overlapping split ranges at {name}")
        split[m] = name
    out = pd.DataFrame({
        "dump": dump,
        "packet_idx": df["idx"].to_numpy(),          # original packet number (1-based, pcap order)
        "t_rel": t,
        "split": pd.Categorical(split, categories=SPLIT_NAMES),
        "binary_label": np.where(df["label"].to_numpy() == "Normal", "Normal", "Abnormal"),
        "attack_type": df["label"].to_numpy(),
        "protocol_group": df["group"].to_numpy(),
        "wirelen": df["wirelen"].to_numpy(),
        "keep_length": df["wirelen"].isin(LENGTH_KEEP).to_numpy(),
        "keep_protocol": df["group"].isin(PROTOCOL_KEEP).to_numpy(),
    })
    out.attrs["test_end"] = test_end
    return out


def load_split(dump):
    """Parse the original pcap + labels and return assign_split(...)."""
    return assign_split(C.load_dump(dump), dump)


def table2_counts(split_df, keep_col="keep_length"):
    """Benign / intrusion counts per split, AERO Table II style."""
    s = split_df[(split_df["split"] != "excluded") & split_df[keep_col]] if keep_col else split_df[split_df["split"] != "excluded"]
    g = s.groupby(["split", "binary_label"], observed=True).size().unstack(fill_value=0)
    g = g.reindex(index=["train", "val", "test"], columns=["Normal", "Abnormal"], fill_value=0)
    return g.rename(columns={"Normal": "benign", "Abnormal": "intrusion"})
