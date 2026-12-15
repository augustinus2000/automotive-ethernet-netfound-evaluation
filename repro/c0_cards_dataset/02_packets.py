"""C0-2: one parquet of observations per trace (all 76 traces, streamed from the zips).

data/derived/c0_cards_dataset/packets/<curated_split>/<category>/<name>.parquet  one row per pcapng EPB (file order)
data/derived/c0_cards_dataset/packets/<...>/<name>.stats.json                     parser / pairing statistics

Columns (besides header fields from pcapng.decode):
  obs_idx        0-based position in the pcapng file
  ts_ns_raw      timestamp as recorded
  ts_ns          ts_ns_raw, except off-timeline packets (> 1 day from the trace median), which get the
                 timestamp of the previous on-timeline packet in file order (next one if none precedes)
  ts_imputed     True for those off-timeline packets
  iface, direction, port, propagation, origin, label   pcapng comment fields (iface = number in "Eth N")
  malicious      label == "malicious"
  link           capture link (attack-device interfaces mapped to their link, cards_common.LINK_OF_IFACE)
  paired         Rx/Tx relay pair found (identical bytes, same link, same propagation direction, Tx within 10 ms)
  partner_idx    obs_idx of the other observation of the pair, -1 if unpaired
  rxtx_delay_ns  Tx ts_ns_raw - Rx ts_ns_raw of the pair, -1 if unpaired
  frame_id       obs_idx of the representative observation: the Tx of a pair, else the observation itself
  v2             representative row of the merged view (one row per frame, time = Tx time when paired)
  v1             Tx observation (Tx-only view)
Comment fields, iface, link, paired, partner_idx, rxtx_delay_ns, ts_imputed are bookkeeping, NOT features.
"""
import collections
import hashlib
import json
import zipfile
from multiprocessing import Pool

import numpy as np
import pandas as pd

import cards_common as C
import pcapng as P

HDR_INT = ("dst_mac", "src_mac", "n_vlan", "vlan_id", "vlan_pcp", "inner_type", "ip_ver", "ip_proto", "ip_ttl",
           "sport", "dport", "l4_payload_len")


def h64(b):
    return int.from_bytes(hashlib.blake2b(b, digest_size=8).digest(), "little", signed=True)


def pair(ts, key, is_rx, win):
    """FIFO pairing: each Tx takes the oldest pending Rx with the same key within `win` ns before it."""
    pend = collections.defaultdict(collections.deque)
    partner = np.full(len(ts), -1, dtype=np.int64)
    neg = 0
    for i in range(len(ts)):
        k = key[i]
        if is_rx[i]:
            pend[k].append(i)
            continue
        q = pend.get(k)
        while q and ts[i] - ts[q[0]] > win:
            q.popleft()
        if q:
            j = q.popleft()
            if ts[i] < ts[j]:
                neg += 1
            partner[i], partner[j] = j, i
    return partner, neg


def build(row):
    stats = {}
    comments = {}
    cols = {k: [] for k in ("ts_ns_raw", "iid", "wirelen", "caplen", "cid", "h_frame", "ip_src", "ip_dst") + HDR_INT}
    with zipfile.ZipFile(C.CARDS_DIR / row["zip"]) as z, z.open(row["member"]) as f:
        for ts, iid, wl, fr, com in P.iter_packets(f, stats):
            cols["ts_ns_raw"].append(ts); cols["iid"].append(iid); cols["wirelen"].append(wl); cols["caplen"].append(len(fr))
            cols["cid"].append(comments.setdefault(com, len(comments)))
            cols["h_frame"].append(h64(fr))
            d = P.decode(fr)
            for k in HDR_INT:
                cols[k].append(d[k])
            cols["ip_src"].append(d["ip_src"]); cols["ip_dst"].append(d["ip_dst"])
    n = len(cols["ts_ns_raw"])
    df = pd.DataFrame({k: (np.asarray(v, dtype=np.int64) if k not in ("ip_src", "ip_dst") else v) for k, v in cols.items()})
    df.insert(0, "obs_idx", np.arange(n, dtype=np.int64))

    # comment fields
    ctab = pd.DataFrame([P.parse_comment(c) | {"cid": i, "n_fields": len(P.parse_comment(c))} for c, i in comments.items()]).set_index("cid")
    stats["comment_variants"] = len(ctab)
    stats["comment_field_sets"] = sorted({",".join(sorted(P.parse_comment(c))) for c in comments})
    for k in C.COMMENT_FIELDS:
        df[k.lower()] = ctab[k].reindex(df.cid).to_numpy()
    df["iface"] = df.interface.str.extract(r"^Eth (\d+)", expand=False).astype(np.int64)
    df["port"] = df.port.astype(np.int64)
    df["malicious"] = (df.label == "malicious").to_numpy()
    df = df.drop(columns=["cid"])

    # timeline and imputation
    raw = df.ts_ns_raw.to_numpy()
    med = int(np.median(raw))
    off = np.abs(raw - med) > C.OFF_TIMELINE_NS
    prev = np.maximum.accumulate(np.where(off, -1, np.arange(n)))        # last on-timeline index so far
    prev = np.where(prev < 0, np.argmax(~off), prev)                    # leading off-timeline: next on-timeline
    df["ts_ns"] = raw[prev]
    df["ts_imputed"] = off

    # Rx/Tx pairing (on recorded timestamps)
    df["link"] = df.iface.map(C.link_of).astype(np.int64)
    pdir = df.propagation.str.split(" (", n=1, regex=False).str[0].to_numpy()
    key = list(zip(df.link.to_numpy(), pdir, df.h_frame.to_numpy()))
    is_rx = (df.direction == "Rx").to_numpy()
    partner, neg = pair(raw, key, is_rx, C.PAIR_WIN_NS)
    partner50, _ = pair(raw, key, is_rx, C.PAIR_WIN_DIAG_NS)
    df["paired"] = partner >= 0
    df["partner_idx"] = partner
    tx = ~is_rx
    delay = np.full(n, -1, dtype=np.int64)
    ti = np.where(tx & (partner >= 0))[0]
    delay[ti] = raw[ti] - raw[partner[ti]]
    delay[partner[ti]] = delay[ti]
    df["rxtx_delay_ns"] = delay
    df["frame_id"] = np.where(is_rx & (partner >= 0), partner, df.obs_idx.to_numpy())
    df["v2"] = df.frame_id.to_numpy() == df.obs_idx.to_numpy()
    df["v1"] = tx

    lab = df.label.to_numpy()
    stats.update(n_obs=n, pairs=int(len(ti)), pairs_win50ms=int((tx & (partner50 >= 0)).sum()), negative_delay_pairs=neg,
                 pair_label_mismatch=int((lab[ti] != lab[partner[ti]]).sum()),
                 n_off_timeline=int(off.sum()), median_ts_ns=med)
    for c in ("interface", "direction", "propagation", "origin", "label"):
        df[c] = df[c].astype("category")
    out = C.packets_path(row["trace"])
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    out.with_suffix(".stats.json").write_text(json.dumps(stats, indent=1, sort_keys=True) + "\n")
    return row["trace"], n


def main():
    cat = C.catalog()
    rows = sorted(cat.to_dict("records"), key=lambda r: -r["file_size"])   # largest first
    with Pool(C.N_PROC) as pool:
        for t, n in pool.imap_unordered(build, rows):
            print(f"{n:9d} {t}", flush=True)


if __name__ == "__main__":
    main()
