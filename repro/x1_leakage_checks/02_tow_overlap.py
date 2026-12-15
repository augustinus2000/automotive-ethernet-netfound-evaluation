"""X1-2 (TOW-IDS): packet overlap between splits, boundary subflows, same-flow memory/test, dump1 vs dump2 frames.

1. split exclusivity: per (dump, method), the packet sets of train / val / test subflows (step-2 packet_idx.npz +
   subflows.parquet) must be pairwise disjoint; memory (train & Normal) vs test likewise.
2. boundary subflows (split "boundary", 02_map_label.py) per class; they are in neither the memory nor the test set
   (04_score.py:159). Same flow: test subflows whose flow (source_file) also gives memory subflows.
3. dump1 vs dump2 (facts only): frame hash = blake2b-8 of the captured frame bytes (as C0), t_rel = ts - first ts.
   Per class: frames whose bytes occur in the other dump, and whose (bytes, t_rel) occur there; capture time ranges;
   C_R sequences compared position by position.
Outputs: results 02_split_overlap.csv, 02_boundary_sameflow.csv, 02_dump_frames.csv, 02_dump_cr.csv, 02_dump_ranges.csv.
"""
import struct

import numpy as np
import pandas as pd

import x1_common as X
import sc_common as S


def frames(path):
    """(ts_ns, frame hash) per packet of a classic pcap, file order."""
    data = path.read_bytes()
    end = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nsec = data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    hdr = struct.Struct(end + "IIII")
    ts, h, off = [], [], 24
    while off < len(data):
        sec, frac, cap, _ = hdr.unpack_from(data, off)
        off += 16
        ts.append(sec * 1_000_000_000 + frac * (1 if nsec else 1000))
        h.append(X.h64(data[off:off + cap]))
        off += cap
    return np.array(ts, np.int64), np.array(h, np.int64)


def main():
    X.OUT_DIR.mkdir(parents=True, exist_ok=True)
    tab = pd.read_parquet(X.STEP2_DERIVED / "subflows.parquet")
    ov, bs, info = [], [], {}
    for dump in S.DUMPS:
        df = S.C.load_dump(dump)
        info[dump] = df
        for method in S.METHODS:
            t = tab[(tab.dump == dump) & (tab.method == method)].sort_values("row").reset_index(drop=True)
            z = np.load(S.arrow_dir(dump, method) / "packet_idx.npz")
            flat, off = z["flat"], z["offsets"]
            pk = {}
            sets = {"train": t.split.eq("train"), "val": t.split.eq("val"), "test": t.split.eq("test"),
                    "memory (train & Normal)": t.split.eq("train") & t.label.eq("Normal")}
            for k, msk in sets.items():
                rows = np.flatnonzero(msk.to_numpy())
                pk[k] = np.unique(np.concatenate([flat[off[r]:off[r + 1]] for r in rows])) if len(rows) else np.array([], np.int64)
            for a, b in (("train", "val"), ("train", "test"), ("val", "test"), ("memory (train & Normal)", "test")):
                ov.append(dict(dump=dump, method=method, set_a=a, set_b=b, packets_a=len(pk[a]), packets_b=len(pk[b]),
                               shared_packets=len(np.intersect1d(pk[a], pk[b]))))
            mem_flows = set(t.source_file[sets["memory (train & Normal)"]])
            for cls, g in t.groupby("attack_type"):
                bs.append(dict(dump=dump, method=method, cls=cls, subflows=len(g),
                               **{f"split_{s}": int((g.split == s).sum()) for s in ("train", "val", "test", "boundary", "excluded")},
                               test_subflows_from_memory_flows=int(((g.split == "test") & g.source_file.isin(mem_flows)).sum()),
                               flows_with_test_subflows=g[g.split == "test"].source_file.nunique(),
                               of_which_memory_flows=len(set(g[g.split == "test"].source_file) & mem_flows)))
    pd.DataFrame(ov).to_csv(X.OUT_DIR / "02_split_overlap.csv", index=False)
    pd.DataFrame(bs).to_csv(X.OUT_DIR / "02_boundary_sameflow.csv", index=False)

    # 3. dump1 vs dump2
    fr, ranges = {}, []
    for dump in S.DUMPS:
        f = S.C.REF["dump_files"][dump]
        ts, h = frames(S.C.RAW_DIR / f["pcap"])
        df = info[dump]
        if not np.array_equal(ts, df.ts_ns.to_numpy()):
            raise SystemExit(f"{dump}: timestamps differ from common.load_dump")
        fr[dump] = pd.DataFrame(dict(ts=ts, t_rel=ts - ts[0], h=h, cls=df.label.to_numpy()))
        ranges.append(dict(dump=dump, pcap=f["pcap"], packets=len(ts), first_ts_ns=int(ts.min()), last_ts_ns=int(ts.max()),
                           first_utc=str(pd.Timestamp(int(ts.min()), unit="ns", tz="UTC")),
                           last_utc=str(pd.Timestamp(int(ts.max()), unit="ns", tz="UTC"))))
    r = pd.DataFrame(ranges)
    r["overlaps_other_dump"] = [bool((r.first_ts_ns[1 - i] <= r.last_ts_ns[i]) and (r.first_ts_ns[i] <= r.last_ts_ns[1 - i])) for i in range(2)]
    r.to_csv(X.OUT_DIR / "02_dump_ranges.csv", index=False)
    rows = []
    for a, b in (("dump1", "dump2"), ("dump2", "dump1")):
        A, B = fr[a], fr[b]
        hb = set(B.h.tolist())
        htb = set(zip(B.h.tolist(), B.t_rel.tolist()))
        hts = set(zip(B.h.tolist(), B.ts.tolist()))
        for cls, g in A.groupby("cls"):
            hb_cls = set(B.h[B.cls == cls].tolist())
            rows.append(dict(dump=a, other=b, cls=cls, packets=len(g), distinct_frames=g.h.nunique(),
                             bytes_in_other=int(g.h.isin(hb).sum()), bytes_in_other_same_cls=int(g.h.isin(hb_cls).sum()),
                             bytes_and_t_rel_in_other=int(sum((x, y) in htb for x, y in zip(g.h.tolist(), g.t_rel.tolist()))),
                             bytes_and_abs_ts_in_other=int(sum((x, y) in hts for x, y in zip(g.h.tolist(), g.ts.tolist())))))
    pd.DataFrame(rows).to_csv(X.OUT_DIR / "02_dump_frames.csv", index=False)
    c1, c2 = fr["dump1"][fr["dump1"].cls == "C_R"], fr["dump2"][fr["dump2"].cls == "C_R"]
    n = min(len(c1), len(c2))
    g1, g2 = np.diff(c1.ts.to_numpy()), np.diff(c2.ts.to_numpy())
    cr = dict(packets_dump1=len(c1), packets_dump2=len(c2), first_t_rel_s_dump1=c1.t_rel.min() / 1e9,
              last_t_rel_s_dump1=c1.t_rel.max() / 1e9, first_t_rel_s_dump2=c2.t_rel.min() / 1e9,
              last_t_rel_s_dump2=c2.t_rel.max() / 1e9, distinct_frames_dump1=c1.h.nunique(), distinct_frames_dump2=c2.h.nunique(),
              shared_distinct_frames=len(set(c1.h) & set(c2.h)),
              same_frame_same_position=int((c1.h.to_numpy()[:n] == c2.h.to_numpy()[:n]).sum()),
              same_gap_same_position=int((g1[:n - 1] == g2[:n - 1]).sum()), compared_positions=n)
    pd.DataFrame([cr]).to_csv(X.OUT_DIR / "02_dump_cr.csv", index=False)
    print(pd.DataFrame(ov).to_string(), pd.DataFrame(rows).to_string(), r.to_string(), pd.Series(cr).to_string(), sep="\n")
    if any(x["shared_packets"] for x in ov):
        raise SystemExit("splits share packets")


if __name__ == "__main__":
    main()
