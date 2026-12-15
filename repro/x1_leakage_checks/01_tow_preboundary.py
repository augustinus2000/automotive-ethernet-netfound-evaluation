"""X1-1 (TOW-IDS): values of a step-2 subflow that are computed from packets OUTSIDE the subflow, before the split.

netFound stages 2-3 cut flows over the whole pcap and the tokenizer works per flow; the time split
(splits.assign_split) is attached to subflows only afterwards (step 2 02_map_label.py). Per flow file we call the
original get_bursts_from_flow_file() (Tokenize_subflow_meta_pktcap.py:243-373) and record, per subflow:
  anchor   : the flow's first packet. It fixes (i) the direction sign of every burst (split_bursts_on_dir: srcIP =
             df.SrcIP[0] when no address is in INTERNAL_IPS, L376-396) and (ii) the alignment of the subflow:
             pktcap windows of 12 bursts counted from the flow's first burst (L69), fixed12 chunks of 12 packets
             counted from the flow's first packet (step 2 01_build_subflows.py:83). Both depend on every earlier
             packet of the flow; the earliest one is the anchor.
  iat_ref  : pktcap only. A burst's IAT is the time from the first packet of the previous burst of the SAME
             direction (split_based_on_iat L431-458; IAT 0 for the first burst of each direction). The subflow's
             burst IAT is that of its first packet's burst (L157). The referenced packet can lie outside the
             subflow. fixed12 recomputes bursts and IATs inside the chunk (01_build_subflows.py:85-101): no reference.
Every re-derived subflow must equal the step-2 packet set (packet_idx.npz) of the row with the same
(source_file, subflow_index); its split must equal subflows.parquet.
Outputs: results 01_preboundary_values.csv (counts), 01_preboundary_checks.csv.
"""
import importlib.util
from multiprocessing import Pool

import numpy as np
import pandas as pd

import x1_common as X
import sc_common as S

M = None
CTX = {}


def load_module():
    spec = importlib.util.spec_from_file_location("pktcap", S.PKTCAP_TOKENIZER)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def split_of(idx):
    s = set(CTX["split"][np.asarray(idx) - 1])
    return s.pop() if len(s) == 1 else "boundary"


def per_flow(ext_path):
    m = M
    b, _ = m.get_bursts_from_flow_file(str(ext_path))
    if b is None or b.empty:
        return ext_path.name, None
    ts2idx = CTX["ts2idx"]
    pidx = np.array([ts2idx[t] for t in b["abs_rts"].tolist()], dtype=np.int64)
    b = b.assign(pidx=pidx)
    # anchor: earliest packet of the flow (the tokenizer sorts by rts, stable)
    internal = [ip for ip in set(b.SrcIP).union(set(b.DstIP)) if m.is_internal_ip(ip)]
    order = np.lexsort((pidx, b["abs_rts"].to_numpy()))
    anchor = int(pidx[order[0]])
    dir_ok = bool(((b["SrcIP"] == b["SrcIP"].to_numpy()[order[0]]) == b["direction"]).all())
    # IAT reference per burst: first packet of the previous burst of the same direction
    first = b.groupby("burstID").agg(t=("abs_rts", "first"), p=("pidx", "first"), d=("direction", "first"),
                                     iat_=("IAT", "first")).sort_index()
    ref = np.full(len(first), -1, np.int64)
    iat_re = np.zeros(len(first), np.int64)
    for d in (True, False):
        ids = np.flatnonzero(first.d.to_numpy() == d)
        if len(ids) > 1:
            ref[ids[1:]] = first.p.to_numpy()[ids[:-1]]
            iat_re[ids[1:]] = first.t.to_numpy()[ids[1:]] - first.t.to_numpy()[ids[:-1]]
    iat_ok = bool((iat_re == first.iat_.to_numpy()).all())
    ref_of = dict(zip(first.index.tolist(), ref.tolist()))
    rows = []
    # pktcap windows (02_map_label.pktcap_windows logic, Tokenize_subflow_meta_pktcap.py:69-140)
    for sb in range(0, int(b["burstID"].max()) + 1, 12):
        base = b[(b["burstID"] >= sb) & (b["burstID"] < sb + 12)]
        if base.empty:
            continue
        if len(base) > 72:
            base = base.sort_values("abs_rts").reset_index(drop=True)
            for ps in range(0, len(base), 72):
                ch = base.iloc[ps:ps + 72].reset_index(drop=True)
                heads = ch.iloc[::6]                      # first packet of each 6-packet pseudo-burst
                rows.append(("pktcap", int(sb // 12) * 100000 + ps // 72, ch.pidx.to_numpy(),
                             [ref_of[g] for g in heads.burstID.tolist()]))
        else:
            w = base.groupby("burstID").head(6)
            rows.append(("pktcap", int(sb // 12), w.pidx.to_numpy(), [ref_of[g] for g in sorted(set(w.burstID.tolist()))]))
    # fixed12 chunks (01_build_subflows.fixed_subflows)
    pk = b.sort_values("abs_rts", kind="stable").reset_index(drop=True)
    for ci, s in enumerate(range(0, len(pk) - 12 + 1, 12)):
        rows.append(("fixed12", ci, pk.pidx.to_numpy()[s:s + 12], []))
    out = []
    for method, sidx, pk_idx, refs in rows:
        sp = split_of(pk_idx)
        inside = set(pk_idx.tolist())
        outside_refs = [r for r in refs if r >= 0 and r not in inside]
        out.append(dict(method=method, source_file=ext_path.name, subflow_index=sidx, packets=np.sort(pk_idx),
                        split=sp, anchor_in_subflow=anchor in inside, anchor_split=CTX["split"][anchor - 1],
                        n_iat_ref_outside=len(outside_refs),
                        iat_ref_splits=sorted({CTX["split"][r - 1] for r in outside_refs})))
    return ext_path.name, dict(rows=out, internal=len(internal), dir_ok=dir_ok, iat_ok=iat_ok)


def _init(split, ts2idx):
    global M
    M = load_module()
    CTX["split"], CTX["ts2idx"] = split, ts2idx


def main():
    X.OUT_DIR.mkdir(parents=True, exist_ok=True)
    tab = pd.read_parquet(X.STEP2_DERIVED / "subflows.parquet")
    counts, checks = [], []
    for dump in S.DUMPS:
        df = S.C.load_dump(dump)
        sp = S.SP.assign_split(df, dump)
        split = sp.split.astype(str).to_numpy()
        kept1 = np.load(S.K1.kept_idx_path(dump))
        ts2idx = dict(zip(df.ts_ns.to_numpy()[kept1 - 1].tolist(), kept1.tolist()))
        files = sorted(S.extracted_dir(dump).iterdir())
        with Pool(min(X.N_PROC, len(files)), initializer=_init, initargs=(split, ts2idx)) as pool:
            res = pool.map(per_flow, files, chunksize=1)
        flows = {n: r for n, r in res if r is not None}
        checks.append(dict(dump=dump, check="no flow address in INTERNAL_IPS (direction anchor = first packet)",
                           ok=all(r["internal"] == 0 for r in flows.values()), detail=f"flows {len(flows)}"))
        checks.append(dict(dump=dump, check="direction == (SrcIP == anchor SrcIP) for every packet",
                           ok=all(r["dir_ok"] for r in flows.values()), detail=""))
        checks.append(dict(dump=dump, check="re-computed same-direction IAT equals tokenizer IAT for every burst",
                           ok=all(r["iat_ok"] for r in flows.values()), detail=""))
        der = pd.DataFrame([x for r in flows.values() for x in r["rows"]])
        for method in S.METHODS:
            t = tab[(tab.dump == dump) & (tab.method == method)].sort_values("row")
            z = np.load(S.arrow_dir(dump, method) / "packet_idx.npz")
            flat, off = z["flat"], z["offsets"]
            dm = der[der.method == method]
            key = dict(zip(zip(dm.source_file, dm.subflow_index), dm.index))
            bad_pk = bad_sp = missing = 0
            for r, row in zip(t.row.to_numpy(), t.itertuples(index=False)):
                j = key.get((row.source_file, int(row.subflow_index)))
                if j is None:
                    missing += 1
                    continue
                bad_pk += int(not np.array_equal(np.sort(flat[off[r]:off[r + 1]]), dm.at[j, "packets"]))
                bad_sp += int(dm.at[j, "split"] != row.split)
            checks.append(dict(dump=dump, check=f"{method}: re-derived subflows equal step-2 rows (packets, split)",
                               ok=bool(missing == 0 and bad_pk == 0 and bad_sp == 0 and len(dm) == len(t)),
                               detail=f"rows {len(t):,}, re-derived {len(dm):,}, missing {missing}, packet mismatch {bad_pk}, split mismatch {bad_sp}"))
            m = dm.merge(t[["source_file", "subflow_index", "attack_type"]], on=["source_file", "subflow_index"], how="left")
            m["anchor_other_split"] = (~m.anchor_in_subflow) & (m.anchor_split != m.split)
            m["iat_ref_other_split"] = [any(s != sp_ for s in ss) for ss, sp_ in zip(m.iat_ref_splits, m.split)]
            m["any_other_split"] = m.anchor_other_split | m.iat_ref_other_split
            for (spl, cls), g in m.groupby(["split", "attack_type"]):
                rec = dict(dump=dump, method=method, split=spl, cls=cls, subflows=len(g),
                           anchor_outside_subflow=int((~g.anchor_in_subflow).sum()),
                           anchor_other_split=int(g.anchor_other_split.sum()),
                           iat_ref_outside_subflow=int((g.n_iat_ref_outside > 0).sum()),
                           iat_ref_other_split=int(g.iat_ref_other_split.sum()),
                           any_value_other_split=int(g.any_other_split.sum()))
                for a in ("excluded", "train", "val", "test"):
                    rec[f"anchor_split_{a}"] = int(((~g.anchor_in_subflow) & (g.anchor_split == a)).sum())
                    rec[f"iat_ref_split_{a}"] = int(sum(a in ss and a != sp_ for ss, sp_ in zip(g.iat_ref_splits, g.split)))
                counts.append(rec)
    pd.DataFrame(counts).to_csv(X.OUT_DIR / "01_preboundary_values.csv", index=False)
    c = pd.DataFrame(checks)
    c.to_csv(X.OUT_DIR / "01_preboundary_checks.csv", index=False)
    print(c.to_string())
    if not c.ok.all():
        raise SystemExit("check failed")


if __name__ == "__main__":
    main()
