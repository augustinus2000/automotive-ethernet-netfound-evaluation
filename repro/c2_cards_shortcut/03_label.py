"""C2-3: subflow table (features, labels, evaluation sets, diagnostic columns), coverage and distributions.

Per row (run, method, stem, row):
  features from the arrow row (as step 2): n_packets, n_bursts, duration_s, bytes_sum, bytes_per_packet, iat_* over
  bursts 2.. (us), fwd_burst_ratio; dport = destination port of the first packet of the row's flow (C0 parquet;
  -1 if not TCP/UDP). netFound does not see ports or addresses; dport is a baseline input only.
  labels from C0 `malicious` of the row's packets: malicious if >= 1; attack type = the trace's attack.
  role / evaluation sets: splits.assign_split_cards via C1 traces() and splits.eval_masks (trace level).
  diagnostic columns (CARDS_DATASET 10: excluded from detection features; used only for the confound diagnostic and
  the indirect-path report): D_unpaired, D_rxtx_delay_recent (C3 04_diagnostics.recent_delay on the view's rows),
  D_iface_unseen (interface not seen in train rows of the view), D_capture_day (days since 2025-01-01), each the
  maximum over the row's packets; frac_rx_time (packets with Rx timestamps), has_imputed (ts_imputed packet).
Outputs: <run>/subflows/<method>/table.parquet; results 03_coverage.csv, 03_count_distribution.csv,
03_indirect_paths.csv, 03_replacertp_flow.csv, 03_label_checks.csv.
"""
import importlib
import sys
from multiprocessing import Pool

import numpy as np
import pandas as pd
import pyarrow as pa

import c2_common as S

D4 = importlib.import_module("04_diagnostics")          # C3: recent_delay()
PK_COLS = ["malicious", "dport", "direction", "paired", "rxtx_delay_ns", "iface", "link", "ts_ns", "ts_imputed", "v1", "v2"]


def capture_days():
    t = pd.read_csv(S.CC.OUT_DIR / "03_traces.csv", usecols=["trace", "capture_date"]).set_index("trace").capture_date
    return (pd.to_datetime(t) - pd.Timestamp("2025-01-01")).dt.days


def packet_frame(trace, view):
    pk = S.K.load_packets(trace, PK_COLS)
    vm = pk[view.lower()].to_numpy()
    rows = np.flatnonzero(vm)
    sub = pk.iloc[rows]
    order = np.argsort(sub.ts_ns.to_numpy(), kind="stable")
    sc = pd.DataFrame({"trace_i": 0, "t": (sub.ts_ns.to_numpy()[order] - sub.ts_ns.min()) / 1e9,
                       "bk_rxtx_delay_ns": sub.rxtx_delay_ns.to_numpy()[order], "bk_paired": sub.paired.to_numpy()[order],
                       "bk_link": sub.link.to_numpy()[order]})
    delay = np.zeros(len(pk))
    delay[rows[order]] = D4.recent_delay(sc)
    pk["delay_recent"] = delay
    return pk


def arrow_features(t):
    def flat(col):
        a = t[col].combine_chunks()
        return a.values.to_numpy(zero_copy_only=False), a.offsets.to_numpy()
    cnt, off = flat("counts")
    byt, _ = flat("bytes")
    iat, _ = flat("iats")
    drn, _ = flat("directions")
    L = np.diff(off)
    rid = np.repeat(np.arange(len(L)), L)
    n_packets = np.bincount(rid, cnt.astype(np.int64), len(L)).astype(np.int64)
    bytes_sum = np.bincount(rid, byt.astype(np.float64), len(L))
    notfirst = np.ones(len(rid), bool)
    notfirst[off[:-1][L > 0]] = False
    iv = iat.astype(np.float64)
    m = np.bincount(rid[notfirst], minlength=len(L))
    s1 = np.bincount(rid[notfirst], iv[notfirst], len(L))
    mean = np.where(m > 0, s1 / np.maximum(m, 1), 0.0)
    s2 = np.bincount(rid[notfirst], (iv[notfirst] - mean[rid[notfirst]]) ** 2, len(L))     # two-pass variance
    std = np.where(m > 0, np.sqrt(s2 / np.maximum(m, 1)), 0.0)
    mx = np.zeros(len(L))
    if notfirst.any():
        mx_all = pd.Series(iv[notfirst]).groupby(rid[notfirst]).max()
        mx[mx_all.index.to_numpy()] = mx_all.to_numpy()
    fwd = np.bincount(rid, drn.astype(np.float64), len(L)) / np.maximum(L, 1)
    st, en = t["start_time"].to_numpy().astype(np.int64), t["end_time"].to_numpy().astype(np.int64)
    return pd.DataFrame(dict(n_packets=n_packets, n_bursts=L, duration_s=(en - st) / 1e9, bytes_sum=bytes_sum,
                             bytes_per_packet=bytes_sum / np.maximum(n_packets, 1), iat_mean=mean, iat_std=std, iat_max=mx,
                             fwd_burst_ratio=fwd, all_same_dir=(fwd == 0) | (fwd == 1)))


def stem_table(args):
    view, run, stem, trow, iface_train, cday = args
    pk = packet_frame(trow["trace"], view)
    masks = S.SP.eval_masks(pk, trow)
    mal = pk.malicious.to_numpy()
    fl = pd.read_parquet(S.rdir(view, run, "map", f"{stem}_flows.parquet"))
    dp = pk.dport.to_numpy()
    fl["dport"] = [int(dp[o]) if o >= 0 and not pd.isna(dp[o]) else -1 for o in fl.first_obs]
    dport_of = dict(zip(fl.extracted, fl.dport))
    pv = {"D_unpaired": (~pk.paired.to_numpy()).astype(float), "D_rxtx_delay_recent": pk.delay_recent.to_numpy(),
          "D_iface_unseen": (~pk.iface.isin(iface_train)).to_numpy().astype(float),
          "is_rx": (pk.direction.astype(str) == "Rx").to_numpy().astype(float), "imp": pk.ts_imputed.to_numpy().astype(float)}
    out = []
    for method in S.METHODS[(view, run)]:
        with pa.OSFile(str(S.arrow_path(view, run, method, stem)), "rb") as f:
            t = pa.ipc.open_stream(f).read_all().drop(["burst_tokens"])
        z = np.load(S.pmap_path(view, run, method, stem))
        flat, off = z["flat"], z["offsets"]
        tab = arrow_features(t)
        n = len(tab)
        tab.insert(0, "row", np.arange(n))
        tab.insert(0, "stem", stem)
        tab.insert(0, "method", method)
        tab["source_file"] = t["source_file"].to_numpy(zero_copy_only=False)
        tab["subflow_index"] = t["subflow_index"].to_numpy()
        if n:
            seg = off[:-1]
            tab["n_packets_mapped"] = np.diff(off)
            tab["n_mal"] = np.add.reduceat(mal[flat].astype(np.int64), seg)
            for k in ("D_unpaired", "D_rxtx_delay_recent", "D_iface_unseen", "imp"):
                tab[k] = np.maximum.reduceat(pv[k][flat], seg)
            tab["frac_rx_time"] = np.add.reduceat(pv["is_rx"][flat], seg) / np.diff(off)
            for k in ("eval_a_xspur", "eval_b_session", "eval_attack_extra"):
                tab[k] = np.maximum.reduceat(masks[k][flat].astype(np.int8), seg).astype(bool)
        else:
            for k in ("n_packets_mapped", "n_mal", "D_unpaired", "D_rxtx_delay_recent", "D_iface_unseen", "imp", "frac_rx_time",
                      "eval_a_xspur", "eval_b_session", "eval_attack_extra"):
                tab[k] = pd.Series(dtype=float)
        tab = tab.rename(columns={"imp": "has_imputed"})
        tab["has_imputed"] = tab["has_imputed"].astype(bool)
        tab["D_capture_day"] = float(cday)
        tab["dport"] = tab.source_file.map(dport_of).astype(int)
        tab["label"] = tab.n_mal > 0
        tab["mal_ratio"] = tab.n_mal / tab.n_packets_mapped.clip(lower=1)
        tab["role"] = trow["role"]
        tab["attack"] = trow["attack"]
        out.append(tab)
    # coverage per stage (packets of the view)
    vm = pk[view.lower()].to_numpy()
    zr = np.load(S.rdir(view, run, "map", f"{stem}_rec.npz"))
    cov = []
    stages = {"0 input (view)": np.flatnonzero(vm), "2 split (flow files)": zr["mem"], "3 extract": zr["rec"]}
    for method in S.METHODS[(view, run)]:
        stages[f"subflows/{method}"] = np.load(S.pmap_path(view, run, method, stem))["flat"]
    for stage, idx in stages.items():
        cov.append(dict(view=view, run=run, stem=stem, stage=stage, benign=int((~mal[idx]).sum()), malicious=int(mal[idx].sum())))
    return view, run, stem, out, cov


def group_of(t):
    """Distribution / coverage groups."""
    g = np.where(t.role.eq("train"), "train benign",
        np.where(t.role.eq("val"), "val benign",
        np.where(t.role.eq("test") & t.attack.eq(""), "test benign (benign traces)",
        np.where(t.role.eq("test") & ~t.label, "test benign in " + t.attack + " trace",
        np.where(t.role.eq("test"), "test malicious " + t.attack,
        np.where(~t.label, "extra benign in " + t.attack + " trace", "extra malicious " + t.attack))))))
    return g


def main():
    tr = S.traces()
    cday = capture_days()
    jobs = []
    for view, run in S.RUNS:
        # interfaces seen in the train rows of the view
        seen = set()
        for r in tr[tr.role == "train"].itertuples():
            pk = S.K.load_packets(r.trace, ["iface", view.lower()])
            seen |= set(pk.iface[pk[view.lower()]])
        for _, r in tr.iterrows():
            jobs.append((view, run, r.stem, r.to_dict(), seen, cday[r.trace]))
    acc, cov = {}, []
    with Pool(min(S.NPROC, 16)) as p:
        for view, run, stem, out, c in p.imap_unordered(stem_table, jobs):
            for t in out:
                acc.setdefault((view, run, t.method.iloc[0] if len(t) else None), []).append(t)
            cov += c
            print("[label]", view, run, stem, flush=True)
    checks, dist, ind = [], [], []
    for view, run in S.RUNS:
        for method in S.METHODS[(view, run)]:
            parts = [t for (v, r, m), ts in acc.items() if (v, r, m) == (view, run, method) for t in ts]
            t = pd.concat(parts, ignore_index=True).sort_values(["stem", "row"]).reset_index(drop=True)
            t.insert(0, "run", run)
            t.insert(0, "view", view)
            t["group"] = group_of(t)
            t.to_parquet(S.rdir(view, run, "subflows", method, "table.parquet"), index=False)
            checks.append(dict(view=view, run=run, method=method, check="n_packets (arrow counts) == mapped packets",
                               ok=bool((t.n_packets == t.n_packets_mapped).all()), detail=f"rows {len(t):,}"))
            checks.append(dict(view=view, run=run, method=method, check="every row lies in exactly one role (trace-level split)",
                               ok=bool(t.role.isin(["train", "val", "test", "attack_extra"]).all()), detail=""))
            for g, x in t.groupby("group"):
                q = x.n_packets.quantile([.25, .5, .75])
                dist.append(dict(view=view, run=run, method=method, group=g, subflows=len(x),
                                 frac_1pkt=float((x.n_packets == 1).mean()), frac_2pkt=float((x.n_packets == 2).mean()),
                                 frac_le12=float((x.n_packets <= 12).mean()), median=float(q[.5]), q1=float(q[.25]), q3=float(q[.75]),
                                 mean=float(x.n_packets.mean()), median_bursts=float(x.n_bursts.median())))
                ind.append(dict(view=view, run=run, method=method, group=g, subflows=len(x),
                                frac_rows_with_rx_time=float((x.frac_rx_time > 0).mean()), mean_frac_rx_time=float(x.frac_rx_time.mean()),
                                rows_with_imputed=int(x.has_imputed.sum()), frac_all_same_direction=float(x.all_same_dir.mean()),
                                frac_unpaired_any=float((x.D_unpaired > 0).mean())))
    pd.DataFrame(cov).sort_values(["view", "run", "stem", "stage"]).to_csv(S.OUT_DIR / "03_coverage.csv", index=False)
    pd.DataFrame(dist).to_csv(S.OUT_DIR / "03_count_distribution.csv", index=False)
    pd.DataFrame(ind).to_csv(S.OUT_DIR / "03_indirect_paths.csv", index=False)
    # ReplaceRTP: composition of the connection flow holding most malicious packets (test trace), per view
    rtp = tr[(tr.role == "test") & (tr.attack == "ReplaceRTP")].iloc[0]
    rows = []
    for view in ("V2", "V1"):
        pk = S.K.load_packets(rtp.trace, ["iface", "direction", "paired", "malicious"])
        z = dict(np.load(S.rdir(view, "fix", "map", f"{rtp.stem}_rec.npz")))
        best = max(range(len(z["mem_off"]) - 1), key=lambda i: pk.malicious.to_numpy()[z["mem"][z["mem_off"][i]:z["mem_off"][i + 1]]].sum())
        idx = z["mem"][z["mem_off"][best]:z["mem_off"][best + 1]]
        g = pk.iloc[idx].assign(direction=lambda x: x.direction.astype(str)).groupby(
            ["iface", "direction", "paired", "malicious"]).size().reset_index(name="packets")
        g.insert(0, "flow_packets", len(idx))
        g.insert(0, "view", view)
        rows.append(g)
    pd.concat(rows).to_csv(S.OUT_DIR / "03_replacertp_flow.csv", index=False)
    ch = pd.DataFrame(checks)
    ch.to_csv(S.OUT_DIR / "03_label_checks.csv", index=False)
    print(ch.to_string())
    if not ch.ok.all():
        sys.exit("label checks failed")


if __name__ == "__main__":
    main()
