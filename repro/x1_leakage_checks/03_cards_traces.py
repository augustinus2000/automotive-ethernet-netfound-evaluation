"""X1-3 (CarDS): do different traces hold the same capture? Are memory / val / test rows from disjoint traces?

Scopes: "P1+extra" = the 28 traces of C1/C2 (P1 train 10, val 2, test 10, eval_attack_extra 6; cc_common.traces()),
"all76" = every trace of both curated zips (C0 catalogue, splits.assign_split_cards).
1. file identity     : sha256 of each pcapng member, streamed from the zip (read-only).
2. time ranges       : per trace [min, max] of on-timeline ts_ns_raw (ts_imputed rows left out); overlapping pairs.
3. same frame + time : (h_frame, ts_ns_raw) keys (C0 parquet; h_frame = blake2b-8 of the frame bytes) found in more
                       than one trace; imputed (re-stamped DoIP) rows reported separately.
4. same bytes only   : distinct h_frame shared between traces (periodic messages can repeat by nature). For the most
                       similar pairs: share of shared frames whose first-occurrence time difference equals the most
                       common difference (a time-shifted copy would give a share near 1).
5. C2 rows           : role is constant per trace stem; memory rows (role train) come from P1 train traces only.
Outputs: results 03_trace_files.csv, 03_time_overlap.csv, 03_frame_time_dups.csv, 03_bytes_sharing_top.csv,
03_summary.csv, 03_c2_roles.csv.
"""
import hashlib
import zipfile
from multiprocessing import Pool

import numpy as np
import pandas as pd
import scipy.sparse as sp

import x1_common as X
import cards_common as CC
import splits as SPC
import cc_common as K


def sha_member(row):
    h = hashlib.sha256()
    with zipfile.ZipFile(CC.CARDS_DIR / row["zip"]) as z, z.open(row["member"]) as f:
        while b := f.read(1 << 24):
            h.update(b)
    return row["trace"], h.hexdigest()


def load(trace):
    p = pd.read_parquet(CC.packets_path(trace), columns=["h_frame", "ts_ns_raw", "ts_imputed"])
    on = p[~p.ts_imputed]
    return trace, p, int(on.ts_ns_raw.min()), int(on.ts_ns_raw.max())


def main():
    X.OUT_DIR.mkdir(parents=True, exist_ok=True)
    cat = SPC.assign_split_cards(CC.catalog())
    scope28 = set(K.traces().trace)
    cat["scope"] = np.where(cat.trace.isin(scope28), "P1+extra", "other")
    cat["role"] = np.where(cat.eval_attack_extra, "attack_extra", cat.p1_role.astype(str))
    with Pool(X.N_PROC) as pool:
        sha = dict(pool.map(sha_member, cat.to_dict("records"), chunksize=1))
        loaded = pool.map(load, cat.trace.tolist(), chunksize=1)
    cat["sha256"] = cat.trace.map(sha)
    # cross-check: the C0-extracted pcapng files (scope traces) must have the same sha256 as the zip members
    local = [t for t in cat.trace if CC.pcapng_path(t).exists()]
    with Pool(X.N_PROC) as pool:
        loc = dict(zip(local, pool.map(CC.sha256, [CC.pcapng_path(t) for t in local], chunksize=1)))
    cat["sha256_local_pcapng"] = cat.trace.map(loc)
    bad = [t for t in local if loc[t] != sha[t]]
    print(f"sha256 zip member vs extracted pcapng: {len(local)} compared, {len(bad)} differ")
    if bad or not set(scope28) <= set(local):
        raise SystemExit("sha256 cross-check failed")
    ti = {t: i for i, t in enumerate(cat.trace)}
    rng = {t: (a, b) for t, _, a, b in loaded}
    cat["n_obs"] = [len(p) for _, p, _, _ in loaded]
    cat["t_min_ns"], cat["t_max_ns"] = cat.trace.map(lambda t: rng[t][0]), cat.trace.map(lambda t: rng[t][1])
    cat[["trace", "scope", "role", "curated_split", "category", "file_size", "sha256", "sha256_local_pcapng", "n_obs", "t_min_ns", "t_max_ns"]] \
        .to_csv(X.OUT_DIR / "03_trace_files.csv", index=False)

    # 2. time overlap
    ov = []
    tr = cat.trace.tolist()
    for i in range(len(tr)):
        for j in range(i + 1, len(tr)):
            a0, a1 = rng[tr[i]]
            b0, b1 = rng[tr[j]]
            o = min(a1, b1) - max(a0, b0)
            if o >= 0:
                ov.append(dict(trace_a=tr[i], trace_b=tr[j], scope_a=cat.scope[i], scope_b=cat.scope[j],
                               role_a=cat.role[i], role_b=cat.role[j], overlap_s=o / 1e9))
    ov = pd.DataFrame(ov, columns=["trace_a", "trace_b", "scope_a", "scope_b", "role_a", "role_b", "overlap_s"])
    ov.to_csv(X.OUT_DIR / "03_time_overlap.csv", index=False)

    # 3. (h_frame, ts_ns_raw) in more than one trace
    parts = []
    for t, p, _, _ in loaded:
        q = p.drop_duplicates(["h_frame", "ts_ns_raw"])
        parts.append(pd.DataFrame({"h": q.h_frame.to_numpy(), "ts": q.ts_ns_raw.to_numpy(), "imp": q.ts_imputed.to_numpy(),
                                   "t": np.int16(ti[t])}))
    allk = pd.concat(parts, ignore_index=True)
    del parts
    dup = allk[allk.duplicated(["h", "ts"], keep=False)]
    drows = []
    for (imp,), g in dup.groupby(["imp"]):
        tr_in = sorted(set(g.t.tolist()))
        drows.append(dict(ts_imputed=bool(imp), keys=int(g[["h", "ts"]].drop_duplicates().shape[0]), rows=len(g),
                          traces=len(tr_in), traces_in_scope28=sum(cat.scope[i] == "P1+extra" for i in tr_in)))
    pd.DataFrame(drows, columns=["ts_imputed", "keys", "rows", "traces", "traces_in_scope28"]) \
        .to_csv(X.OUT_DIR / "03_frame_time_dups.csv", index=False)

    # 4. distinct-bytes sharing (sparse incidence frame x trace)
    u = allk[["h", "t"]].drop_duplicates()
    hid = pd.factorize(u.h)[0]
    inc = sp.csr_matrix((np.ones(len(u), np.int32), (hid, u.t.to_numpy())), shape=(hid.max() + 1, len(tr)))
    shared = (inc.T @ inc).toarray()
    nd = np.diag(shared).copy()
    pairs = []
    for i in range(len(tr)):
        for j in range(i + 1, len(tr)):
            pairs.append(dict(trace_a=tr[i], trace_b=tr[j], scope_a=cat.scope[i], scope_b=cat.scope[j],
                              role_a=cat.role[i], role_b=cat.role[j], distinct_a=int(nd[i]), distinct_b=int(nd[j]),
                              shared_distinct=int(shared[i, j]), share_of_smaller=shared[i, j] / max(min(nd[i], nd[j]), 1)))
    pr = pd.DataFrame(pairs).sort_values("share_of_smaller", ascending=False).reset_index(drop=True)
    first = {t: p.drop_duplicates("h_frame").set_index("h_frame").ts_ns_raw for t, p, _, _ in loaded}
    top = pr.head(20).copy()
    mode_share = []
    for r in top.itertuples():
        a, b = first[r.trace_a], first[r.trace_b]
        common = a.index.intersection(b.index)
        d = (b.loc[common].to_numpy() - a.loc[common].to_numpy())
        mode_share.append(float(pd.Series(d).value_counts().iloc[0] / len(d)) if len(d) else np.nan)
    top["same_offset_share"] = mode_share
    top.to_csv(X.OUT_DIR / "03_bytes_sharing_top.csv", index=False)

    summ = []
    for name, mask in (("P1+extra", lambda r: r.scope_a == "P1+extra" and r.scope_b == "P1+extra"), ("all76", lambda r: True)):
        prs = pr[np.array([mask(r) for r in pr.itertuples()], dtype=bool)]
        ovs = ov[np.array([mask(r) for r in ov.itertuples()], dtype=bool)]
        tr_s = cat[cat.scope == "P1+extra"] if name == "P1+extra" else cat
        cross_role = prs[prs.role_a != prs.role_b]
        summ.append(dict(scope=name, traces=len(tr_s), distinct_sha256=tr_s.sha256.nunique(), pairs=len(prs),
                         time_overlap_pairs=len(ovs), time_overlap_pairs_cross_role=int((ovs.role_a != ovs.role_b).sum()),
                         max_share_of_smaller=float(prs.share_of_smaller.max()),
                         pairs_share_ge_0_5=int((prs.share_of_smaller >= 0.5).sum()),
                         max_share_cross_role=float(cross_role.share_of_smaller.max()) if len(cross_role) else np.nan))
    for r in summ:
        r["frame_time_dup_keys_on_timeline"] = int(sum(d["keys"] for d in drows if not d["ts_imputed"]))
        r["frame_time_dup_keys_imputed"] = int(sum(d["keys"] for d in drows if d["ts_imputed"]))
    pd.DataFrame(summ).to_csv(X.OUT_DIR / "03_summary.csv", index=False)

    # 5. C2 rows: role per stem, memory rows from train traces
    roles = []
    t28 = K.traces().set_index("stem")
    for method in ("pktcap", "fixed12", "fixed1"):
        tab = pd.read_parquet(X.PROJECT_ROOT / f"data/derived/c2_cards_shortcut/V2/fix/subflows/{method}/table.parquet",
                              columns=["stem", "role", "label"])
        for stem, g in tab.groupby("stem"):
            roles.append(dict(method=method, stem=stem, trace=t28.trace[stem], rows=len(g), roles=",".join(sorted(set(g.role))),
                              trace_role=t28.role[stem], memory_rows=int(((g.role == "train") & ~g.label).sum())))
    rl = pd.DataFrame(roles)
    rl.to_csv(X.OUT_DIR / "03_c2_roles.csv", index=False)
    print(pd.DataFrame(summ).to_string(), pd.DataFrame(drows).to_string(), top.head(8).to_string(), sep="\n")
    print("C2 role check:", bool((rl.roles == rl.trace_role).all()),
          "memory rows outside train traces:", int(rl[rl.trace_role != "train"].memory_rows.sum()))


if __name__ == "__main__":
    main()
