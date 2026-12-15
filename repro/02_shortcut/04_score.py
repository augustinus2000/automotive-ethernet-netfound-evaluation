"""Scores, baselines, packet-count-matched AUROC, distributions, boundary exclusions, old-audit comparison.

Protocols
  new  : memory = Normal subflows of split "train" (dump1 + dump2); test = split "test" (pooled, dump1, dump2).
         Subflows crossing a split boundary ("boundary") and "val"/"excluded" are not used.
  old  : control that mimics the old audit split: memory = all Normal subflows of dump1, test = all subflows of dump2.
kNN    : mean cosine distance to the k nearest memory embeddings (L2-normalised). k = K_FIXED (10) fixed a priori;
         K_SENS are reported as sensitivity only. Mahalanobis: LedoitWolf fitted on the memory.
Higher score = more anomalous for every score.
"""
import json

import numpy as np
import pandas as pd
import torch
from sklearn.covariance import LedoitWolf
from sklearn.metrics import average_precision_score, roc_auc_score

import sc_common as S

META_ALL = ["n_packets", "n_bursts", "duration_s", "bytes_sum", "bytes_per_packet", "iat_mean", "iat_std", "iat_max", "fwd_burst_ratio"]
META_NOCOUNT = [c for c in META_ALL if c not in ("n_packets", "bytes_sum")]
DIST_COLS = ["n_packets", "n_bursts", "duration_s", "bytes_sum"]
OLD_REF = json.loads((S.HERE / "old_audit_reference.json").read_text())


def knn_scores(mem, q, ks):
    M = torch.nn.functional.normalize(torch.from_numpy(mem).cuda(), dim=1)
    out = {k: np.empty(len(q), np.float64) for k in ks}
    kmax = max(ks)
    for s in range(0, len(q), 4096):
        Q = torch.nn.functional.normalize(torch.from_numpy(q[s:s + 4096]).cuda(), dim=1)
        top = torch.topk(Q @ M.T, kmax, dim=1).values
        d = (1 - top).double().cpu().numpy()
        for k in ks:
            out[k][s:s + 4096] = d[:, :k].mean(1)
    return out


def euclid_knn(mem, q, k):
    M, Q = torch.from_numpy(mem).cuda(), torch.from_numpy(q).cuda()
    out = np.empty(len(q))
    for s in range(0, len(q), 4096):
        out[s:s + 4096] = torch.topk(torch.cdist(Q[s:s + 4096], M), k, largest=False).values.mean(1).cpu().numpy()
    return out


def maha(mem, q):
    lw = LedoitWolf().fit(mem)
    diff = q - lw.location_
    return np.einsum("ij,jk,ik->i", diff, lw.precision_, diff)


def standardize(mem, q):
    mu, sd = mem.mean(0), mem.std(0)
    sd[sd == 0] = 1.0
    return (mem - mu) / sd, (q - mu) / sd


def all_scores(tab, emb, mem_mask, test_mask):
    """Return {score_name: array over test rows}."""
    mem, te = tab[mem_mask], tab[test_mask]
    sc = {}
    for pooling in S.POOLINGS:
        E = emb[pooling]
        kn = knn_scores(E[mem_mask.to_numpy()], E[test_mask.to_numpy()], S.K_SENS)
        for k in S.K_SENS:
            sc[f"netFound_{pooling}_kNN_k{k}"] = kn[k]
        sc[f"netFound_{pooling}_Mahalanobis"] = maha(E[mem_mask.to_numpy()].astype(np.float64), E[test_mask.to_numpy()].astype(np.float64))
    for c, name in (("n_packets", "packet_count"), ("n_bursts", "burst_count"), ("duration_s", "duration"), ("bytes_sum", "bytes_sum")):
        sc[f"{name}_raw"] = te[c].to_numpy(float)
        sc[f"{name}_abs_dev_from_train_median"] = np.abs(te[c].to_numpy(float) - mem[c].median())
    freq = mem.dport.value_counts(normalize=True)
    sc["dport_novelty"] = 1.0 - te.dport.map(freq).fillna(0.0).to_numpy()
    for feats, nm in ((META_ALL, "metadata_all"), (META_NOCOUNT, "metadata_no_count")):
        a, b = standardize(mem[feats].to_numpy(float), te[feats].to_numpy(float))
        sc[f"{nm}_kNN_k{S.K_FIXED}"] = euclid_knn(a.astype(np.float32), b.astype(np.float32), S.K_FIXED)
        sc[f"{nm}_Mahalanobis"] = maha(a, b)
    return sc


def metrics(te, scores, protocol, method, subset):
    rows = []
    y_all = (te.label == "Abnormal").to_numpy()
    at = te.attack_type.to_numpy()
    for name, s in scores.items():
        for task, mk in (("overall", np.ones(len(te), bool)), ("C_D_vs_Normal", np.isin(at, ["Normal", "C_D"])),
                         ("C_R_vs_Normal", np.isin(at, ["Normal", "C_R"]))):
            y = y_all[mk]
            ok = 0 < y.sum() < len(y)
            rows.append(dict(protocol=protocol, method=method, test_set=subset, score=name, task=task, n=int(mk.sum()),
                             n_pos=int(y.sum()), auroc=roc_auc_score(y, s[mk]) if ok else np.nan,
                             auprc=average_precision_score(y, s[mk]) if ok else np.nan))
    return rows


def count_matched(te, scores, protocol, method, subset, names):
    rows = []
    at = te.attack_type.to_numpy()
    cnt = te.n_packets.to_numpy()
    for name in names:
        s = scores[name]
        for task, pos in (("overall", None), ("C_R_vs_Normal", "C_R"), ("C_D_vs_Normal", "C_D")):
            mk = np.ones(len(te), bool) if pos is None else np.isin(at, ["Normal", pos])
            y = (at != "Normal")[mk]
            per = []
            for c in np.unique(cnt[mk]):
                g = cnt[mk] == c
                n1, n0 = int(y[g].sum()), int((~y[g]).sum())
                if n1 and n0:
                    per.append((c, n0, n1, roc_auc_score(y[g], s[mk][g])))
            if not per:
                rows.append(dict(protocol=protocol, method=method, test_set=subset, score=name, task=task, counts_with_both=0))
                continue
            p = pd.DataFrame(per, columns=["count", "n0", "n1", "auroc"])
            pairs = p.n0 * p.n1
            st = p[(p.n0 >= 30) & (p.n1 >= 30)]
            rows.append(dict(protocol=protocol, method=method, test_set=subset, score=name, task=task, counts_with_both=len(p),
                             pos_covered=int(p.n1.sum()), pos_total=int(y.sum()), neg_covered=int(p.n0.sum()), neg_total=int((~y).sum()),
                             pair_weighted_auroc=float(np.average(p.auroc, weights=pairs)),
                             macro_auroc_counts_ge30=float(st.auroc.mean()) if len(st) else np.nan,
                             counts_ge30=",".join(map(str, st["count"].astype(int))),
                             unmatched_auroc=roc_auc_score(y, s[mk]) if 0 < y.sum() < len(y) else np.nan))
    return rows


def distributions(tab):
    rows = []
    for (method, split, cls), g in tab[tab.split.isin(["train", "test"])].groupby(["method", "split", "attack_type"]):
        for c in DIST_COLS:
            q1, med, q3 = g[c].quantile([.25, .5, .75])
            rows.append(dict(method=method, split=split, cls=cls, feature=c, subflows=len(g), median=med, q1=q1, q3=q3, iqr=q3 - q1))
    return pd.DataFrame(rows)


def boundary_report(tab):
    b = tab.assign(is_boundary=tab.split == "boundary")
    by_cls = b.groupby(["method", "dump", "attack_type"]).agg(subflows=("row", "size"), boundary=("is_boundary", "sum")).reset_index()
    by_cls["boundary_ratio"] = by_cls.boundary / by_cls.subflows
    fl = b.groupby(["method", "dump", "source_file", "dport"]).agg(
        subflows=("row", "size"), boundary=("is_boundary", "sum"), packets=("n_packets", "sum"),
        first_t=("first_t", "min"), last_t=("last_t", "max"), median_duration_s=("duration_s", "median")).reset_index()
    fl["flow_pkt_per_s"] = fl.packets / (fl.last_t - fl.first_t).clip(lower=1e-9)
    fl["boundary_ratio"] = fl.boundary / fl.subflows
    return by_cls, fl.sort_values(["method", "dump", "flow_pkt_per_s"])


def main():
    tab = pd.read_parquet(S.d("subflows.parquet"))
    met, cm, = [], []
    main_names = [f"netFound_masked_kNN_k{S.K_FIXED}", f"netFound_original_kNN_k{S.K_FIXED}", "netFound_masked_Mahalanobis",
                  "netFound_original_Mahalanobis", "packet_count_raw", "metadata_all_Mahalanobis", "metadata_no_count_Mahalanobis",
                  f"metadata_no_count_kNN_k{S.K_FIXED}", "burst_count_raw", "duration_raw"]
    for method in S.METHODS:
        t = tab[tab.method == method].copy()
        emb = {pl: np.concatenate([np.load(S.arrow_dir(dm, method) / f"emb_{pl}.npy") for dm in S.DUMPS]) for pl in S.POOLINGS}
        t = t.sort_values(["dump", "row"]).reset_index(drop=True)          # same order as the concatenated embeddings
        protocols = {
            "new": (t.split.eq("train") & t.label.eq("Normal"), t.split.eq("test")),
            "old": (t.dump.eq("dump1") & t.label.eq("Normal"), t.dump.eq("dump2")),
        }
        for proto, (mem_m, test_m) in protocols.items():
            sc = all_scores(t, emb, mem_m, test_m)
            te = t[test_m].reset_index(drop=True)
            subsets = {"pooled": np.ones(len(te), bool)} if proto == "old" else \
                {"pooled": np.ones(len(te), bool), "dump1": (te.dump == "dump1").to_numpy(), "dump2": (te.dump == "dump2").to_numpy()}
            for sub, mk in subsets.items():
                tsub = te[mk].reset_index(drop=True)
                ssub = {k: v[mk] for k, v in sc.items()}
                met += metrics(tsub, ssub, proto, method, sub)
                cm += count_matched(tsub, ssub, proto, method, sub,
                                    main_names + ([f"netFound_masked_kNN_k50", f"netFound_original_kNN_k50"] if proto == "old" else []))
            print(f"[score] {method} {proto}: memory {int(mem_m.sum()):,}, test {int(test_m.sum()):,}", flush=True)
    met, cm = pd.DataFrame(met), pd.DataFrame(cm)
    met.to_csv(S.OUT_DIR / "04_metrics.csv", index=False)
    cm.to_csv(S.OUT_DIR / "04_count_matched.csv", index=False)
    distributions(tab).to_csv(S.OUT_DIR / "04_distributions.csv", index=False)
    by_cls, fl = boundary_report(tab)
    by_cls.to_csv(S.OUT_DIR / "04_boundary_by_class.csv", index=False)
    fl.to_csv(S.OUT_DIR / "04_boundary_by_flow.csv", index=False)
    # comparison with the old audit numbers (old-split control, pktcap)
    rows = []
    for item, ref in OLD_REF["values"].items():
        m = met[(met.protocol == "old") & (met.method == "pktcap") & (met.test_set == "pooled") & (met.score == ref["score"]) & (met.task == ref["task"])]
        new = met[(met.protocol == "new") & (met.method == "pktcap") & (met.test_set == "pooled") & (met.score == ref["score"]) & (met.task == ref["task"])]
        rows.append(dict(item=item, old_audit=ref["value"], old_audit_source=ref["source"], this_pipeline_old_split=float(m.auroc.iloc[0]) if len(m) else np.nan,
                         this_pipeline_new_split=float(new.auroc.iloc[0]) if len(new) else np.nan, note=ref.get("note", "")))
    for item, ref in OLD_REF["count_matched"].items():
        m = cm[(cm.protocol == "old") & (cm.method == "pktcap") & (cm.score == ref["score"]) & (cm.task == ref["task"])]
        new = cm[(cm.protocol == "new") & (cm.method == "pktcap") & (cm.test_set == "pooled") & (cm.score == ref["score"]) & (cm.task == ref["task"])]
        col = ref["column"]
        rows.append(dict(item=item, old_audit=ref["value"], old_audit_source=ref["source"],
                         this_pipeline_old_split=float(m[col].iloc[0]) if len(m) else np.nan,
                         this_pipeline_new_split=float(new[col].iloc[0]) if len(new) else np.nan, note=ref.get("note", "")))
    pd.DataFrame(rows).to_csv(S.OUT_DIR / "04_old_audit_comparison.csv", index=False)
    print("[done] scores")


if __name__ == "__main__":
    main()
