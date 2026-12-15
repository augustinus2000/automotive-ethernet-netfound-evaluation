"""C2-5: scores and evaluation.

Memory = rows of the P1 train benign traces (all benign). Threshold = P1 val benign rows (C3 03_evaluate.threshold).
Higher score = more anomalous for every score.
  netFound_kNN_k<k>      mean cosine distance to the k nearest memory embeddings (masked pooling). k = 10 fixed a
                         priori; other k are sensitivity only. Identical memory vectors are kept once with their
                         multiplicity (exact; needed for fixed1).
  netFound_Mahalanobis   LedoitWolf on the memory embeddings (auxiliary).
  baselines (step 2)     packet / burst count, duration, bytes sum (raw and |x - train median|), dport novelty
                         (1 - train frequency), metadata_all / metadata_no_count kNN (k = 10, standardised) and
                         Mahalanobis.
  D_*  [평가 교란 진단]   D_unpaired, D_rxtx_delay_recent, D_iface_unseen, D_capture_day (subflow max; 03).
Evaluation sets (splits.eval_masks via 03): (a) eval_a_xspur: overall and per attack = all benign rows + that
attack's malicious rows; (b) eval_b_session: overall and per attack = rows of that attack's trace; extra
(eval_attack_extra, auxiliary): as (b). macro = mean over attacks (5 for (a)/(b), fixed before results).
Also: packet-count-matched AUROC (step 2 definition), thresholds at alpha (val benign), benign-only session
diagnostic (test benign rows: attack-trace benign vs benign-trace benign), V2_noimp sensitivity (rows containing an
imputed timestamp removed from memory, val and evaluation).
Outputs: results 05_metrics.csv, 05_count_matched.csv, 05_count_matched_detail.csv, 05_thresholds.csv,
05_benign_session.csv; derived <run>/scores/<method>.parquet.
"""
import importlib

import numpy as np
import pandas as pd
import torch
from sklearn.covariance import LedoitWolf
from sklearn.metrics import average_precision_score, roc_auc_score

import c2_common as S

E3 = importlib.import_module("03_evaluate")          # C3: threshold()
META_ALL = ["n_packets", "n_bursts", "duration_s", "bytes_sum", "bytes_per_packet", "iat_mean", "iat_std", "iat_max", "fwd_burst_ratio"]
META_NOCOUNT = [c for c in META_ALL if c not in ("n_packets", "bytes_sum")]
DIAG = ["D_unpaired", "D_rxtx_delay_recent", "D_iface_unseen", "D_capture_day"]
NF = f"netFound_kNN_k{S.K_FIXED}"
MAIN = [NF, "netFound_Mahalanobis", "packet_count_raw", "packet_count_abs_dev_from_train_median", "burst_count_raw",
        "burst_count_abs_dev_from_train_median", "duration_abs_dev_from_train_median", "bytes_sum_abs_dev_from_train_median",
        "dport_novelty", "metadata_all_Mahalanobis", "metadata_no_count_Mahalanobis", f"metadata_all_kNN_k{S.K_FIXED}",
        f"metadata_no_count_kNN_k{S.K_FIXED}"] + DIAG
CM_NAMES = [NF, "packet_count_raw", "burst_count_raw", "duration_raw", "dport_novelty", "metadata_no_count_Mahalanobis",
            "metadata_all_Mahalanobis", "D_unpaired", "D_rxtx_delay_recent"]
THR_NAMES = [NF, "packet_count_abs_dev_from_train_median", "burst_count_abs_dev_from_train_median", "dport_novelty",
             "metadata_all_Mahalanobis"]


def knn_weighted(M, cnt, Q, ks, metric):
    """Mean distance to the k nearest memory rows counted with multiplicity cnt. M, Q float32 (unique rows)."""
    kmax = min(max(ks), len(M))
    Mt = torch.from_numpy(M).cuda()
    if metric == "cos":
        Mt = torch.nn.functional.normalize(Mt, dim=1)
    C = torch.from_numpy(cnt.astype(np.float64)).cuda()
    out = {k: np.empty(len(Q)) for k in ks}
    step = int(max(256, min(8192, 2e9 // max(len(M), 1))))
    for s in range(0, len(Q), step):
        q = torch.from_numpy(Q[s:s + step]).cuda()
        if metric == "cos":
            q = torch.nn.functional.normalize(q, dim=1)
            v, i = torch.topk(q @ Mt.T, kmax, dim=1)
            dist = (1 - v).double()
        else:
            v, i = torch.topk(torch.cdist(q, Mt), kmax, dim=1, largest=False)
            dist = v.double()
        c = C[i]
        cum = torch.cumsum(c, 1)
        for k in ks:
            take = torch.clamp(k - (cum - c), min=0).minimum(c)
            out[k][s:s + step] = ((dist * take).sum(1) / take.sum(1)).cpu().numpy()
    return out


def dedup(X):
    u, inv, cnt = np.unique(X, axis=0, return_inverse=True, return_counts=True)
    return u, inv.reshape(-1), cnt


def maha(mem_u, mem_cnt, q):
    lw = LedoitWolf().fit(np.repeat(mem_u, mem_cnt, axis=0).astype(np.float64))
    out = np.empty(len(q))
    for s in range(0, len(q), 100_000):
        d = q[s:s + 100_000].astype(np.float64) - lw.location_
        out[s:s + 100_000] = np.einsum("ij,jk,ik->i", d, lw.precision_, d)
    return out


def load_emb(view, run, method, tab):
    ed = S.emb_dir(view, run, method)
    stems = list(dict.fromkeys(tab.stem))
    if method == "fixed1":
        U = np.load(ed / "unique.npy")
        uid = np.concatenate([np.load(ed / f"{s}_uid.npy") for s in stems])
        return U, uid
    E = np.concatenate([np.load(ed / f"{s}.npy") for s in stems])
    return E, np.arange(len(E))


def all_scores(t, U, uid, mem, q, ks=S.K_SENS, full=True):
    """Scores for rows q (bool mask) with memory rows mem (bool mask)."""
    sc = {}
    mu, mcnt = np.unique(uid[mem], return_counts=True)
    qu, qinv = np.unique(uid[q], return_inverse=True)
    kn = knn_weighted(U[mu], mcnt, U[qu], ks, "cos")
    for k in ks:
        sc[f"netFound_kNN_k{k}"] = kn[k][qinv]
    if full:
        sc["netFound_Mahalanobis"] = maha(U[mu], mcnt, U[qu])[qinv]
    tm, tq = t[mem], t[q]
    for c, name in (("n_packets", "packet_count"), ("n_bursts", "burst_count"), ("duration_s", "duration"), ("bytes_sum", "bytes_sum")):
        x = tq[c].to_numpy(float)
        sc[f"{name}_raw"] = x
        sc[f"{name}_abs_dev_from_train_median"] = np.abs(x - tm[c].median())
    freq = tm.dport.value_counts(normalize=True)
    sc["dport_novelty"] = 1.0 - tq.dport.map(freq).fillna(0.0).to_numpy()
    if full:
        for feats, nm in ((META_ALL, "metadata_all"), (META_NOCOUNT, "metadata_no_count")):
            a, b = tm[feats].to_numpy(float), tq[feats].to_numpy(float)
            mu_, sd = a.mean(0), a.std(0)
            sd[sd == 0] = 1.0
            a, b = ((a - mu_) / sd).astype(np.float32), ((b - mu_) / sd).astype(np.float32)
            au, _, acnt = dedup(a)
            bu, binv, _ = dedup(b)
            sc[f"{nm}_kNN_k{S.K_FIXED}"] = knn_weighted(au, acnt, bu, (S.K_FIXED,), "l2")[S.K_FIXED][binv]
            sc[f"{nm}_Mahalanobis"] = maha(au.astype(np.float64), acnt, bu)[binv]
    for c in DIAG:
        sc[c] = tq[c].to_numpy(float)
    return sc


def tasks(te):
    lab, att = te.label.to_numpy(), te.attack.to_numpy()
    for es, flag in (("a", "eval_a_xspur"), ("b", "eval_b_session"), ("extra", "eval_attack_extra")):
        m = te[flag].to_numpy()
        if not m.any():
            continue
        yield es, "overall", m
        for a in S.ATTACKS:
            mk = m & (~lab | (att == a)) if es == "a" else m & (att == a)
            if lab[mk].any() and (~lab[mk]).any():
                yield es, a, mk


def metrics(te, sc, view, run, method):
    rows = []
    lab = te.label.to_numpy()
    for es, task, mk in tasks(te):
        y = lab[mk]
        for name, s in sc.items():
            rows.append(dict(view=view, run=run, method=method, eval_set=es, task=task, score=name, n=int(mk.sum()),
                             n_pos=int(y.sum()), auroc=roc_auc_score(y, s[mk]), auprc=average_precision_score(y, s[mk])))
    return rows


def count_matched(te, sc, view, run, method):
    rows, detail = [], []
    lab, cnt = te.label.to_numpy(), te.n_packets.to_numpy()
    for es, task, mk in tasks(te):
        if es == "extra":
            continue
        y, c = lab[mk], cnt[mk]
        for name in [n for n in CM_NAMES if n in sc]:
            s = sc[name][mk]
            per = []
            for v in np.unique(c):
                g = c == v
                n1, n0 = int(y[g].sum()), int((~y[g]).sum())
                if n1 and n0:
                    au = roc_auc_score(y[g], s[g])
                    per.append((v, n0, n1, au))
                    detail.append(dict(view=view, run=run, method=method, eval_set=es, task=task, score=name, count=int(v),
                                       n_neg=n0, n_pos=n1, auroc=au))
            base = dict(view=view, run=run, method=method, eval_set=es, task=task, score=name, pos_total=int(y.sum()),
                        neg_total=int((~y).sum()), unmatched_auroc=roc_auc_score(y, s))
            if not per:
                rows.append(dict(base, counts_with_both=0, pos_covered=0, neg_covered=0))
                continue
            p = pd.DataFrame(per, columns=["count", "n0", "n1", "auroc"])
            st = p[(p.n0 >= 30) & (p.n1 >= 30)]
            rows.append(dict(base, counts_with_both=len(p), pos_covered=int(p.n1.sum()), neg_covered=int(p.n0.sum()),
                             pair_weighted_auroc=float(np.average(p.auroc, weights=p.n0 * p.n1)),
                             macro_auroc_counts_ge30=float(st.auroc.mean()) if len(st) else np.nan,
                             counts_ge30=",".join(map(str, st["count"].astype(int)))))
    return rows, detail


def thresholds(t, sc, val_mask_q, te_mask_q, view, run, method):
    rows = []
    tq = t
    for name in THR_NAMES:
        s = sc[name]
        v = s[val_mask_q]
        for alpha in S.ALPHAS:
            thr = E3.threshold(v, alpha)
            te = tq[te_mask_q]
            st = s[te_mask_q]
            r = dict(view=view, run=run, method=method, score=name, alpha=alpha, threshold=float(thr),
                     val_fpr=float((v > thr).mean()))
            for es, flag in (("a", "eval_a_xspur"), ("b", "eval_b_session"), ("extra", "eval_attack_extra")):
                m = te[flag].to_numpy() & ~te.label.to_numpy()
                r[f"fpr_{es}_benign"] = float((st[m] > thr).mean()) if m.any() else np.nan
            for a in S.ATTACKS:
                m = te.eval_a_xspur.to_numpy() & te.label.to_numpy() & (te.attack.to_numpy() == a)
                r[f"fnr_{a}"] = float((st[m] <= thr).mean()) if m.any() else np.nan
            rows.append(r)
    return rows


def benign_session(te, sc, view, run, method):
    m = te.eval_a_xspur.to_numpy() & ~te.label.to_numpy()
    y = te.eval_b_session.to_numpy()[m]
    return [dict(view=view, run=run, method=method, score=k, n=int(m.sum()), n_attack_trace_benign=int(y.sum()),
                 auroc=roc_auc_score(y, s[m])) for k, s in sc.items() if k in MAIN]


def main():
    met, cm, cmd, thr, bs = [], [], [], [], []
    for view, run in S.RUNS:
        for method in S.METHODS[(view, run)]:
            t = pd.read_parquet(S.rdir(view, run, "subflows", method, "table.parquet"))
            U, uid = load_emb(view, run, method, t)
            assert len(uid) == len(t)
            aux = run == "orig"
            variants = [("", np.ones(len(t), bool))]
            if (view, run) == ("V2", "fix"):
                variants.append(("_noimp", ~t.has_imputed.to_numpy()))
            for suffix, keep in variants:
                mem = keep & t.role.eq("train").to_numpy()
                q = keep & ~t.role.eq("train").to_numpy()
                full = suffix == "" and not aux
                sc = all_scores(t, U, uid, mem, q, ks=S.K_SENS if full else (S.K_FIXED,), full=full)
                tq = t[q].reset_index(drop=True)
                vname = view + suffix
                met += metrics(tq, sc, vname, run, method)
                if method == "pktcap":
                    a, b = count_matched(tq, sc, vname, run, method)
                    cm += a
                    cmd += b
                if suffix == "" and not aux:
                    val = tq.role.eq("val").to_numpy()
                    thr += thresholds(tq, sc, val, ~val, vname, run, method)
                    bs += benign_session(tq, sc, vname, run, method)
                    out = tq[["stem", "row", "label", "attack", "role", "eval_a_xspur", "eval_b_session", "eval_attack_extra"]].copy()
                    for k in MAIN:
                        if k in sc:
                            out[k] = sc[k]
                    S.rdir(view, run, "scores").mkdir(parents=True, exist_ok=True)
                    out.to_parquet(S.rdir(view, run, "scores", f"{method}.parquet"), index=False)
                print(f"[score] {vname}/{run}/{method}: memory {int(mem.sum()):,}, scored {int(q.sum()):,}", flush=True)
    pd.DataFrame(met).to_csv(S.OUT_DIR / "05_metrics.csv", index=False)
    pd.DataFrame(cm).to_csv(S.OUT_DIR / "05_count_matched.csv", index=False)
    pd.DataFrame(cmd).to_csv(S.OUT_DIR / "05_count_matched_detail.csv", index=False)
    pd.DataFrame(thr).to_csv(S.OUT_DIR / "05_thresholds.csv", index=False)
    pd.DataFrame(bs).to_csv(S.OUT_DIR / "05_benign_session.csv", index=False)
    print("[done] scores")


if __name__ == "__main__":
    main()
