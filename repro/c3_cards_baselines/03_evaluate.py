"""C3-3: evaluate rules on the C0 evaluation sets at three units:
  packet
  xspur_flow_upto10pkt_window    X-SPUR section III-A: windows of at most 10 consecutive packets of a flow, stride 1
                                 (a flow shorter than 10 rows gives one window of its length)
  xspur_flow_10pkt_window_exact  previous definition, exactly 10 rows (flows with < 10 rows give no window)

Window score = max of the packet scores inside; a window is malicious if it holds >= 1 malicious packet. Windows stay
inside one trace and one flow key (src/dst MAC, src/dst IP, ports) in time order.
Threshold per score: on P1 val benign units only, the smallest t with val FPR(score > t) <= alpha.
Combined rules (same as TOW-IDS step 3):
  union_each_alpha : alarm if any rule exceeds its own alpha threshold
  union_calibrated : U = -log10(min_r p_r), p_r = (#val-benign units with score_r >= x + 1) / (N + 1)
  (R1-R10 only; EXTRA_SCORES such as R9orig are evaluated alone)
AUROC tasks (positives = malicious units, negatives = benign units):
  a_overall / a_<type>  eval_a_xspur: test benign traces + test attack traces (a_<type>: malicious units of that
                        attack's trace vs all benign units of the set)
  b_pooled / b_<type>   eval_b_session: test attack traces only (b_<type>: inside that attack's trace)
  extra_pooled / extra_<type>  eval_attack_extra (curated train attack traces), same-trace benign as negatives
Outputs: results/c3_cards_baselines/03_metrics.csv, 03_thresholds.csv, 03_other_fp_by_trace.csv, 03_unit_coverage.csv
"""
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

import c3_common as S

RULES = list(S.RULES)
EXTRA = list(S.EXTRA_SCORES)            # evaluated, not in the unions
ALL = RULES + EXTRA


def threshold(val, alpha):
    v = np.sort(val)[::-1]
    k = int(np.floor(alpha * len(v)))
    return v[k] if k < len(v) else -np.inf          # alarm if score > threshold


def exceed_p(val, x):
    v = np.sort(val)
    return (len(v) - np.searchsorted(v, x, side="left") + 1) / (len(v) + 1)


def packet_unit(sc):
    return sc[ALL].to_numpy(float), sc.bk_malicious.to_numpy(), sc.trace_i.to_numpy(), np.ones(len(sc), bool)


def window_rows(trace_i, flow_code, exact=False):
    """Windows of at most 10 consecutive rows (X-SPUR section III-A, w = 10), stride 1, inside each (trace, flow key)
    in time order (rows are time-ordered per trace). A flow with n >= 10 rows gives the n - 9 windows of 10 rows; a flow
    with n < 10 rows gives one window of its n rows. exact=True: previous definition, exactly 10 rows (short flows give
    no window). Returns (n_win, 10) row indices (a short window repeats its first row; max / any are unaffected) and the
    trace index of each window."""
    W = S.XSPUR_WIN
    order = np.lexsort((np.arange(len(trace_i)), flow_code, trace_i))
    tr = trace_i[order]
    fl = flow_code[order]
    pos = np.arange(len(order))
    new = np.r_[True, (tr[1:] != tr[:-1]) | (fl[1:] != fl[:-1])]
    last = np.r_[new[1:], True]
    start = np.maximum.accumulate(np.where(new, pos, 0))
    full = (pos - start) >= W - 1                               # a 10-row window ends here
    short = last & ((pos - start) < W - 1)                      # the whole short flow ends here
    ends = np.where(full if exact else full | short)[0]
    idx = np.maximum(ends[:, None] - np.arange(W - 1, -1, -1)[None, :], start[ends][:, None])
    return order[idx], tr[ends]


def xspur_windows(sc, exact=False):
    rows, ti = window_rows(sc.trace_i.to_numpy(), sc.flow_code.to_numpy(), exact)
    X = np.column_stack([sc[r].to_numpy(float)[rows].max(1) for r in ALL])
    lab = sc.bk_malicious.to_numpy()[rows].any(1)
    cover = np.zeros(len(sc), bool)
    cover[np.unique(rows)] = True
    return X, lab, ti, cover


def evaluate(view, unit, X, lab, ti, cat):
    flags = {c: cat[c].to_numpy()[ti] for c in ("eval_a_xspur", "eval_b_session", "eval_other_fp", "eval_attack_extra")}
    typ = cat.attack_type.to_numpy()[ti]
    role = cat.p1_role.astype(str).to_numpy()[ti]
    val = (role == "val") & ~lab
    p = np.column_stack([exceed_p(X[val, j], X[:, j]) for j in range(len(RULES))])
    scores = {r: X[:, j] for j, r in enumerate(ALL)}
    scores["union_calibrated"] = -np.log10(p.min(1))
    A, B, O, E = flags["eval_a_xspur"], flags["eval_b_session"], flags["eval_other_fp"], flags["eval_attack_extra"]
    tasks = [("a", "overall", A)] + [("a", t, A & (~lab | (typ == t))) for t in S.ATTACK_TYPES]
    tasks += [("b", "pooled", B)] + [("b", t, B & (typ == t)) for t in S.ATTACK_TYPES]
    tasks += [("extra", "pooled", E)] + [("extra", t, E & (typ == t)) for t in S.ATTACK_TYPES]
    mets = []
    for name, s in scores.items():
        for es, task, m in tasks:
            y = lab[m]
            ok = 0 < y.sum() < len(y)
            mets.append(dict(view=view, unit=unit, score=name, eval_set=es, task=task, n_pos=int(y.sum()), n_neg=int((~y).sum()),
                             auroc=roc_auc_score(y, s[m]) if ok else np.nan,
                             auprc=average_precision_score(y, s[m]) if ok else np.nan))
    thr, ofp = [], []
    for alpha in S.ALPHAS:
        fl = {}
        for name, s in scores.items():
            t = threshold(s[val], alpha)
            fl[name] = (s > t, t)
        fl["union_each_alpha"] = (np.column_stack([fl[r][0] for r in RULES]).any(1), np.nan)
        for name, (f, t) in fl.items():
            s_ = scores.get(name)
            row = dict(view=view, unit=unit, alpha=alpha, score=name, threshold=t, val_benign_units=int(val.sum()),
                       val_rate_above_min=float((s_[val] > s_.min()).mean()) if s_ is not None else np.nan,
                       val_fpr=float(f[val].mean()), a_fpr=float(f[A & ~lab].mean()), b_fpr=float(f[B & ~lab].mean()),
                       test_benign_trace_fpr=float(f[A & ~B].mean()), other_fp_fpr=float(f[O].mean()),
                       a_fnr=float(1 - f[A & lab].mean()))
            for ty in S.ATTACK_TYPES:
                pos = A & lab & (typ == ty)
                row[f"{ty}_fnr"] = float(1 - f[pos].mean()) if pos.any() else np.nan
                pe = E & lab & (typ == ty)
                row[f"extra_{ty}_fnr"] = float(1 - f[pe].mean()) if pe.any() else np.nan
            thr.append(row)
            for i in np.where(cat.eval_other_fp.to_numpy())[0]:
                m = ti == i
                ofp.append(dict(view=view, unit=unit, alpha=alpha, score=name, trace=cat.trace[i], units=int(m.sum()),
                                fpr=float(f[m].mean())))
    return mets, thr, ofp


def main():
    cat = S.catalog()
    mets, thr, ofp, cov = [], [], [], []
    for view in S.VIEWS:
        sc = pd.read_parquet(S.scores_path(view), columns=["trace_i", "flow_code", "bk_malicious"] + ALL)
        for unit, fn in (("packet", packet_unit), ("xspur_flow_upto10pkt_window", xspur_windows),
                         ("xspur_flow_10pkt_window_exact", lambda d: xspur_windows(d, exact=True))):
            X, lab, ti, cover = fn(sc)
            m, t, o = evaluate(view, unit, X, lab, ti, cat)
            mets += m; thr += t; ofp += o
            mal = sc.bk_malicious.to_numpy()
            typ = cat.attack_type.to_numpy()[sc.trace_i.to_numpy()]
            for es in ("eval_a_xspur", "eval_attack_extra"):
                inset = cat[es].to_numpy()[sc.trace_i.to_numpy()]
                for ty in ("benign",) + S.ATTACK_TYPES:
                    mk = inset & (~mal if ty == "benign" else mal & (typ == ty))
                    cov.append(dict(view=view, unit=unit, eval_set=es, cls=ty, packets=int(mk.sum()),
                                    packets_in_some_unit=int((mk & cover).sum())))
            print(f"[{view} {unit}] units {len(lab):,}", flush=True)
        del sc
    pd.DataFrame(mets).to_csv(S.OUT_DIR / "03_metrics.csv", index=False)
    pd.DataFrame(thr).to_csv(S.OUT_DIR / "03_thresholds.csv", index=False)
    pd.DataFrame(ofp).to_csv(S.OUT_DIR / "03_other_fp_by_trace.csv", index=False)
    pd.DataFrame(cov).to_csv(S.OUT_DIR / "03_unit_coverage.csv", index=False)


if __name__ == "__main__":
    main()
