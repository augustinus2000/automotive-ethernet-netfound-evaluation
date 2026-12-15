"""Evaluate rules at four units: packet, X-SPUR-style flow windows of at most 10 packets (X-SPUR section III-A; a flow
shorter than 10 packets gives one window of its length), the previous exactly-10-packet X-SPUR windows (short flows give
no window; kept for comparison), AERO-style keep_length windows.

Window score = max of the packet scores inside; a window is an attack window if it holds >= 1 attack packet, and it
"contains X" if it holds >= 1 packet of attack type X. Windows never cross a split boundary.
Threshold per score: on val-split Normal units only, the smallest value t with val FPR(score > t) <= alpha.
Combined rules:
  union_each_alpha : alarm if any rule exceeds its own alpha threshold (val FPR of the union can exceed alpha)
  union_calibrated : U = -log10(min_r p_r), p_r = (#val-Normal units with score_r >= x + 1) / (N + 1);
                     its threshold makes the union's val FPR <= alpha. U is also scored with AUROC/AUPRC.
"""
import numpy as np
import pandas as pd
from scipy.ndimage import maximum_filter1d
from sklearn.metrics import average_precision_score, roc_auc_score

import sb_common as S

RULES = list(S.RULES)
TYPES = list(S.ATTACKS)


def threshold(val_normal, alpha):
    v = np.sort(val_normal)[::-1]
    k = int(np.floor(alpha * len(v)))
    return v[k] if k < len(v) else -np.inf          # alarm if score > threshold


def exceed_p(val_normal, x):
    v = np.sort(val_normal)
    return (len(v) - np.searchsorted(v, x, side="left") + 1) / (len(v) + 1)


def evaluate(unit, sc, lab, typ, split, near):
    """sc: (n, R) rule scores; lab: bool attack; typ: (n, 5) bool contains-type; split: str array;
    near: bool, unit ends within NEAR_S seconds of an attack packet of the same dump."""
    val = (split == "val") & ~lab
    test = split == "test"
    neg = test & ~lab
    neg_far = neg & ~near
    mets, thr = [], []
    p = np.column_stack([exceed_p(sc[val, j], sc[:, j]) for j in range(sc.shape[1])])
    U = -np.log10(p.min(1))
    scores = {r: sc[:, j] for j, r in enumerate(RULES)}
    scores["union_calibrated"] = U
    for name, s in scores.items():
        for task, pos in [("overall", test & lab)] + [(f"{t}_vs_Normal", test & typ[:, i]) for i, t in enumerate(TYPES)]:
            m = pos | neg
            y = pos[m]
            ok = 0 < y.sum() < len(y)
            mets.append(dict(unit=unit, score=name, task=task, n_pos=int(pos.sum()), n_neg=int(neg.sum()),
                             auroc=roc_auc_score(y, s[m]) if ok else np.nan, auprc=average_precision_score(y, s[m]) if ok else np.nan))
    for alpha in S.ALPHAS:
        flags = {}
        for name, s in scores.items():
            t = threshold(s[val], alpha)
            flags[name] = (s > t, t)
        anyflag = np.column_stack([flags[r][0] for r in RULES]).any(1)
        flags["union_each_alpha"] = (anyflag, np.nan)
        for name, (f, t) in flags.items():
            s_ = scores.get(name)
            row = dict(unit=unit, alpha=alpha, score=name, threshold=t, val_normal_units=int(val.sum()),
                       val_normal_rate_score_above_min=float((s_[val] > s_.min()).mean()) if s_ is not None else np.nan,
                       val_fpr=float(f[val].mean()), test_fpr=float(f[neg].mean()), test_normal_units=int(neg.sum()),
                       test_fpr_far_from_attacks=float(f[neg_far].mean()), test_normal_units_far_from_attacks=int(neg_far.sum()),
                       overall_fnr=float(1 - f[test & lab].mean()) if (test & lab).any() else np.nan)
            for i, ty in enumerate(TYPES):
                pos = test & typ[:, i]
                row[f"{ty}_fnr"] = float(1 - f[pos].mean()) if pos.any() else np.nan
                row[f"{ty}_test_units"] = int(pos.sum())
            thr.append(row)
    return mets, thr


NEAR_S = 1.0


def near_attack(x, dumps, t_end):
    """True if an attack packet of the same dump lies within NEAR_S seconds of t_end."""
    out = np.zeros(len(t_end), bool)
    for d in S.DUMPS:
        at = np.sort(x.t.to_numpy()[(x.dump == d).to_numpy() & (x.label != "Normal").to_numpy()])
        m = dumps == d
        lo = np.searchsorted(at, t_end[m] - NEAR_S, side="left")
        hi = np.searchsorted(at, t_end[m] + NEAR_S, side="right")
        out[m] = hi > lo
    return out


def packet_unit(x):
    sc = x[RULES].to_numpy(float)
    lab = (x.label != "Normal").to_numpy()
    typ = np.column_stack([(x.label == t).to_numpy() for t in TYPES])
    return sc, lab, typ, x.split.to_numpy(), x.dump.to_numpy(), x.t.to_numpy()


def flow_windows(idx, exact=False):
    """Windows over one flow's rows (time order): at most XSPUR_WIN consecutive rows, stride 1 (X-SPUR section III-A).
    n >= XSPUR_WIN rows -> the n - XSPUR_WIN + 1 full windows; n < XSPUR_WIN -> one window of all n rows.
    exact=True: previous definition, full windows only (short flows give none)."""
    if len(idx) < S.XSPUR_WIN:
        return np.empty((0, S.XSPUR_WIN), idx.dtype) if exact else idx[None, :]
    return np.lib.stride_tricks.sliding_window_view(idx, S.XSPUR_WIN)


def check_windows():
    a = np.arange(25)
    assert [flow_windows(a[:3]).tolist(), flow_windows(a[:3], exact=True).shape[0]] == [[[0, 1, 2]], 0], "short flow"
    assert flow_windows(a[:12]).shape == (3, S.XSPUR_WIN) and flow_windows(a[:10], exact=True).shape == (1, S.XSPUR_WIN), "full"


def xspur_windows(x, exact=False):
    """X-SPUR windows (flow_windows) inside each X-SPUR flow (time order), not crossing a split boundary."""
    sc_all, lab_all, typ_all, sp_all, dm_all, te_all, cover = [], [], [], [], [], [], np.zeros(len(x), bool)
    split_code = pd.factorize(x.split)[0]
    R, L, T = x[RULES].to_numpy(float), x.label.to_numpy(), x.t.to_numpy()
    SPL, DMP = x.split.to_numpy(), x.dump.to_numpy()
    for (_, _), idx in x.groupby(["dump", "xspur_flow"], sort=False).indices.items():
        idx = idx[np.argsort(T[idx], kind="stable")]
        w = flow_windows(idx, exact)
        if not len(w):
            continue
        sc = R[w].max(1)
        sc_all.append(sc)
        lab_all.append((L[w] != "Normal").any(1))
        typ_all.append(np.stack([(L[w] == t).any(1) for t in TYPES], 1))
        same = (split_code[w] == split_code[w][:, :1]).all(1)
        sp = np.where(same, SPL[w[:, 0]], "crossing")
        sp_all.append(sp)
        dm_all.append(DMP[w[:, -1]])
        te_all.append(T[w[:, -1]])
        cover[np.unique(w[same])] = True
    return (np.concatenate(sc_all), np.concatenate(lab_all), np.concatenate(typ_all), np.concatenate(sp_all),
            np.concatenate(dm_all), np.concatenate(te_all), cover)


def aero_windows(x):
    """2048-packet windows, stride 1, over keep_length packets of one dump and one split (time order)."""
    sc_all, lab_all, typ_all, sp_all, dm_all, te_all, cover = [], [], [], [], [], [], np.zeros(len(x), bool)
    for (dump, split), g in x[x.keep_length & x.split.isin(["train", "val", "test"])].groupby(["dump", "split"]):
        g = g.sort_values("t", kind="stable")
        n = len(g)
        if n < S.AERO_WIN:
            continue
        end = slice(S.AERO_WIN - 1, n)           # window i covers rows [i-2047, i]
        h = S.AERO_WIN // 2
        org = h - 1 if S.AERO_WIN % 2 == 0 else 0
        roll = lambda a: maximum_filter1d(a, S.AERO_WIN, axis=0, origin=org, mode="nearest")[end]
        sc_all.append(roll(g[RULES].to_numpy(float)))
        lab_all.append(roll((g.label != "Normal").to_numpy().astype(np.int8)).astype(bool))
        typ_all.append(roll(np.stack([(g.label == t).to_numpy() for t in TYPES], 1).astype(np.int8)).astype(bool))
        sp_all.append(np.full(n - S.AERO_WIN + 1, split))
        dm_all.append(np.full(n - S.AERO_WIN + 1, dump))
        te_all.append(g.t.to_numpy()[S.AERO_WIN - 1:])
        cover[g.index.to_numpy()] = True
    return (np.concatenate(sc_all), np.concatenate(lab_all), np.concatenate(typ_all), np.concatenate(sp_all),
            np.concatenate(dm_all), np.concatenate(te_all), cover)


def check_rolling():
    a = np.random.default_rng(0).normal(size=(5000, 2))
    org = S.AERO_WIN // 2 - 1
    r = maximum_filter1d(a, S.AERO_WIN, axis=0, origin=org, mode="nearest")[S.AERO_WIN - 1:]
    ref = np.lib.stride_tricks.sliding_window_view(a, S.AERO_WIN, axis=0).max(-1)
    assert np.allclose(r, ref), "rolling max alignment"


def main():
    check_rolling()
    check_windows()
    x = pd.read_parquet(S.DERIVED_DIR / "packets.parquet")
    mets, thr, cov = [], [], []
    units = {"packet": lambda: (*packet_unit(x), np.ones(len(x), bool)),
             "xspur_flow_upto10pkt_window": lambda: xspur_windows(x),
             "xspur_flow_10pkt_window_exact": lambda: xspur_windows(x, exact=True),
             "aero_keep_length_2048pkt_window": lambda: aero_windows(x)}
    for unit, fn in units.items():
        sc, lab, typ, split, dumps, t_end, cover = fn()
        m, t = evaluate(unit, sc, lab, typ, split, near_attack(x, dumps, t_end))
        mets += m
        thr += t
        for cls in ("Normal",) + S.ATTACKS:
            for sp in ("test",):
                mk = (x.label == cls).to_numpy() & (x.split == sp).to_numpy()
                cov.append(dict(unit=unit, split=sp, cls=cls, packets=int(mk.sum()), packets_in_some_unit=int((mk & cover).sum())))
        cnt = pd.Series(split).value_counts().to_dict()
        print(f"[{unit}] units {len(split):,} by split {cnt}", flush=True)
    pd.DataFrame(mets).to_csv(S.OUT_DIR / "02_metrics.csv", index=False)
    pd.DataFrame(thr).to_csv(S.OUT_DIR / "02_thresholds.csv", index=False)
    pd.DataFrame(cov).to_csv(S.OUT_DIR / "02_unit_coverage.csv", index=False)


if __name__ == "__main__":
    main()
