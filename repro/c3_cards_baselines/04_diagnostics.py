"""C3-4: session-shortcut diagnostic (evaluation confound diagnostic, NOT a main result).

Scores built from the items CARDS_DATASET section 10 excludes from detection features, evaluated with AUROC on
(a) eval_a_xspur and (b) eval_b_session, packet unit and both X-SPUR window units of 03 (window score = max), view V2.

Unsupervised scores (learned from P1 train benign V2 rows, like the rules):
  D_iface_unseen        capture interface not seen in train benign (1/0)
  D_unpaired            observation without an Rx/Tx relay partner (1/0)
  D_tx                  Tx observation (1/0)
  D_rxtx_delay_recent   mean Rx->Tx delay of paired frames on the same link in the last 100 ms (causal; 0 if none)
  D_ts_imputed          timestamp imputed (1/0)
  D_capture_day         capture date of the trace (days since 2025-01-01)
Oracle separability (uses the evaluation set's own labels -> diagnostic only, never a detector):
  O_<col>               score = malicious rate of the unit's category within the evaluation set
                        (col = iface, link, direction, paired, ts_imputed, trace = capture session)
  O_rxtx_delay_recent   max(AUROC, 1 - AUROC) of D_rxtx_delay_recent
Output: results/c3_cards_baselines/04_diagnostics.csv
"""
import importlib

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

import c3_common as S

E = importlib.import_module("03_evaluate")
UNSUP = ("D_iface_unseen", "D_unpaired", "D_tx", "D_rxtx_delay_recent", "D_ts_imputed", "D_capture_day")
ORACLE_COLS = ("iface", "link", "direction", "paired", "ts_imputed", "trace")


def recent_delay(sc):
    """Causal mean Rx->Tx delay (us) of paired rows on the same link in (t - 100 ms, t]; 0 if there is none."""
    out = np.zeros(len(sc))
    t, d = sc.t.to_numpy(), sc.bk_rxtx_delay_ns.to_numpy() / 1e3
    pr = sc.bk_paired.to_numpy() & (d >= 0)
    for _, idx in sc.groupby(["trace_i", "bk_link"], sort=False).indices.items():
        tt, ok = t[idx], pr[idx]
        cs = np.concatenate([[0.0], np.cumsum(np.where(ok, d[idx], 0.0))])
        cn = np.concatenate([[0], np.cumsum(ok)])
        hi = np.arange(len(idx)) + 1
        lo = np.searchsorted(tt, tt - S.RATE_WINDOW_S, side="right")
        n = cn[hi] - cn[lo]
        out[idx] = np.where(n > 0, (cs[hi] - cs[lo]) / np.maximum(n, 1), 0.0)
    return out


def main():
    cat = S.catalog()
    days = pd.read_csv(S.C.OUT_DIR / "03_traces.csv", usecols=["trace", "capture_date"]).set_index("trace").capture_date
    cday = (pd.to_datetime(cat.trace.map(days)) - pd.Timestamp("2025-01-01")).dt.days.to_numpy()
    cols = ["trace_i", "t", "flow_code", "bk_malicious", "bk_iface", "bk_link", "bk_paired", "bk_rxtx_delay_ns",
            "bk_direction", "bk_ts_imputed"]
    sc = pd.read_parquet(S.scores_path("V2"), columns=cols)
    ti = sc.trace_i.to_numpy()
    role = cat.p1_role.astype(str).to_numpy()[ti]
    train = role == "train"
    D = pd.DataFrame({
        "D_iface_unseen": (~sc.bk_iface.isin(set(sc.bk_iface[train]))).astype(float),
        "D_unpaired": (~sc.bk_paired).astype(float),
        "D_tx": (sc.bk_direction.astype(str) == "Tx").astype(float),
        "D_rxtx_delay_recent": recent_delay(sc),
        "D_ts_imputed": sc.bk_ts_imputed.astype(float),
        "D_capture_day": cday[ti].astype(float),
    })
    cat_codes = {"iface": sc.bk_iface.to_numpy(), "link": sc.bk_link.to_numpy(),
                 "direction": pd.factorize(sc.bk_direction.astype(str))[0], "paired": sc.bk_paired.to_numpy().astype(int),
                 "ts_imputed": sc.bk_ts_imputed.to_numpy().astype(int), "trace": ti}
    lab_p = sc.bk_malicious.to_numpy()
    wins = {"xspur_flow_upto10pkt_window": E.window_rows(ti, sc.flow_code.to_numpy()),
            "xspur_flow_10pkt_window_exact": E.window_rows(ti, sc.flow_code.to_numpy(), exact=True)}
    typ_all = cat.attack_type.to_numpy()
    out = []
    for es, flag in (("a", "eval_a_xspur"), ("b", "eval_b_session")):
        inset_p = cat[flag].to_numpy()[ti]
        for unit in ("packet",) + tuple(wins):
            if unit == "packet":
                m_unit, lab, tiu = inset_p, lab_p, ti
                agg = lambda a: a
            else:
                rows_w, ti_w = wins[unit]
                m_unit = cat[flag].to_numpy()[ti_w]
                lab, tiu = lab_p[rows_w].any(1), ti_w
                agg = lambda a: a[rows_w].max(1)
            typ = typ_all[tiu]
            tasks = [("overall", m_unit)] + [(t, m_unit & (~lab | (typ == t)) if es == "a" else m_unit & (typ == t))
                                             for t in S.ATTACK_TYPES]
            scores = {k: agg(D[k].to_numpy()) for k in UNSUP}
            for task, m in tasks:
                y = lab[m]
                if not 0 < y.sum() < len(y):
                    continue
                for k, s in scores.items():
                    out.append(dict(eval_set=es, unit=unit, task=task, score=k, kind="unsupervised (train benign)",
                                    n_pos=int(y.sum()), n_neg=int((~y).sum()), auroc=roc_auc_score(y, s[m])))
                a = roc_auc_score(y, scores["D_rxtx_delay_recent"][m])
                out.append(dict(eval_set=es, unit=unit, task=task, score="O_rxtx_delay_recent", kind="oracle (eval labels)",
                                n_pos=int(y.sum()), n_neg=int((~y).sum()), auroc=max(a, 1 - a)))
                for c in ORACLE_COLS:
                    # malicious rate per category among this task's packets (packet-level labels), then window max
                    pm = (inset_p & (~lab_p | (typ_all[ti] == task))) if (es == "a" and task != "overall") else \
                         (inset_p & (typ_all[ti] == task)) if task != "overall" else inset_p
                    code = cat_codes[c]
                    rate = pd.Series(lab_p[pm]).groupby(code[pm]).mean()
                    sp = pd.Series(code).map(rate).fillna(0.0).to_numpy()
                    s = agg(sp)
                    out.append(dict(eval_set=es, unit=unit, task=task, score=f"O_{c}", kind="oracle (eval labels)",
                                    n_pos=int(y.sum()), n_neg=int((~y).sum()), auroc=roc_auc_score(y, s[m])))
            print(f"[{es} {unit}] done", flush=True)
    pd.DataFrame(out).to_csv(S.OUT_DIR / "04_diagnostics.csv", index=False)


if __name__ == "__main__":
    main()
