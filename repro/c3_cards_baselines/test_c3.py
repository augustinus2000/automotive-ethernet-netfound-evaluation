"""C3 checks -> results/c3_cards_baselines/05_tests.csv (run_all.sh fails if any check fails).

  fields      01_fields aligned with the C0 parquet (count and h_frame)
  whitelist   rule input columns = FEATURE_COLS + FIELD_COLS, disjoint from CARDS_DATASET section 10
  bookkeeping rule scores do not change when every bookkeeping column (labels, interface, pairing, delay, ...) is
              permuted (small trace, statistics learned from the trace itself)
  causality   rule scores of the first half of a trace do not change when the second half is removed
  windows     X-SPUR windows of at most 10 rows (short flow -> one window) and the previous exactly-10 definition
  parser      TCP flags / window / option kinds and RTP fields equal scapy's on the first packets of a trace
  split       assign_split_cards roles and evaluation sets as in C0; no attack / CAN-category trace in train or val
  thresholds  val FPR <= alpha for every single score; val units = P1 val benign rows
  rows        score rows per view = view rows of the C3 traces
  dev         R9 revision: some dev traces carry an RTP SSRC not seen in P1 train
"""
import importlib
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

import c3_common as S

M = importlib.import_module("02_scores")
F = importlib.import_module("01_fields")
CHECKS = []


def check(name, expected, got, ok=None):
    ok = (expected == got) if ok is None else ok
    CHECKS.append(dict(check=name, expected=str(expected), got=str(got), ok=bool(ok)))
    print(("OK  " if ok else "FAIL"), name, got, flush=True)


def small_trace(cat):
    r = cat[cat.attack_type == "Nmap_sF"].iloc[0]
    return int(r.name), r.to_dict()


def run_rules(ti, row, tmp, load=None):
    """Phase A + rules for one trace with statistics learned from its own benign rows (test only)."""
    old_dir, old_load = M.phase_dir, M.load_view
    M.phase_dir = lambda view: tmp
    if load is not None:
        M.load_view = load
    try:
        M.prep(("V2", ti, row))
    finally:
        M.phase_dir, M.load_view = old_dir, old_load
    x = pd.read_parquet(tmp / f"{ti:03d}.parquet")
    return x


def score_with(x, L, tmp, ti):
    x.to_parquet(tmp / f"{ti:03d}.parquet", index=False)
    old = M.phase_dir
    M.phase_dir = lambda view: tmp
    try:
        M._init(L)
        return M.score(("V2", ti))
    finally:
        M.phase_dir = old


def main():
    cat = S.catalog()
    rules = list(S.RULES) + list(S.EXTRA_SCORES)

    f1 = pd.read_csv(S.OUT_DIR / "01_fields.csv")
    check("fields: traces / count mismatch / h_frame mismatch", (len(cat), 0, 0),
          (len(f1), int((f1.observations != f1.c0_observations).sum()), int(f1.h_frame_mismatch.sum())))

    ti, row = small_trace(cat)
    feat, book = M.load_view(row["trace"], "V2")
    check("whitelist: rule input columns", sorted(S.FEATURE_COLS + S.FIELD_COLS), sorted(feat.columns))
    check("whitelist: overlap with excluded columns", [], sorted(set(feat.columns) & set(S.EXCLUDED_COLS)))

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        x = run_rules(ti, row, tmp)
        L = M.learn(x[~x.bk_malicious])
        base = score_with(x.copy(), L, tmp, ti)
        rng = np.random.default_rng(0)
        y = x.copy()
        for c in [c for c in y.columns if c.startswith("bk_")]:
            y[c] = rng.permutation(y[c].to_numpy())
        pert = score_with(y, L, tmp, ti)
        diff = int(sum((~np.isclose(base[r], pert[r])).sum() for r in rules))
        check("bookkeeping: rule values changed after permuting bk_* columns", 0, diff)

        half = len(x) // 2
        load = M.load_view

        def load_half(trace, view):
            f, b = load(trace, view)
            return f.iloc[:half].reset_index(drop=True), b.iloc[:half].reset_index(drop=True)
        xh = run_rules(ti, row, tmp, load=load_half)
        part = score_with(xh, L, tmp, ti)
        diff = int(sum((~np.isclose(base[r].to_numpy()[:half], part[r].to_numpy())).sum() for r in rules))
        check(f"causality: rule values changed in the first {half:,} rows after truncation", 0, diff)

    # parser vs scapy (first packets of the test ReplaceRTP trace: TCP and RTP present)
    from scapy.layers.inet import TCP, TCPOptions, UDP
    from scapy.layers.rtp import RTP
    from scapy.utils import PcapNgReader
    r = cat[cat.attack_type == "RTP_replace"].iloc[0]
    kind = {v[0] if isinstance(v, tuple) else v: k for k, v in TCPOptions[0].items()}
    n_tcp = n_rtp = bad = 0
    for i, p in enumerate(PcapNgReader(str(S.C.pcapng_path(r["trace"])))):
        if i >= 50000:
            break
        fl, win, opts, _, rtp = F.parse(bytes(p))
        if TCP in p:
            n_tcp += 1
            k = [str(kind.get(o[0], o[0])) for o in p[TCP].options]
            if fl != int(p[TCP].flags) or win != p[TCP].window or opts != "-".join(k):
                bad += 1
        elif UDP in p and rtp is not None:
            n_rtp += 1
            q = RTP(bytes(p[UDP].payload))
            if (q.payload_type, q.sequence, q.timestamp, q.sourcesync) != rtp:
                bad += 1
    check("parser: TCP / RTP packets compared, mismatches", "(>0, >0, 0)", (n_tcp, n_rtp, bad),
          ok=n_tcp > 0 and n_rtp > 0 and bad == 0)

    # X-SPUR windows (at most 10 rows) on a synthetic trace: flows of 3, 10 and 12 rows, interleaved in time
    E = importlib.import_module("03_evaluate")
    fc = np.array([0] * 3 + [1] * 10 + [2] * 12)[np.random.default_rng(1).permutation(25)]
    ti0 = np.zeros(25, np.int64)
    rows, _ = E.window_rows(ti0, fc)
    sets = sorted(tuple(sorted(set(r))) for r in rows.tolist())
    exp_sets = []
    for f in (0, 1, 2):
        idx = list(np.where(fc == f)[0])
        exp_sets += [tuple(idx)] if len(idx) < 10 else [tuple(idx[i:i + 10]) for i in range(len(idx) - 9)]
    check("windows: at-most-10 windows on flows of 3 / 10 / 12 rows (count, sets equal)", (5, True),
          (len(rows), sets == sorted(exp_sets)))
    rows_x, _ = E.window_rows(ti0, fc, exact=True)
    check("windows: exactly-10 (previous) windows on the same flows", 4, len(rows_x))

    check("split: P1 val traces", 2, int((cat.p1_role == "val").sum()))
    check("split: attack or CAN-category traces in P1 train/val", 0,
          int((cat.p1_role.isin(["train", "val"]) & (cat.category != "benign")).sum()))
    check("split: eval a / b / other_fp / attack_extra traces", (10, 5, 18, 6),
          (int(cat.eval_a_xspur.sum()), int(cat.eval_b_session.sum()), int(cat.eval_other_fp.sum()), int(cat.eval_attack_extra.sum())))

    th = pd.read_csv(S.OUT_DIR / "03_thresholds.csv")
    single = th[th.score != "union_each_alpha"]
    check("thresholds: rows with val FPR > alpha", 0, int((single.val_fpr > single.alpha + 1e-12).sum()))

    rows = {}
    for view in S.VIEWS:
        sc = pd.read_parquet(S.scores_path(view), columns=["trace_i", "bk_malicious"])
        rows[view] = sc
    exp = {v: 0 for v in S.VIEWS}
    for _, r in cat.iterrows():
        pk = pd.read_parquet(S.C.packets_path(r["trace"]), columns=["v1", "v2", "ts_imputed"])
        exp["V2"] += int(pk.v2.sum()); exp["V1"] += int(pk.v1.sum()); exp["V2_noimp"] += int((pk.v2 & ~pk.ts_imputed).sum())
    check("rows: score rows per view", exp, {v: len(rows[v]) for v in S.VIEWS})
    for view in S.VIEWS:
        sc = rows[view]
        val_n = int(((cat.p1_role.astype(str).to_numpy()[sc.trace_i.to_numpy()] == "val") & ~sc.bk_malicious.to_numpy()).sum())
        got = th[(th.view == view) & (th.unit == "packet")].val_benign_units.unique().tolist()
        check(f"thresholds: {view} packet val units = P1 val benign rows", [val_n], got)

    dv = pd.read_csv(S.OUT_DIR / "02b_dev_rtp_check.csv")
    tr_ssrc = set(" ".join(dv[dv.role == "P1 train"].ssrcs.astype(str)).split())
    new = sum(bool(set(str(x).split()) - tr_ssrc) for x in dv[dv.role != "P1 train"].ssrcs)
    check("dev: dev traces / dev traces with an SSRC not seen in P1 train", "(>0, >0)", (int((dv.role != "P1 train").sum()), new),
          ok=(dv.role != "P1 train").sum() > 0 and new > 0)

    pd.DataFrame(CHECKS).to_csv(S.OUT_DIR / "05_tests.csv", index=False)
    if not all(c["ok"] for c in CHECKS):
        raise SystemExit("C3 checks failed")


if __name__ == "__main__":
    main()
