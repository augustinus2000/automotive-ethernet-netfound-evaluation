"""2b-2: val-Normal thresholds for the step-2 netFound kNN score (post-hoc analysis added after the step-2 results).

Inputs (read-only): step-2 subflows.parquet and emb_masked.npy (masked pooling, primary); no new embeddings.
Score  : netFound_masked_kNN_k10 = step-2 04_score.knn_scores (mean cosine distance to the 10 nearest memory
         embeddings), memory = split train & Normal (04_score.py:159), k = 10 (fixed a priori in step 2).
Check  : the test scores recomputed here must reproduce the step-2 AUROC in results/02_shortcut/04_metrics.csv.
Threshold: C3 03_evaluate.threshold (the function C2 uses), applied to the val Normal subflows; alarm = score > t.
         alphas = C2 c2_common.ALPHAS (0.001, 0.01), defined before any TOW-IDS threshold result.
         Both are read from their source files (AST) so the definitions cannot drift.
Units  : subflows of split test; class = step-2 attack_type (majority attack of the subflow, = 04_metrics tasks).
         P_I, F_I, M_F never reach the netFound input (removed by 1_filter, step 1) and get no FNR.
Outputs: results 02_thresholds.csv, 02_auroc_check.csv; data/derived/02b_tow_threshold/scores_<method>.parquet.
"""
import ast

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

import tt_common as T
import sc_common as S

SC = T.import_from("repro/02_shortcut", "04_score")
CLASSES = ("C_D", "C_R")
NOT_IN_INPUT = ("P_I", "F_I", "M_F")


def from_source(path, name):
    """Return the object `name` (function or constant) defined at module level in `path`, evaluated in isolation."""
    src = path.read_text()
    for node in ast.parse(src).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            ns = {"np": np}
            exec(compile(ast.Module([node], []), str(path), "exec"), ns)
            return ns[name], ast.get_source_segment(src, node)
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name for t in node.targets):
            return ast.literal_eval(node.value), ast.get_source_segment(src, node)
    raise SystemExit(f"{name} not found in {path}")


threshold, THR_SRC = from_source(T.PROJECT_ROOT / "repro/c3_cards_baselines/03_evaluate.py", "threshold")
ALPHAS, ALPHA_SRC = from_source(T.PROJECT_ROOT / "repro/c2_cards_shortcut/c2_common.py", "ALPHAS")


def main():
    T.OUT_DIR.mkdir(parents=True, exist_ok=True)
    T.DERIVED_DIR.mkdir(parents=True, exist_ok=True)
    tab = pd.read_parquet(T.STEP2_DERIVED / "subflows.parquet")
    ref = pd.read_csv(T.STEP2_RESULTS / "04_metrics.csv")
    name = f"netFound_masked_kNN_k{S.K_FIXED}"
    rows, chk = [], []
    for method in S.METHODS:
        t = tab[tab.method == method].sort_values(["dump", "row"]).reset_index(drop=True)   # = 04_score.py order
        emb = np.concatenate([np.load(S.arrow_dir(d, method) / "emb_masked.npy") for d in S.DUMPS])
        if len(emb) != len(t):
            raise SystemExit("embedding rows != table rows")
        mem = (t.split.eq("train") & t.label.eq("Normal")).to_numpy()
        te = t.split.eq("test").to_numpy()
        va = (t.split.eq("val") & t.label.eq("Normal")).to_numpy()
        if t[t.split.eq("val")].label.ne("Normal").any():
            raise SystemExit("val contains attack subflows")
        s_te = SC.knn_scores(emb[mem], emb[te], S.K_SENS)[S.K_FIXED]        # same call as 04_score (ks = K_SENS)
        s_va = SC.knn_scores(emb[mem], emb[va], S.K_SENS)[S.K_FIXED]
        tt, tv = t[te].reset_index(drop=True), t[va].reset_index(drop=True)
        pd.concat([tt.assign(score=s_te)[["dump", "row", "split", "attack_type", "score"]],
                   tv.assign(score=s_va)[["dump", "row", "split", "attack_type", "score"]]]) \
            .to_parquet(T.DERIVED_DIR / f"scores_{method}.parquet", index=False)
        # AUROC reproduction check (protocol "new", pooled and per dump)
        for sub, mk in (("pooled", np.ones(len(tt), bool)), ("dump1", tt.dump.eq("dump1").to_numpy()), ("dump2", tt.dump.eq("dump2").to_numpy())):
            for task, cls in (("overall", None), ("C_D_vs_Normal", "C_D"), ("C_R_vs_Normal", "C_R")):
                m = mk & (np.ones(len(tt), bool) if cls is None else tt.attack_type.isin(["Normal", cls]).to_numpy())
                au = roc_auc_score(tt.label.ne("Normal").to_numpy()[m], s_te[m])
                r = ref[(ref.protocol == "new") & (ref.method == method) & (ref.test_set == sub) & (ref.score == name) & (ref.task == task)]
                chk.append(dict(method=method, test_set=sub, task=task, auroc_here=au,
                                auroc_step2=float(r.auroc.iloc[0]) if len(r) else np.nan,
                                abs_diff=abs(au - float(r.auroc.iloc[0])) if len(r) else np.nan))
        vs = np.sort(s_va)[::-1]
        for alpha in ALPHAS:
            thr = threshold(s_va, alpha)
            kk = int(np.floor(alpha * len(s_va)))
            rec = dict(method=method, score=name, alpha=alpha, val_normal_n=len(s_va), threshold_rank_in_val=kk + 1,
                       threshold=float(thr), val_next_higher=float(vs[kk - 1]) if kk >= 1 else np.nan,
                       val_fpr=float((s_va > thr).mean()))
            for sub in ("pooled", "dump1", "dump2"):
                mk = np.ones(len(tt), bool) if sub == "pooled" else tt.dump.eq(sub).to_numpy()
                n_ = tt.attack_type.eq("Normal").to_numpy() & mk
                rec[f"test_normal_n_{sub}"] = int(n_.sum())
                rec[f"test_normal_fpr_{sub}"] = float((s_te[n_] > thr).mean())
                for cls in CLASSES:
                    p_ = tt.attack_type.eq(cls).to_numpy() & mk
                    tpr = float((s_te[p_] > thr).mean())
                    rec[f"{cls}_n_{sub}"] = int(p_.sum())
                    rec[f"{cls}_tpr_{sub}"] = tpr
                    rec[f"{cls}_fnr_{sub}"] = 1 - tpr
            for cls in NOT_IN_INPUT:
                rec[f"{cls}"] = "not in netFound input (removed by 1_filter); excluded from FNR"
            rows.append(rec)
    out = pd.DataFrame(rows)
    out.to_csv(T.OUT_DIR / "02_thresholds.csv", index=False)
    c = pd.DataFrame(chk)
    c.to_csv(T.OUT_DIR / "02_auroc_check.csv", index=False)
    T.write_json(T.OUT_DIR / "02_definitions.json", dict(threshold_source="repro/c3_cards_baselines/03_evaluate.py",
                                                        threshold_def=THR_SRC, alphas_source="repro/c2_cards_shortcut/c2_common.py",
                                                        alphas_def=ALPHA_SRC, k=S.K_FIXED, pooling="masked",
                                                        memory="split train & label Normal (step 2 04_score.py:159)"))
    pd.set_option("display.width", 250)
    print(c.to_string())
    print(out.T.to_string())
    if not (c.abs_diff < 1e-9).all():
        raise SystemExit("AUROC does not reproduce step 2")


if __name__ == "__main__":
    main()
