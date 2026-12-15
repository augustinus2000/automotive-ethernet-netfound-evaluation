"""X1-4 (CarDS): packets lost at netFound stage 2 with PcapSplitter (V2 original run) vs the 5-tuple splitter
(V2 split fix), per P1 role, from C2 results/c2_cards_shortcut/03_coverage.csv (read-only).

Stage 1 (1_filter) output is byte-identical in both runs (C2 01_flow_checks), so
  (input - split)[orig] - (input - split)[fix] = packets PcapSplitter did not write.
Groups: train benign traces, val benign traces, test benign traces, test attack traces (benign / malicious),
attack_extra traces. This is the evidence behind choosing "V2 split fix" as the C2 main input (decision taken
after C1 coverage results).
Output: results 04_splitter_loss.csv.
"""
import numpy as np
import pandas as pd

import x1_common as X
import cc_common as K


def main():
    X.OUT_DIR.mkdir(parents=True, exist_ok=True)
    cov = pd.read_csv(X.C2_RESULTS / "03_coverage.csv")
    tr = K.traces().set_index("stem")
    cov = cov[cov.view == "V2"].copy()
    cov["group"] = [{"train": "train benign traces", "val": "val benign traces"}.get(tr.role[s],
                    "test benign traces" if tr.role[s] == "test" and not tr.eval_b_session[s] else
                    "test attack traces" if tr.role[s] == "test" else "attack_extra traces") for s in cov.stem]
    rows = []
    for run in ("orig", "fix"):
        c = cov[cov.run == run]
        for g, d in c.groupby("group"):
            inp = d[d.stage == "0 input (view)"][["benign", "malicious"]].sum()
            spl = d[d.stage == "2 split (flow files)"][["benign", "malicious"]].sum()
            rows.append(dict(run=run, group=g, traces=d.stem.nunique(), input_benign=int(inp.benign),
                             input_malicious=int(inp.malicious), lost_at_1_2_benign=int(inp.benign - spl.benign),
                             lost_at_1_2_malicious=int(inp.malicious - spl.malicious)))
    t = pd.DataFrame(rows)
    w = t.pivot(index="group", columns="run")
    out = pd.DataFrame({"traces": w["traces"]["fix"], "input_benign": w["input_benign"]["fix"],
                        "input_malicious": w["input_malicious"]["fix"],
                        "lost_1_2_fix_benign": w["lost_at_1_2_benign"]["fix"], "lost_1_2_orig_benign": w["lost_at_1_2_benign"]["orig"],
                        "lost_1_2_fix_malicious": w["lost_at_1_2_malicious"]["fix"], "lost_1_2_orig_malicious": w["lost_at_1_2_malicious"]["orig"]})
    out["pcapsplitter_not_written_benign"] = out.lost_1_2_orig_benign - out.lost_1_2_fix_benign
    out["pcapsplitter_not_written_malicious"] = out.lost_1_2_orig_malicious - out.lost_1_2_fix_malicious
    out["not_written_benign_pct_of_input"] = 100 * out.pcapsplitter_not_written_benign / out.input_benign
    out = out.reset_index()
    out.to_csv(X.OUT_DIR / "04_splitter_loss.csv", index=False)
    print(out.to_string())
    if (out.pcapsplitter_not_written_benign < 0).any() or (out.pcapsplitter_not_written_malicious < 0).any():
        raise SystemExit("negative difference: stage 1 not identical?")


if __name__ == "__main__":
    main()
