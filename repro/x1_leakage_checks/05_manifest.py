"""X1-5: manifest.json (code hashes, input hashes, output hashes, versions). No timestamps, so re-runs compare by git diff."""
import hashlib
import platform

import numpy as np
import pandas as pd
import scipy

import x1_common as X


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 24):
            h.update(b)
    return h.hexdigest()


def main():
    R = X.PROJECT_ROOT
    code = sorted(p for p in X.HERE.iterdir() if p.suffix in (".py", ".sh", ".md"))
    deps = ["repro/00_dataset/splits.py", "repro/00_dataset/common.py", "repro/02_shortcut/sc_common.py",
            "repro/c0_cards_dataset/splits.py", "repro/c0_cards_dataset/cards_common.py", "repro/c1_cards_coverage/cc_common.py",
            "pre_process_src/Tokenize_subflow_meta_pktcap.py"]
    inputs = ["data/derived/02_shortcut/subflows.parquet", "results/c2_cards_shortcut/03_coverage.csv"] + \
             [f"data/derived/02_shortcut/{d}/subflows/{m}/packet_idx.npz" for d in ("dump1", "dump2") for m in ("pktcap", "fixed12")]
    man = dict(code_sha256={p.name: sha(p) for p in code}, dependency_sha256={d: sha(R / d) for d in deps},
               input_sha256={i: sha(R / i) for i in inputs},
               outputs_sha256={p.name: sha(p) for p in sorted(X.OUT_DIR.glob("*.csv"))},
               note="CarDS raw zips and C0 parquets: per-trace sha256 of the pcapng members is in 03_trace_files.csv",
               python=platform.python_version(), numpy=np.__version__, pandas=pd.__version__, scipy=scipy.__version__)
    X.write_json(X.OUT_DIR / "manifest.json", man)


if __name__ == "__main__":
    main()
