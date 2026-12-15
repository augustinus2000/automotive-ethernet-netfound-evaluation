"""Official CarDS (Ethernet) split for steps C1-C3. Use only `assign_split_cards`.

Trace-level split on the curated train/test division (X-SPUR Table III trace lists are not public).
Training and validation use benign traces only; validation traces are different traces from training.

P1 (main)
  train  curated train / benign, except the validation traces
  val    N_VAL curated train / benign traces: the first N_VAL by sha256(file name)   (fixed before any result)
  test   curated test / benign (5) + curated test / ethernet (5 attack traces)
P1+ (sensitivity only)
  train  P1 train + curated train / CAN categories (advanced, dos, fuzzing, replay, spoofing, uds, v_mode;
         their Ethernet traffic carries no malicious label)
  val, test  same as P1

Evaluation sets (trace flags; packet masks via `eval_masks`)
  eval_a_xspur      (a) X-SPUR style: test benign traces + test attack traces, all packets
  eval_b_session    (b) same session: test attack traces only, benign vs malicious packets inside them
  eval_other_fp     false positives on benign traffic of other sessions: curated test / CAN-category traces
                    (not used for training in P1 or P1+)
  eval_attack_extra curated train / ethernet attack traces (never trained on); supplementary, reported separately
"""
import hashlib

import numpy as np
import pandas as pd

N_VAL = 2
ROLES = ("train", "val", "test", "none")


def _hash(name):
    return hashlib.sha256((name + ".pcapng").encode()).hexdigest()


def assign_split_cards(catalog):
    """catalog: cards_common.catalog() (columns trace, curated_split, category, name).
    Returns the catalog with p1_role, p1plus_role and the eval_* flags, in the same row order."""
    cat = catalog.copy()
    tb = cat[(cat.curated_split == "train") & (cat.category == "benign")]
    val = set(sorted(tb.name, key=_hash)[:N_VAL])
    is_benign = cat.category == "benign"
    is_attack = cat.category == "ethernet"
    is_can = ~(is_benign | is_attack)
    tr, te = cat.curated_split == "train", cat.curated_split == "test"

    p1 = np.full(len(cat), "none", dtype=object)
    p1[(tr & is_benign).to_numpy()] = "train"
    p1[cat.name.isin(val).to_numpy() & (tr & is_benign).to_numpy()] = "val"
    p1[(te & (is_benign | is_attack)).to_numpy()] = "test"
    p1plus = p1.copy()
    p1plus[(tr & is_can).to_numpy()] = "train"

    cat["p1_role"] = pd.Categorical(p1, categories=ROLES)
    cat["p1plus_role"] = pd.Categorical(p1plus, categories=ROLES)
    cat["eval_a_xspur"] = (te & (is_benign | is_attack)).to_numpy()
    cat["eval_b_session"] = (te & is_attack).to_numpy()
    cat["eval_other_fp"] = (te & is_can).to_numpy()
    cat["eval_attack_extra"] = (tr & is_attack).to_numpy()
    if (cat.p1_role == "val").sum() != N_VAL or set(cat[cat.p1_role == "val"].name) & set(cat[cat.p1_role == "train"].name):
        raise RuntimeError("validation selection is inconsistent")
    return cat


def eval_masks(pk, trace_row):
    """Packet masks for one trace (pk: packets parquet of that trace, any view).
    Returns dict name -> boolean array; 'positive' is pk.malicious."""
    n = len(pk)
    a = np.full(n, bool(trace_row["eval_a_xspur"]))
    b = np.full(n, bool(trace_row["eval_b_session"]))
    return dict(eval_a_xspur=a, eval_b_session=b,
                eval_other_fp=np.full(n, bool(trace_row["eval_other_fp"])),
                eval_attack_extra=np.full(n, bool(trace_row["eval_attack_extra"])),
                positive=pk["malicious"].to_numpy())
