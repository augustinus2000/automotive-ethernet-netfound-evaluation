"""Frozen netFound-small embeddings with row identifiers saved next to the vectors.

Uses netFound's own tokenizer / collator / model (src/, unchanged) on ONE GPU (CUDA_VISIBLE_DEVICES set by run_all.sh).
  masked   : mean over attention_mask positions (batch-independent)          -> primary
  original : torch.mean over all positions incl. padding (src/netFoundInference.py:66). Batch-dependent, therefore
             computed with batch size 128 in arrow order, which reproduces the old outputs/tow_pktcap_embeddings exactly.
Outputs per (dump, method): <pooling>.npy (float32, row i = arrow row i) and ids.parquet; after saving, both are
re-read and the ids are checked against the arrow rows.
Driver validation: the same code is run on the OLD subflow arrows and compared with the old pickles.
"""
import pathlib
import pickle
import sys

import numpy as np
import pandas as pd
import pyarrow as pa
import torch

import sc_common as S

sys.path.insert(0, str(S.PROJECT_ROOT / "src"))
from datasets import Dataset                                   # noqa: E402
from netFoundConfigs import CONFIG_SIZES                       # noqa: E402
from modules.netFoundTokenizer import netFoundTokenizer        # noqa: E402
from modules.netFoundDataCollator import SimpleDataCollator    # noqa: E402
from modules.netFoundModels import netFoundLanguageModelling   # noqa: E402

MODEL_COLUMNS = {"input_ids", "attention_mask", "direction", "bytes", "pkt_count", "iats", "total_bursts",
                 "flow_duration", "protocol", "dataset_burst_sizes"}
DTYPE = torch.bfloat16
MASKED_BATCH = 256


def setup():
    config = CONFIG_SIZES["small"]()
    config.pretraining = False
    tok = netFoundTokenizer(config=config)
    tok.pretraining = True
    model = netFoundLanguageModelling.from_pretrained(str(S.CHECKPOINT), config=config).to("cuda", dtype=DTYPE).eval()
    return tok, model, SimpleDataCollator(pad_token_id=tok.pad_token_id)


def tokenize(arrow_path, tok):
    ds = Dataset.from_file(str(arrow_path))      # arrow IPC stream files (old combined arrows and ours)
    ds = ds.map(tok, batched=True, batch_size=256, load_from_cache_file=False)   # order preserving
    return ds.remove_columns([c for c in ds.column_names if c not in MODEL_COLUMNS])


def encode(ds, model, collator, pooling, bsz):
    out = []
    for s in range(0, len(ds), bsz):
        b = collator([ds[i] for i in range(s, min(s + bsz, len(ds)))])
        with torch.inference_mode():
            n, L = b["input_ids"].shape
            pid = torch.arange(L, device="cuda").unsqueeze(0).expand(n, -1)
            h = model.base_transformer(
                input_ids=b["input_ids"].cuda(), attention_mask=b["attention_mask"].cuda(), position_ids=pid,
                direction=b["direction"].cuda().to(DTYPE), iats=b["iats"].cuda().to(DTYPE), bytes=b["bytes"].cuda().to(DTYPE),
                pkt_count=b["pkt_count"].cuda().to(DTYPE), protocol=b["protocol"].cuda(),
                dataset_burst_sizes=b["dataset_burst_sizes"].cuda(), return_dict=True).last_hidden_state
            if pooling == "original":
                e = torch.mean(h, dim=1).float()
            else:
                mk = b["attention_mask"].cuda().float().unsqueeze(-1)
                e = (h.float() * mk).sum(1) / mk.sum(1).clamp(min=1)
        out.append(e.cpu().numpy().astype(np.float32))
    return np.concatenate(out)


def cos_rows(a, b):
    return (a * b).sum(1) / np.linalg.norm(a, axis=1) / np.linalg.norm(b, axis=1)


def main():
    assert torch.cuda.device_count() == 1, "run with exactly one visible GPU (CUDA_VISIBLE_DEVICES)"
    tok, model, col = setup()
    S.OUT_DIR.mkdir(parents=True, exist_ok=True)
    checks, val = [], []
    # driver validation against old embeddings (old arrows, old pickles)
    old_pkl = {"masked": S.PROJECT_ROOT / "outputs/tow_pktcap_embeddings_masked/{}_small.pkl",
               "original": S.PROJECT_ROOT / "outputs/tow_pktcap_embeddings/{}_small.pkl"}
    legacy = all(S.OLD["arrow"][d].exists() for d in S.DUMPS) and all(
        pathlib.Path(str(old_pkl[p]).format(n)).exists() for p in S.POOLINGS for n in ("train", "test"))
    for dump, name in ((("dump1", "train"), ("dump2", "test")) if legacy else ()):  # skipped if legacy artifacts are absent
        ds = tokenize(S.OLD["arrow"][dump], tok)
        for pooling in S.POOLINGS:
            e = encode(ds, model, col, pooling, S.ORIGINAL_POOLING_BATCH if pooling == "original" else MASKED_BATCH)
            old, _ = pickle.load(open(str(old_pkl[pooling]).format(name), "rb"))
            c = cos_rows(e, np.asarray(old, dtype=np.float32))
            val.append(dict(dump=dump, pooling=pooling, rows=len(e), old_rows=len(old), cos_min=float(c.min()),
                            cos_median=float(np.median(c)), frac_cos_ge_0_99999=float((c >= 0.99999).mean())))
            print(val[-1], flush=True)
    pd.DataFrame(val or [dict(status="skipped: legacy artifacts from earlier runs are not distributed with the public release")]).to_csv(S.OUT_DIR / "03_driver_validation.csv", index=False)

    for dump in S.DUMPS:
        for method in S.METHODS:
            p = S.arrow_dir(dump, method) / "combined.arrow"
            with pa.OSFile(str(p), "rb") as f:
                t = pa.ipc.open_stream(f).read_all()
            ids = pd.DataFrame({"row": np.arange(t.num_rows), "source_file": t["source_file"].to_pylist(),
                                "subflow_index": t["subflow_index"].to_pylist()})
            ds = tokenize(p, tok)
            assert len(ds) == len(ids)
            for pooling in S.POOLINGS:
                e = encode(ds, model, col, pooling, S.ORIGINAL_POOLING_BATCH if pooling == "original" else MASKED_BATCH)
                np.save(S.arrow_dir(dump, method) / f"emb_{pooling}.npy", e)
            ids.to_parquet(S.arrow_dir(dump, method) / "emb_ids.parquet", index=False)
            # re-read and verify row order against the arrow and the subflow table
            ids2 = pd.read_parquet(S.arrow_dir(dump, method) / "emb_ids.parquet")
            tab = pd.read_parquet(S.d("subflows.parquet"))
            tab = tab[(tab.dump == dump) & (tab.method == method)].sort_values("row")
            ok = (ids2.equals(ids) and np.array_equal(tab.source_file.to_numpy(), ids2.source_file.to_numpy())
                  and np.array_equal(tab.subflow_index.to_numpy(), ids2.subflow_index.to_numpy())
                  and all(np.load(S.arrow_dir(dump, method) / f"emb_{pl}.npy").shape[0] == len(ids) for pl in S.POOLINGS))
            checks.append(dict(dump=dump, method=method, rows=len(ids), ids_match_arrow_and_labels=bool(ok)))
            print(checks[-1], flush=True)
    pd.DataFrame(checks).to_csv(S.OUT_DIR / "03_embedding_row_checks.csv", index=False)
    if not all(c["ids_match_arrow_and_labels"] for c in checks):
        raise SystemExit("embedding row order check failed")


if __name__ == "__main__":
    main()
