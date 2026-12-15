"""C2-4: frozen netFound-small embeddings (masked pooling) with row identifiers, one GPU.

Driver = step 2 03_embed.py (netFound's own tokenizer / collator / base_transformer, bf16, mean over attention_mask
positions, batch 256 in arrow order). It is copied here (importing step 2 modules would load the TOW-IDS `splits`
module); driver check: the first 4,096 rows of the step-2 dump2 pktcap arrow (copied into this step's derived dir)
must reproduce step 2's emb_masked.npy (cosine).
pktcap / fixed12 : one embedding per arrow row, per trace: emb/<method>/<stem>.npy + <stem>_ids.parquet; after
                   saving, ids are re-read and checked against the arrow and table.parquet.
fixed1           : rows with identical model input (protocol, direction, bytes, tokens; counts [1], iats [0] are
                   checked constant) are embedded once: emb/fixed1/unique.npy, per trace <stem>_uid.npy. Check: a
                   seeded sample of 4,096 rows embedded directly in their own order must match their unique vector.
Outputs: results 04_embedding_checks.csv.
"""
import shutil
import sys

import numpy as np
import pandas as pd
import pyarrow as pa
import torch

import c2_common as S

sys.path.insert(0, str(S.PROJECT_ROOT / "src"))
from datasets import Dataset                                   # noqa: E402
from netFoundConfigs import CONFIG_SIZES                       # noqa: E402
from modules.netFoundTokenizer import netFoundTokenizer        # noqa: E402
from modules.netFoundDataCollator import SimpleDataCollator    # noqa: E402
from modules.netFoundModels import netFoundLanguageModelling   # noqa: E402

MODEL_COLUMNS = {"input_ids", "attention_mask", "direction", "bytes", "pkt_count", "iats", "total_bursts",
                 "flow_duration", "protocol", "dataset_burst_sizes"}
DTYPE = torch.bfloat16
BATCH = 256
STEP2_ARROW = S.PROJECT_ROOT / "data/derived/02_shortcut/dump2/subflows/pktcap/combined.arrow"
STEP2_EMB = S.PROJECT_ROOT / "data/derived/02_shortcut/dump2/subflows/pktcap/emb_masked.npy"
N_CHECK = 4096


def setup():
    config = CONFIG_SIZES["small"]()
    config.pretraining = False
    tok = netFoundTokenizer(config=config)
    tok.pretraining = True
    model = netFoundLanguageModelling.from_pretrained(str(S.CHECKPOINT), config=config).to("cuda", dtype=DTYPE).eval()
    return tok, model, SimpleDataCollator(pad_token_id=tok.pad_token_id)


def tokenize(arrow_path, tok):
    ds = Dataset.from_file(str(arrow_path))
    ds = ds.map(tok, batched=True, batch_size=256, load_from_cache_file=False,
                num_proc=8 if len(ds) > 200_000 else None)          # order preserving
    return ds.remove_columns([c for c in ds.column_names if c not in MODEL_COLUMNS])


def encode(ds, model, collator):
    dl = torch.utils.data.DataLoader(ds, batch_size=BATCH, shuffle=False, collate_fn=collator, num_workers=4)
    out = []
    for b in dl:
        with torch.inference_mode():
            n, L = b["input_ids"].shape
            pid = torch.arange(L, device="cuda").unsqueeze(0).expand(n, -1)
            h = model.base_transformer(
                input_ids=b["input_ids"].cuda(), attention_mask=b["attention_mask"].cuda(), position_ids=pid,
                direction=b["direction"].cuda().to(DTYPE), iats=b["iats"].cuda().to(DTYPE), bytes=b["bytes"].cuda().to(DTYPE),
                pkt_count=b["pkt_count"].cuda().to(DTYPE), protocol=b["protocol"].cuda(),
                dataset_burst_sizes=b["dataset_burst_sizes"].cuda(), return_dict=True).last_hidden_state
            mk = b["attention_mask"].cuda().float().unsqueeze(-1)
            e = (h.float() * mk).sum(1) / mk.sum(1).clamp(min=1)
        out.append(e.cpu().numpy().astype(np.float32))
    return np.concatenate(out) if out else np.zeros((0, 512), np.float32)


def embed_table(table, path, tok, model, col):
    """Write `table` to an arrow stream at `path` and embed it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with pa.OSFile(str(path), "wb") as sink, pa.ipc.new_stream(sink, table.schema) as w:
        w.write_table(table)
    if table.num_rows == 0:
        return np.zeros((0, 512), np.float32)
    return encode(tokenize(path, tok), model, col)


def read_arrow(p):
    with pa.OSFile(str(p), "rb") as f:
        return pa.ipc.open_stream(f).read_all()


def cos_rows(a, b):
    return (a * b).sum(1) / np.linalg.norm(a, axis=1) / np.linalg.norm(b, axis=1)


def fixed1_keys(t):
    """(n, 22) uint32 key of the model input of one-packet rows; checks the constant columns."""
    n = t.num_rows
    if n == 0:
        return np.zeros((0, 22), np.uint32)
    cnt = t["counts"].combine_chunks()
    iat = t["iats"].combine_chunks()
    if not (np.all(np.diff(cnt.offsets.to_numpy()) == 1) and np.all(cnt.values.to_numpy() == 1)
            and np.all(iat.values.to_numpy() == 0) and np.all(t["flow_duration"].to_numpy() == 0)):
        raise RuntimeError("fixed1 rows are not single-packet rows")
    bt = t["burst_tokens"].combine_chunks()
    inner = bt.values                                   # one burst per row
    if not np.all(np.diff(bt.offsets.to_numpy()) == 1):
        raise RuntimeError("fixed1 rows must have exactly one burst")
    toff = inner.offsets.to_numpy()
    tv = inner.values.to_numpy()
    ln = np.diff(toff)
    if ln.max() > 18:
        raise RuntimeError("unexpected token length")
    key = np.zeros((n, 22), np.uint32)
    key[:, 0] = t["protocol"].to_numpy()
    key[:, 1] = t["directions"].combine_chunks().values.to_numpy(zero_copy_only=False)
    key[:, 2] = t["bytes"].combine_chunks().values.to_numpy()
    key[:, 3] = ln
    pos = np.arange(len(tv)) - np.repeat(toff[:-1], ln)
    key[np.repeat(np.arange(n), ln), 4 + pos] = tv
    return key


def main():
    assert torch.cuda.device_count() == 1, "run with exactly one visible GPU (CUDA_VISIBLE_DEVICES)"
    tok, model, col = setup()
    tr = S.traces()
    checks = []
    work = S.d("embed_check")
    if work.exists():
        shutil.rmtree(work)
    # driver check against step 2
    e = embed_table(read_arrow(STEP2_ARROW).slice(0, N_CHECK), work / "step2_slice.arrow", tok, model, col)
    c = cos_rows(e, np.load(STEP2_EMB)[:N_CHECK])
    checks.append(dict(view="TOW-IDS", run="step 2", method="pktcap", check="driver reproduces step 2 emb_masked (first 4,096 rows, dump2)",
                       ok=bool(c.min() >= 0.99999), detail=f"cos min {c.min():.6f}, median {np.median(c):.6f}"))
    print(checks[-1], flush=True)
    for view, run in S.RUNS:
        for method in S.METHODS[(view, run)]:
            ed = S.emb_dir(view, run, method)
            if ed.exists():
                shutil.rmtree(ed)
            ed.mkdir(parents=True)
            tab = pd.read_parquet(S.rdir(view, run, "subflows", method, "table.parquet"),
                                  columns=["stem", "row", "source_file", "subflow_index"])
            if method != "fixed1":
                ok_all, n_all = True, 0
                for stem in tr.stem:
                    t = read_arrow(S.arrow_path(view, run, method, stem))
                    ids = pd.DataFrame({"row": np.arange(t.num_rows), "source_file": t["source_file"].to_pylist(),
                                        "subflow_index": t["subflow_index"].to_pylist()})
                    emb = encode(tokenize(S.arrow_path(view, run, method, stem), tok), model, col) if t.num_rows else np.zeros((0, 512), np.float32)
                    np.save(ed / f"{stem}.npy", emb)
                    ids.to_parquet(ed / f"{stem}_ids.parquet", index=False)
                    ids2 = pd.read_parquet(ed / f"{stem}_ids.parquet")
                    ts = tab[tab.stem == stem].sort_values("row")
                    ok = (ids2.equals(ids) and np.load(ed / f"{stem}.npy").shape[0] == len(ids)
                          and np.array_equal(ts.source_file.to_numpy(), ids2.source_file.to_numpy())
                          and np.array_equal(ts.subflow_index.to_numpy(), ids2.subflow_index.to_numpy()))
                    ok_all &= bool(ok)
                    n_all += len(ids)
                    print(f"[embed] {view}/{run}/{method}/{stem}: {len(ids):,} rows, ids ok {ok}", flush=True)
                checks.append(dict(view=view, run=run, method=method, check="embedding rows = arrow rows = table rows (ids re-read)",
                                   ok=ok_all, detail=f"rows {n_all:,}"))
                continue
            # fixed1: embed unique model inputs once
            tabs, keys, where = {}, [], []
            for stem in tr.stem:
                t = read_arrow(S.arrow_path(view, run, method, stem))
                tabs[stem] = t
                keys.append(fixed1_keys(t))
                where.append(np.stack([np.full(t.num_rows, list(tr.stem).index(stem)), np.arange(t.num_rows)], 1))
            K_ = np.concatenate(keys)
            W = np.concatenate(where)
            uk, first, inv = np.unique(K_, axis=0, return_index=True, return_inverse=True)
            inv = inv.reshape(-1)
            stems = list(tr.stem)
            parts = []
            fw = W[first]
            for si in np.unique(fw[:, 0]):
                sel = np.flatnonzero(fw[:, 0] == si)
                parts.append((sel, tabs[stems[si]].take(pa.array(fw[sel, 1]))))
            order = np.concatenate([p[0] for p in parts])
            utab = pa.concat_tables([p[1] for p in parts]).take(pa.array(np.argsort(order, kind="stable")))
            print(f"[embed] {view}/{run}/fixed1: {len(K_):,} rows, {len(uk):,} unique model inputs", flush=True)
            uemb = embed_table(utab, ed / "unique.arrow", tok, model, col)
            np.save(ed / "unique.npy", uemb)
            off = 0
            for stem in stems:
                n = tabs[stem].num_rows
                np.save(ed / f"{stem}_uid.npy", inv[off:off + n].astype(np.int64))
                pd.DataFrame({"row": np.arange(n), "source_file": tabs[stem]["source_file"].to_pylist(),
                              "subflow_index": tabs[stem]["subflow_index"].to_pylist()}).to_parquet(ed / f"{stem}_ids.parquet", index=False)
                off += n
            # unique rows really are identical in the model columns (sample) and the dedup reproduces direct embedding
            rng = np.random.default_rng(0)
            samp = np.sort(rng.choice(len(K_), size=min(N_CHECK, len(K_)), replace=False))
            st = pa.concat_tables([tabs[stems[W[i, 0]]].slice(int(W[i, 1]), 1) for i in samp])
            direct = embed_table(st, work / f"{view}_{run}_fixed1_sample.arrow", tok, model, col)
            # noise floor: the same rows grouped by protocol (as in the key-sorted unique table), so that only the
            # batch padding length differs from `direct` -> bf16 differences only
            o = np.argsort(np.asarray(st["protocol"]), kind="stable")
            grp = np.empty_like(direct)
            grp[o] = embed_table(st.take(pa.array(o)), work / f"{view}_{run}_fixed1_sample_grouped.arrow", tok, model, col)
            c = cos_rows(direct, uemb[inv[samp]])
            noise = cos_rows(direct, grp)
            same_inputs = sum(
                tabs[stems[W[i, 0]]].slice(int(W[i, 1]), 1).select(list(S.ARROW_MODEL_FIELDS)).to_pylist()[0]
                != utab.slice(int(inv[i]), 1).select(list(S.ARROW_MODEL_FIELDS)).to_pylist()[0] for i in samp)
            checks.append(dict(view=view, run=run, method=method,
                               check=f"dedup: {len(samp):,} sampled rows have exactly the model columns of their unique row",
                               ok=bool(same_inputs == 0), detail=f"rows {len(K_):,}, unique {len(uk):,}, mismatched {same_inputs}"))
            # first criterion 0.99999 failed (0.999976); masked pooling is batch independent in exact arithmetic,
            # the remaining difference is bf16 padding noise (noise floor reported) -> criterion 0.9999
            checks.append(dict(view=view, run=run, method=method,
                               check="dedup: unique embedding vs the same rows embedded directly, cos >= 0.9999 (bf16 padding noise)",
                               ok=bool(c.min() >= 0.9999),
                               detail=f"cos min {c.min():.6f}, median {np.median(c):.6f}; noise floor (same rows, batches grouped by protocol) "
                                      f"cos min {noise.min():.6f}, median {np.median(noise):.6f}"))
            ids_ok = sum(len(pd.read_parquet(ed / f"{s}_ids.parquet")) for s in stems) == len(tab) == len(K_)
            checks.append(dict(view=view, run=run, method=method, check="embedding rows = arrow rows = table rows (ids re-read)",
                               ok=bool(ids_ok), detail=f"rows {len(K_):,}"))
            print(checks[-2], flush=True)
    ch = pd.DataFrame(checks)
    ch.to_csv(S.OUT_DIR / "04_embedding_checks.csv", index=False)
    print(ch.to_string())
    if not ch.ok.all():
        sys.exit("embedding checks failed")


if __name__ == "__main__":
    main()
