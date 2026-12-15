"""C2b-1: why does the C2 fixed1 dedup check reach only cos 0.999976 (padding length vs bf16 precision)?

Sample: the same 4,096 rows as the C2 check (04_embed.py: rng = default_rng(0), choice over the concatenation of
the V2 fix fixed1 arrows in stem order, sorted). fixed1 rows have exactly one burst of one packet, so the only
thing a batch changes for a row is the padded burst width (collator: max burst size in the batch + 1, netFoundDataCollator.py:172)
and the batch size. Every row is embedded (masked pooling, frozen netFound-small, the C2 driver) under:
  bs1          : alone (batch size 1, no padding)                                 run twice -> determinism
  pair_self    : [row, copy of row]           batch 2, same width as alone        -> batch-size effect only
  pair_long    : [row, longest row in sample] batch 2, padded to the longest width -> + padding effect
  c2_direct    : batch 256 in sample order (the C2 "direct" embedding; mixed protocols, padded to the longest)
  c2_grouped   : batch 256 after a stable sort by protocol (the C2 "noise floor")
each in bf16 (as C2) and fp32 (same weights cast to float32, inputs float32).
Comparisons (cosine per row): see 01_tolerance.csv. Nothing about the main C2 results is changed.
Outputs: results 01_tolerance.csv, 01_sample.csv; data/derived/c2b_fixed1_tolerance/emb_<dtype>_<cond>.npy.
"""
import importlib
import sys

import numpy as np
import pandas as pd
import pyarrow as pa
import torch

import fc_common as F
import c2_common as S

EMB = importlib.import_module("04_embed")
sys.path.insert(0, str(S.PROJECT_ROOT / "src"))
from netFoundConfigs import CONFIG_SIZES                       # noqa: E402
from modules.netFoundTokenizer import netFoundTokenizer        # noqa: E402
from modules.netFoundDataCollator import SimpleDataCollator    # noqa: E402
from modules.netFoundModels import netFoundLanguageModelling   # noqa: E402


def setup(dtype):
    config = CONFIG_SIZES["small"]()
    config.pretraining = False
    tok = netFoundTokenizer(config=config)
    tok.pretraining = True
    model = netFoundLanguageModelling.from_pretrained(str(S.CHECKPOINT), config=config).to("cuda", dtype=dtype).eval()
    return tok, model, SimpleDataCollator(pad_token_id=tok.pad_token_id)


def forward(model, b, dtype):
    """= C2 04_embed.encode body (masked pooling), with the dtype as a parameter."""
    with torch.inference_mode():
        n, L = b["input_ids"].shape
        pid = torch.arange(L, device="cuda").unsqueeze(0).expand(n, -1)
        h = model.base_transformer(
            input_ids=b["input_ids"].cuda(), attention_mask=b["attention_mask"].cuda(), position_ids=pid,
            direction=b["direction"].cuda().to(dtype), iats=b["iats"].cuda().to(dtype), bytes=b["bytes"].cuda().to(dtype),
            pkt_count=b["pkt_count"].cuda().to(dtype), protocol=b["protocol"].cuda(),
            dataset_burst_sizes=b["dataset_burst_sizes"].cuda(), return_dict=True).last_hidden_state
        mk = b["attention_mask"].cuda().float().unsqueeze(-1)
        return ((h.float() * mk).sum(1) / mk.sum(1).clamp(min=1)).cpu().numpy().astype(np.float32), L


def sample_table():
    tr = S.traces()
    stems = list(tr.stem)
    counts = []
    for s in stems:
        with pa.OSFile(str(S.arrow_path("V2", "fix", "fixed1", s)), "rb") as f:
            counts.append(sum(b.num_rows for b in pa.ipc.open_stream(f)))
    total = int(np.sum(counts))
    rng = np.random.default_rng(0)
    samp = np.sort(rng.choice(total, size=min(EMB.N_CHECK, total), replace=False))
    off = np.concatenate([[0], np.cumsum(counts)])
    parts, meta = [], []
    for si, s in enumerate(stems):
        sel = samp[(samp >= off[si]) & (samp < off[si + 1])] - off[si]
        if len(sel):
            t = EMB.read_arrow(S.arrow_path("V2", "fix", "fixed1", s))
            parts.append(t.take(pa.array(sel)))
            meta += [(s, int(r)) for r in sel]
    return pa.concat_tables(parts), pd.DataFrame(meta, columns=["stem", "row"]), total


def main():
    F.OUT_DIR.mkdir(parents=True, exist_ok=True)
    F.DERIVED_DIR.mkdir(parents=True, exist_ok=True)
    st, meta, total = sample_table()
    p = F.DERIVED_DIR / "sample.arrow"
    with pa.OSFile(str(p), "wb") as sink, pa.ipc.new_stream(sink, st.schema) as w:
        w.write_table(st)
    n = st.num_rows
    proto = np.asarray(st["protocol"])
    width = np.array([len(x[0]) for x in st["burst_tokens"].to_pylist()])          # tokens of the single burst
    meta = meta.assign(protocol=proto, burst_tokens=width)
    meta.to_csv(F.OUT_DIR / "01_sample.csv", index=False)
    emb = {}
    for dname, dtype in (("bf16", torch.bfloat16), ("fp32", torch.float32)):
        tok, model, col = setup(dtype)
        ds = EMB.tokenize(p, tok)
        rows = [ds[i] for i in range(n)]
        longest = rows[int(np.argmax(width))]
        conds = {"bs1_a": [], "bs1_b": [], "pair_self": [], "pair_long": []}
        widths = {k: [] for k in conds}
        for i in range(n):
            for k, batch in (("bs1_a", [rows[i]]), ("bs1_b", [rows[i]]), ("pair_self", [rows[i], rows[i]]),
                             ("pair_long", [rows[i], longest])):
                e, L = forward(model, col(batch), dtype)
                conds[k].append(e[0])
                widths[k].append(L)
        for k in conds:
            emb[(dname, k)] = np.stack(conds[k])
        o = np.argsort(proto, kind="stable")
        for k, order in (("c2_direct", np.arange(n)), ("c2_grouped", o)):
            out = np.empty((n, 512), np.float32)
            for s in range(0, n, EMB.BATCH):
                idx = order[s:s + EMB.BATCH]
                out[idx] = forward(model, col([rows[i] for i in idx]), dtype)[0]
            emb[(dname, k)] = out
        meta[f"width_alone_{dname}"] = widths["bs1_a"]
        meta[f"width_pair_long_{dname}"] = widths["pair_long"]
        del model
        torch.cuda.empty_cache()
    for (d, k), e in emb.items():
        np.save(F.DERIVED_DIR / f"emb_{d}_{k}.npy", e)
    padded = meta.width_pair_long_bf16.to_numpy() != meta.width_alone_bf16.to_numpy()
    comps = [
        ("determinism", "alone vs alone (repeat)", ("bs1_a",), ("bs1_b",), None),
        ("batch size", "alone vs [row, copy] (same width)", ("bs1_a",), ("pair_self",), None),
        ("padding", "[row, copy] vs [row, longest] (rows whose width grows)", ("pair_self",), ("pair_long",), padded),
        ("padding", "[row, copy] vs [row, longest] (rows already longest width)", ("pair_self",), ("pair_long",), ~padded),
        ("C2 noise floor", "batch 256 sample order vs grouped by protocol", ("c2_direct",), ("c2_grouped",), None),
        ("C2 vs alone", "batch 256 sample order vs alone", ("c2_direct",), ("bs1_a",), None),
    ]
    res = []
    for d in ("bf16", "fp32"):
        for kind, desc, a, b, mask in comps:
            ea, eb = emb[(d, a[0])], emb[(d, b[0])]
            m = np.ones(n, bool) if mask is None else mask
            c = EMB.cos_rows(ea[m], eb[m])
            res.append(dict(dtype=d, effect=kind, comparison=desc, rows=int(m.sum()), cos_min=float(c.min()),
                            cos_median=float(np.median(c)), one_minus_cos_max=float(1 - c.min()),
                            max_abs_diff=float(np.abs(ea[m] - eb[m]).max()), identical_rows=int((ea[m] == eb[m]).all(1).sum())))
    for k in ("bs1_a", "c2_direct"):
        c = EMB.cos_rows(emb[("bf16", k)], emb[("fp32", k)])
        res.append(dict(dtype="bf16 vs fp32", effect="precision", comparison=f"same batching ({k})", rows=n, cos_min=float(c.min()),
                        cos_median=float(np.median(c)), one_minus_cos_max=float(1 - c.min()),
                        max_abs_diff=float(np.abs(emb[("bf16", k)] - emb[("fp32", k)]).max()), identical_rows=0))
    r = pd.DataFrame(res)
    r.to_csv(F.OUT_DIR / "01_tolerance.csv", index=False)
    meta.to_csv(F.OUT_DIR / "01_sample.csv", index=False)
    pd.set_option("display.width", 250)
    print(f"sample rows {n} of {total:,}; protocols {pd.Series(proto).value_counts().to_dict()}; widths {pd.Series(width).value_counts().to_dict()}")
    print(r.to_string())


if __name__ == "__main__":
    main()
