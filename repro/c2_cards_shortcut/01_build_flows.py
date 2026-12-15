"""C2-1: netFound stages 1-3 for the three runs, mapped to C0 obs_idx and compared with C1.

  inputs : C1 view pcaps (data/derived/c1_cards_coverage/<view>/input/<stem>.pcap, read-only), sha256 == C1 manifest
  1      : pre_process_src/1_filter <input> <filtered/stem.pcap>          -> byte-identical to C1 <view>/nf/filtered
  2 fix  : cc_common.split_connections (C1 splitter, no file re-open)     -> V2 and V1
  2 orig : pre_process_src/2_pcap_splitting.sh (PcapSplitter)             -> V2 only
  3      : pre_process_src/3_extract_fields.sh <split> <extracted> ""     -> V2 fix / V2 orig byte-identical to C1
                                                                             V2/nf_fixsplit/extracted, V2/nf/extracted
Mapping per flow file: filtered records (file order) -> input records (KeyIndex FIFO) -> C0 obs_idx. The extracted
records must be a prefix of the flow file (timestamp, address 32-bit prefix and ports equal the frame bytes, as C1).
Split-substitution check (V2): in traces where PcapSplitter wrote every packet, both splitters must give the same
partition of packets into flows.
Outputs: <run>/map/<stem>_flows.parquet, <stem>_rec.npz; results 01_flow_checks.csv, 01_flow_summary.csv.
"""
import filecmp
import importlib
import json
import os
import shutil
import subprocess
import sys
from multiprocessing import Pool

import numpy as np
import pandas as pd

import c2_common as S

K = S.K
M3 = importlib.import_module("03_netfound_map")      # C1: read_extracted(), expected_fields()


def run(cmd, env=None):
    print("[run]", " ".join(map(str, cmd))[:300], flush=True)
    r = subprocess.run(list(map(str, cmd)), capture_output=True, text=True, env=env)
    if r.returncode != 0:
        sys.exit(f"command failed ({r.returncode}):\n{r.stderr[-3000:]}")
    return r


def filtered(view, stem):
    return S.d(view, "filtered", f"{stem}.pcap")


def do_filter(args):
    view, stem = args
    r = run([S.PRE / "1_filter", K.input_path(view, stem), filtered(view, stem)])
    same = filecmp.cmp(filtered(view, stem), K.vdir(view, "nf", "filtered", f"{stem}.pcap"), shallow=False)
    return dict(view=view, run="*", stem=stem, stage="1 filter", check="byte-identical to C1 <view>/nf/filtered",
                ok=bool(same), detail=r.stderr.strip()[-200:])


def do_split_fix(args):
    view, stem = args
    flow, pos, names = K.split_connections(filtered(view, stem), S.rdir(view, "fix", "split", stem), stem)
    np.savez(S.rdir(view, "fix", "map", f"{stem}_split.npz"), flow=flow, pos=pos)
    (S.rdir(view, "fix", "map", f"{stem}_split_names.json")).write_text(json.dumps(names))
    return stem, len(flow), len(names)


def map_stem(args):
    view, run_, stem = args
    obs = np.load(K.map_path(view, stem))["obs_idx"]
    ki = K.KeyIndex(K.input_path(view, stem))
    s1 = ki.take(filtered(view, stem))                     # input record index of every filtered record
    frames = list(K.iter_pcap(filtered(view, stem)))
    if run_ == "fix":
        z = dict(np.load(S.rdir(view, "fix", "map", f"{stem}_split.npz")))
        names = json.loads(S.rdir(view, "fix", "map", f"{stem}_split_names.json").read_text())
        order = np.lexsort((z["pos"], z["flow"]))
        bounds = np.searchsorted(z["flow"][order], np.arange(len(names) + 1))
        members = [order[bounds[i]:bounds[i + 1]] for i in range(len(names))]
        not_written = 0
    else:
        kf = K.KeyIndex(filtered(view, stem))
        files = sorted(S.rdir(view, run_, "split", stem).glob("*.pcap"))
        names = [f.name for f in files]
        members = [kf.take(f) for f in files]
        not_written = kf.unused()
    allm = np.concatenate(members) if members else np.zeros(0, np.int64)
    if len(allm) != len(np.unique(allm)) or len(allm) + not_written != len(frames) or (run_ == "fix" and not_written):
        raise RuntimeError(f"{view}/{run_}/{stem}: flow files do not map 1:1 to filtered records")
    ext_dir = S.rdir(view, run_, "extracted", stem)
    ext_by = {}
    for p in ext_dir.iterdir():
        ext_by.setdefault(p.name.rsplit(".", 1)[0], []).append(p)
    multi = sum(len(v) > 1 for v in ext_by.values())
    name_set = set(names)
    orphan = sum(1 for k in ext_by if k not in name_set)
    rows, rec_flat, rec_off, mem_flat, mem_off = [], [], [0], [], [0]
    prefix_bad = field_bad = 0
    for fi, (name, mem) in enumerate(zip(names, members)):
        cands = ext_by.get(name, [])
        proto, recs, tail = (None, [], 0) if not cands else M3.read_extracted(cands[0])
        prefix_bad += int(tail != 0 or len(recs) > len(mem))
        k = min(len(recs), len(mem))
        for j in range(k):
            ts, cl, wl, fr = frames[mem[j]]
            r = recs[j]
            if r[0] != ts:
                prefix_bad += 1
                break
            exp = M3.expected_fields(fr)
            if (r[1], r[2]) != exp[:2] or (proto != 1 and (r[3], r[4]) != exp[2:]):
                field_bad += 1
        rows.append(dict(flow=fi, file=name, extracted=cands[0].name if cands else "",
                         proto=-1 if proto is None else int(proto), packets=len(mem), records=k,
                         first_obs=int(obs[s1[mem[0]]]) if len(mem) else -1))
        rec_flat.append(obs[s1[mem[:k]]])
        rec_off.append(rec_off[-1] + k)
        mem_flat.append(obs[s1[mem]])
        mem_off.append(mem_off[-1] + len(mem))
    md = S.rdir(view, run_, "map")
    pd.DataFrame(rows).to_parquet(md / f"{stem}_flows.parquet", index=False)
    np.savez(md / f"{stem}_rec.npz", rec=np.concatenate(rec_flat) if rec_flat else np.zeros(0, np.int64),
             rec_off=np.asarray(rec_off, np.int64), mem=np.concatenate(mem_flat) if mem_flat else np.zeros(0, np.int64),
             mem_off=np.asarray(mem_off, np.int64))
    checks = [dict(view=view, run=run_, stem=stem, stage="2 split", check="flow files map 1:1 to filtered records",
                   ok=True, detail=f"flow files {len(names):,}, filtered {len(frames):,}, not written {not_written:,}"),
              dict(view=view, run=run_, stem=stem, stage="3 extract",
                   check="records = prefix of flow file (ts), addr32/ports equal frame bytes; <= 1 extracted file per flow file",
                   ok=bool(prefix_bad == 0 and field_bad == 0 and multi == 0 and orphan == 0),
                   detail=f"records {sum(r['records'] for r in rows):,}, prefix errors {prefix_bad}, field mismatches {field_bad}, "
                          f"multi {multi}, orphan {orphan}")]
    c1 = {("V2", "fix"): K.vdir("V2", "nf_fixsplit", "extracted", stem),
          ("V2", "orig"): K.vdir("V2", "nf", "extracted", stem)}.get((view, run_))
    if c1 is not None:
        mine = sorted(p.name for p in ext_dir.iterdir())
        theirs = sorted(p.name for p in c1.iterdir())
        same = mine == theirs and all(filecmp.cmp(ext_dir / n, c1 / n, shallow=False) for n in mine)
        checks.append(dict(view=view, run=run_, stem=stem, stage="3 extract", check="byte-identical to C1 extracted files",
                           ok=bool(same), detail=f"files {len(mine):,} / C1 {len(theirs):,}"))
    summ = dict(view=view, run=run_, stem=stem, input_records=len(obs), filtered=len(frames), not_written=int(not_written),
                flow_files=len(names), extracted_files=sum(1 for r in rows if r["extracted"]),
                extracted_records=int(sum(r["records"] for r in rows)))
    return checks, summ


def partition_check(stem):
    """V2: where PcapSplitter wrote every packet, the two splitters must partition packets identically."""
    a = dict(np.load(S.rdir("V2", "fix", "map", f"{stem}_rec.npz")))
    b = dict(np.load(S.rdir("V2", "orig", "map", f"{stem}_rec.npz")))
    part = lambda z: sorted(tuple(sorted(z["mem"][z["mem_off"][i]:z["mem_off"][i + 1]].tolist()))
                            for i in range(len(z["mem_off"]) - 1))
    return stem, part(a) == part(b)


def main():
    env = dict(os.environ, PATH=f"{S.PCAPPP_BIN}:{os.environ['PATH']}")
    tr = S.traces()
    stems = list(tr.stem)
    c1in = {(r["view"], r["stem"]): r["sha256"] for r in json.loads(S.C1_MANIFEST.read_text())["inputs"]}
    checks, summ = [], []
    for view in ("V2", "V1"):
        for s in stems:
            ok = S.CC.sha256(K.input_path(view, s)) == c1in[(view, s)]
            checks.append(dict(view=view, run="*", stem=s, stage="0 input", check="sha256 == C1 manifest", ok=bool(ok), detail=""))
        if not all(c["ok"] for c in checks):
            sys.exit("input pcap differs from the C1 manifest")
        if S.d(view).exists():
            shutil.rmtree(S.d(view))          # this step's own derived outputs only
        S.d(view, "filtered").mkdir(parents=True)
        for run_ in ("fix", "orig") if view == "V2" else ("fix",):
            S.rdir(view, run_, "map").mkdir(parents=True)
    with Pool(16) as p:
        checks += p.map(do_filter, [(v, s) for v in ("V2", "V1") for s in stems])
    with Pool(8) as p:
        for v in ("V2", "V1"):
            for s, n, f in p.imap_unordered(do_split_fix, [(v, s) for s in stems]):
                print(f"[split fix] {v} {s}: {n:,} packets -> {f:,} files", flush=True)
    for v in ("V2", "V1"):
        run([S.PRE / "3_extract_fields.sh", S.rdir(v, "fix", "split"), S.rdir(v, "fix", "extracted"), ""], env)
    run([S.PRE / "2_pcap_splitting.sh", S.d("V2", "filtered"), S.rdir("V2", "orig", "split")], env)
    run([S.PRE / "3_extract_fields.sh", S.rdir("V2", "orig", "split"), S.rdir("V2", "orig", "extracted"), ""], env)
    jobs = [(v, r, s) for v, r in S.RUNS for s in stems]
    with Pool(S.NPROC) as p:
        for ch, sm in p.imap_unordered(map_stem, jobs):
            checks += ch
            summ.append(sm)
            print("[map]", sm["view"], sm["run"], sm["stem"], [c["ok"] for c in ch], flush=True)
    summ = pd.DataFrame(summ).sort_values(["view", "run", "stem"])
    full = summ[(summ.view == "V2") & (summ.run == "orig") & (summ.not_written == 0)].stem.tolist()
    with Pool(8) as p:
        res = dict(p.map(partition_check, full))
    for s in full:
        checks.append(dict(view="V2", run="fix vs orig", stem=s, stage="2 split",
                           check="same packet partition into flows as PcapSplitter (traces where it wrote every packet)",
                           ok=bool(res[s]), detail=""))
    ch = pd.DataFrame(checks).sort_values(["view", "run", "stem", "stage"], kind="stable")
    S.OUT_DIR.mkdir(parents=True, exist_ok=True)
    ch.to_csv(S.OUT_DIR / "01_flow_checks.csv", index=False)
    summ.to_csv(S.OUT_DIR / "01_flow_summary.csv", index=False)
    print(ch.groupby(["view", "run", "stage", "check"]).ok.agg(["sum", "count"]).to_string())
    if not ch.ok.all():
        print(ch[~ch.ok].to_string())
        sys.exit("flow checks failed")


if __name__ == "__main__":
    main()
