"""Run the ORIGINAL netFound preprocessing on the C1 inputs, per view.

  1  pre_process_src/1_filter <input> <filtered/stem.ext>               (same call as 1_filter.sh, no time shift)
  2  pre_process_src/2_pcap_splitting.sh <filtered> <split>             (PcapSplitter -m connection)
  3  pre_process_src/3_extract_fields.sh <split> <extracted> ""         (as scripts/preprocess_data.py, no tcp options)
  4  python pre_process_src/Tokenize.py --conf_file configs/DefaultConfigNoTCPOptions.json
         --input_dir <extracted/stem> --output_dir <shards/variant/stem> [limits] --label RESERVED_FILENAME
     V2 default is run a second time without --label to check that the option changes only `labels`.
     V0 (diagnostic) runs the default variant only.
Only PCAPPLUSPLUS_BIN is prepended to PATH. The nf/ directory of each view is recreated on every run.
"""
import os
import shutil
import subprocess
import sys

import cc_common as K


def run(cmd, env=None):
    print("[run]", " ".join(map(str, cmd))[:300], flush=True)
    r = subprocess.run(list(map(str, cmd)), capture_output=True, text=True, env=env)
    if r.returncode != 0:
        sys.exit(f"command failed ({r.returncode}):\n{r.stderr[-3000:]}")
    return r


def nf(view, *parts):
    return K.vdir(view, "nf", *parts)


def variants(view):
    return ("default",) if view == "V0" else tuple(K.VARIANTS)


def shards_dir(view, variant, stem, labelled=True):
    return nf(view, "shards", f"{variant}_{'label' if labelled else 'nolabel'}", stem)


def main():
    env = dict(os.environ, PATH=f"{K.PCAPPP_BIN}:{os.environ['PATH']}")
    tr = K.traces()
    log = []
    for view in K.VIEWS:
        stems = [r.stem for r in tr.itertuples() if view in K.views_of(r)]
        if nf(view).exists():
            shutil.rmtree(nf(view))
        nf(view, "filtered").mkdir(parents=True)
        for s in stems:
            src = K.input_path(view, s)
            r1 = run([K.PRE / "1_filter", src, nf(view, "filtered", src.name)])
            log.append(dict(view=view, stem=s, stage="1_filter", stderr=r1.stderr.strip()[-2000:]))
        run([K.PRE / "2_pcap_splitting.sh", nf(view, "filtered"), nf(view, "split")], env)
        r3 = run([K.PRE / "3_extract_fields.sh", nf(view, "split"), nf(view, "extracted"), ""], env)
        stderr3 = r3.stderr.splitlines()
        log.append(dict(view=view, stem="*", stage="3_extract", stderr_lines=len(stderr3),
                        stderr_head="\n".join(stderr3[:20])))
        for s in stems:
            for variant in variants(view):
                for labelled in ((True, False) if (view, variant) == ("V2", "default") else (True,)):
                    lim = K.VARIANTS[variant]
                    out = shards_dir(view, variant, s, labelled)
                    out.mkdir(parents=True)
                    cmd = [K.PYTHON, K.PRE / "Tokenize.py", "--conf_file", K.CONF,
                           "--input_dir", nf(view, "extracted", s), "--output_dir", out,
                           "--flow_size_limit", lim["flow_size_limit"], "--burst_size_limit", lim["burst_size_limit"],
                           "--burst_split_border", lim["burst_split_border"],
                           "--logger_file", nf(view, f"tokenizer_{s}_{variant}_{'label' if labelled else 'nolabel'}.log")]
                    if labelled:
                        cmd += ["--label", "RESERVED_FILENAME"]
                    r4 = run(cmd, env)
                    errs = [l for l in r4.stdout.splitlines() if l.startswith("Error") or "Unexpected" in l or "inputfile" in l]
                    log.append(dict(view=view, stem=s, stage=f"4_tokenize_{variant}_{'label' if labelled else 'nolabel'}",
                                    stdout_error_lines=len(errs), stdout_error_head="\n".join(errs[:5])))
    K.write_json(K.OUT_DIR / "02_netfound_run_log.json", log)
    print("[done] netFound stages 1-4", flush=True)


if __name__ == "__main__":
    main()
