"""Run netFound stages 2-4 with the ORIGINAL scripts on the step-1 filter output.

  2  pre_process_src/2_pcap_splitting.sh <filtered> <split>          (PcapSplitter -m connection)
  3  pre_process_src/3_extract_fields.sh <split> <extracted> ""      (as scripts/preprocess_data.py, no tcp options)
  4  python pre_process_src/Tokenize.py --conf_file configs/DefaultConfigNoTCPOptions.json
         --input_dir <extracted/stem> --output_dir <shards> [variant limits] [--label RESERVED_FILENAME]

Only `/usr/local/pcapplusplus/bin` is prepended to PATH (PcapSplitter is not on PATH by default).
This step's own derived directory is recreated on every run so outputs never mix with older runs.
"""
import json
import os
import shutil
import subprocess
import sys

import fn_common as F


def run(cmd, env=None):
    print("[run]", " ".join(map(str, cmd)), flush=True)
    r = subprocess.run(list(map(str, cmd)), capture_output=True, text=True, env=env)
    if r.returncode != 0:
        sys.exit(f"command failed ({r.returncode}):\n{r.stderr[-3000:]}")
    return r


def main():
    F.OUT_DIR.mkdir(parents=True, exist_ok=True)
    step1 = json.loads((F.PROJECT_ROOT / "results/01_coverage/manifest.json").read_text())["intermediate_files"]
    env = dict(os.environ, PATH=f"{F.PCAPPP_BIN}:{os.environ['PATH']}")
    log = {}
    for dump in F.DUMPS:
        src = F.K1.filtered_pcap_path(dump)
        rel = str(src.relative_to(F.PROJECT_ROOT))
        if F.C.sha256(src) != step1[rel]["sha256"]:
            sys.exit(f"{rel}: sha256 differs from results/01_coverage/manifest.json")
        if F.d(dump).exists():
            shutil.rmtree(F.d(dump))           # this step's own derived outputs only
        F.filtered_dir(dump).mkdir(parents=True)
        dst = F.filtered_dir(dump) / f"{F.STEM[dump]}.pcap"
        os.link(src, dst)                      # hard link: `find -type f` in the .sh scripts must see it
        run([F.PRE / "2_pcap_splitting.sh", F.filtered_dir(dump), F.d(dump, "split")], env)
        r3 = run([F.PRE / "3_extract_fields.sh", F.d(dump, "split"), F.d(dump, "extracted"), ""], env)
        entry = dict(stage3_stderr=r3.stderr.strip()[-5000:])
        for variant, lim in F.VARIANTS.items():
            for labelled in ((True, False) if variant == "default" else (True,)):
                out = F.shards_dir(dump, variant, labelled)
                out.mkdir(parents=True)
                cmd = [F.PYTHON, F.PRE / "Tokenize.py", "--conf_file", F.CONF, "--input_dir", F.extracted_dir(dump),
                       "--output_dir", out, "--flow_size_limit", lim["flow_size_limit"],
                       "--burst_size_limit", lim["burst_size_limit"], "--burst_split_border", lim["burst_split_border"],
                       "--logger_file", F.d(dump, f"tokenizer_{variant}_{'label' if labelled else 'nolabel'}.log")]
                if labelled:
                    cmd += ["--label", "RESERVED_FILENAME"]
                r4 = run(cmd, env)
                entry[f"stage4_{variant}_{'label' if labelled else 'nolabel'}_stdout_errors"] = \
                    [l for l in r4.stdout.splitlines() if l.startswith("Error") or "Unexpected" in l or "inputfile" in l]
        log[dump] = entry
    F.write_json(F.OUT_DIR / "01_stage_run_log.json", log)
    print("[done] stages 2-4", flush=True)


if __name__ == "__main__":
    main()
