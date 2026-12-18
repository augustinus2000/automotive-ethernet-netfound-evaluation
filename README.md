# Evaluating Frozen netFound-small for Automotive Ethernet Intrusion Detection

[![DOI](https://zenodo.org/badge/doi/10.5281/zenodo.25368636.svg)](https://doi.org/10.5281/zenodo.25368636)

**Input coverage, frozen-model detection, and simple traffic baselines on TOW-IDS and CarDS**

This repository contains the evaluation pipeline, result tables, figures, and the final manuscript of a study that applies a network foundation model (FM) pretrained on general network traffic to automotive Ethernet intrusion detection.

- Paper (14-page manuscript prepared for a graduate course assignment; not submitted for peer review and not formally published): [`paper/frozen-netfound-automotive-ethernet-ids.pdf`](paper/frozen-netfound-automotive-ethernet-ids.pdf)

## Overview

Automotive Ethernet carries camera, infotainment, diagnostic, and service traffic over shared switched links (e.g., IEEE 1722 AVTP streams and SOME/IP services). An attacker who reaches the in-vehicle network can inject, replay, or flood this traffic, so intrusion detection systems (IDSs) for automotive Ethernet are needed. Most existing automotive Ethernet IDSs are designed for, or trained on, in-vehicle traffic.

Network foundation models such as netFound, ET-BERT, YaTC, and NetMamba are pretrained on large amounts of general network traffic and are meant to be reused for downstream tasks. When such a model is moved to a different domain, two questions arise. First, the general-network preprocessing may remove the attack traffic before it reaches the model. Second, a high detection score may come from simple traffic properties rather than from the pretrained representation.

This study examines these questions with:

- **frozen netFound-small**: the public checkpoint, used without any training or fine-tuning on vehicle data;
- a **benign memory bank**: embeddings of benign training subflows, scored by cosine k-nearest-neighbor distance (k = 10);
- two automotive Ethernet datasets: **TOW-IDS** and **CarDS**.

**This is an evaluation study.** It does not propose a new foundation model, a new detector, or a state-of-the-art IDS. The kNN score is a simple probe of the frozen representation.

## Research questions

| | Question |
|---|---|
| **RQ1** | Which original attack packets reach the model input after the FM's preprocessing? |
| **RQ2** | How well does the frozen FM separate and detect the attacks that do reach its input? |
| **RQ3** | How much does the detection performance depend on simple traffic features and on evaluation conditions? |

## Evaluation pipeline

![Fig. 1. Overview of the evaluation methodology](figures/fig1_overview.png)

*Fig. 1 of the paper.*

1. **Input stage (RQ1).** Raw packets pass through the netFound preprocessing: protocol filter, flow splitting, and tokenization. Every original attack packet is traced through each stage, and the percentage still present (the *coverage*) is computed per attack class. Each entire flow is then split into subflows.
2. **Detection stage (RQ2).** Each subflow is encoded by frozen netFound-small. The final-layer hidden states are averaged over non-padding tokens (masked mean pooling, 512 dimensions). The anomaly score is the mean cosine distance to the 10 nearest benign training embeddings (the memory bank). Alarm thresholds are set on benign validation scores for target validation false-positive rates (FPRs) of 0.1% and 1%. Attack labels are not used for embeddings, scores, or thresholds.
3. **Validation stage (RQ3).** The FM scores are compared with simple baselines on the same subflows: packet count, burst-count deviation, a nine-feature metadata Mahalanobis distance, and destination-port novelty. Further checks are packet-count controls (fixed12, fixed1), post-hoc rule diagnostics, and, on CarDS, sensitivity to the choice of benign negatives and to Rx/Tx preprocessing.

![Fig. 2. Default netFound tokenization versus pktcap](figures/fig2_tokenization.png)

*Fig. 2 of the paper.* By default, netFound keeps only the first 12 bursts of each flow. A new burst starts when the gap to the previous packet in the same direction exceeds 10 ms. Attack packets injected later into a long-lived benign connection therefore never reach the model (a). An attack that opens its own flow fills the first bursts and does reach it (c). **pktcap** is an added tokenizer that walks the entire flow in consecutive, non-overlapping windows of up to 12 bursts, so later attack segments are also evaluated (b). It cannot recover packets removed by the protocol filter. The **fixed12** and **fixed1** controls cut flows into inputs of exactly 12 packets and 1 packet. They are used to control for packet count.

## Main results

All numbers below are copied from the paper. Section numbers refer to the paper.

### Input coverage (RQ1, Section III-A)

![Fig. 3. Attack-packet coverage](figures/fig3_coverage.png)

*Fig. 3 of the paper.* On **TOW-IDS**, the netFound protocol filter (TCP, UDP, and ICMP over IP in the public preprocessing code) removed **all** packets of the PTP sync (P_I), frame injection (F_I), and MAC flooding (M_F) attacks. Only CAN DoS (C_D) and CAN replay (C_R) can therefore be evaluated. Under default tokenization, only 0.11% of C_D packets (144 of 126,669) and **0% of C_R packets** reached the input. C_R was injected into 26 existing benign connections whose first 12 bursts contained no attack packets. With pktcap, coverage rose to 100% for C_D and **99.79% for C_R**.

On **CarDS**, the original netFound flow splitter kept only **0.37% of Nmap sA and 12.87% of Nmap sF** packets because of an implementation defect. With a corrected five-tuple splitter (only the splitting step replaced), these rose to 99.98% and 100%. Default tokenization still kept only 0.14% of ReplaceRTP packets, because most of them lie deep inside one long RTP connection. Under corrected-split pktcap, 99.80–100% of the packets of every CarDS attack reached the input.

| TOW-IDS (test interval) | C_D | C_R | P_I | F_I | M_F |
|---|---|---|---|---|---|
| Protocol filter | 100 | 100 | 0 | 0 | 0 |
| Default tokenization | 0.11 | 0 | 0 | 0 | 0 |
| pktcap | 100 | 99.79 | 0 | 0 | 0 |

| CarDS V2 (attack test recordings) | Nmap sS | Nmap sA | Nmap sF | ReplaceRTP | RestAPI |
|---|---|---|---|---|---|
| Flow splitting (original splitter) | 99.80 | 0.37 | 12.87 | 99.88 | 100 |
| Default tokenization (corrected split) | 99.80 | 99.98 | 100 | 0.14 | 100 |
| pktcap (corrected split) | 99.80 | 99.98 | 100 | 99.88 | 100 |

Values are the percentage of original attack packets retained. ET-BERT, YaTC, and NetMamba preprocessing retained almost no attack packets on either dataset (Appendix A of the paper), so detection was evaluated with netFound only.

### Frozen netFound detection (RQ2, Sections III-B and III-C)

![Fig. 4. Subflow-level AUROC of frozen netFound-small](figures/fig4_auroc.png)

*Fig. 4 of the paper.* On **TOW-IDS**, the pooled AUROC over C_D, C_R, and benign test subflows was **0.9928 with pktcap** and 0.9936 with fixed12. On **CarDS** with corrected-split pktcap, the macro AUROC over the five attacks was **0.9384 under evaluation (a)** and **0.9067 under evaluation (b)**. The three Nmap scans reached at least 0.9993. **ReplaceRTP reached only 0.6950 / 0.5427**, although 99.88% of its packets reached the input. Reaching the input and being separated from benign traffic are therefore different outcomes. Evaluation (a) uses all benign test subflows as negatives; evaluation (b) uses only the benign subflows of the same attack recording.

![Fig. 5. Threshold-based detection](figures/fig5_threshold.png)

*Fig. 5 of the paper.* A high AUROC did not guarantee detection at a low false-positive rate. For TOW-IDS C_R with pktcap (AUROC 0.9912), the TPR was **30.22% at a 0.1% target validation FPR** and **95.80% at 1%**. C_D, the Nmap scans, and RestAPI crash were detected at 100% under both targets, but ReplaceRTP stayed at 0.07%. The **test benign FPR exceeded its validation target in every condition**: 0.26–3.03% on TOW-IDS and 0.47–2.42% on CarDS. At the 0.1% target, the TOW-IDS threshold was set by the third-highest of the 2,326 (pktcap) and 2,354 (fixed12) benign validation scores, so it rests on very few samples. The cause of the higher test FPR was not examined.

### Simple baselines (RQ3, Sections III-D to III-F)

![Fig. 6. netFound versus simple traffic baselines](figures/fig6_baselines.png)

*Fig. 6 of the paper.* On TOW-IDS with pktcap, **packet count alone reached a pooled AUROC of 0.9915**, close to netFound's 0.9928. With fixed12, packet count is constant (0.5000), but **burst-count deviation reached 0.9944** against netFound's 0.9936. On CarDS with pktcap, the **metadata Mahalanobis baseline reached 0.9821 / 0.9866**, above netFound's 0.9384 / 0.9067. The metadata baseline uses nine flow statistics and no addresses or ports. Destination-port novelty also exceeded netFound (0.9594 / 0.9254), but it uses port information that is not part of the netFound token input.

| CarDS V2, corrected split | Attacks | Eval. | netFound | Metadata Mahalanobis | Port novelty† |
|---|---|---|---|---|---|
| pktcap | five | (a) | 0.9384 | 0.9821 | 0.9594 |
| pktcap | five | (b) | 0.9067 | 0.9866 | 0.9254 |
| fixed12 | ReplaceRTP | (a) | 0.6887 | 0.8607 | 0.6584 |
| fixed12 | ReplaceRTP | (b) | 0.7436 | 0.7907 | 0.5798 |
| fixed1 | five | (a) | 0.9302 | 0.5837 | 0.9271 |
| fixed1 | five | (b) | 0.9418 | 0.7414 | 0.9047 |

*Table 2 of the paper.* † Uses destination-port information that is not part of the netFound token input. Rows use different evaluation samples. Under fixed1 the metadata baseline relies only on byte features.

These comparisons are **diagnostic, not a ranking of detectors**. The baselines and netFound do not receive identical information, and different input constructions evaluate different samples. A higher or lower AUROC in one row is therefore not evidence that one model is better.

Further RQ3 results from the paper:

- **Packet-count control.** Within TOW-IDS subflows that share a packet count, netFound still reached 0.9755 (pair-weighted) and 0.7642 (unweighted mean over nine counts). The metadata baseline reached 0.9814 and 0.7856. These bins covered only 74.2% of attack subflows, almost all C_R.
- **Sensitivity to data handling.** Tx-only preprocessing (V1) instead of Rx/Tx-deduplicated V2 changed ReplaceRTP to 0.9848 / 0.8891, while RestAPI crash moved the opposite way (0.9983 → 0.9538 under (a)).
- **Post-hoc rules.** Rules designed after inspecting the attacks separated most attacks almost perfectly. Combining them raised the test benign FPR to 15.87% (TOW-IDS, per packet) and 48.39% (CarDS, evaluation (a)). The rules show that the datasets contain simple distinguishing cues; they are not validated detectors.
- **Collection artifacts.** On CarDS, whether an observation had a matching Rx/Tx record alone reached a packet-level AUROC of 0.9607 even within the same recordings. This feature is not part of the netFound input.

## Key findings and limitations

1. **High input coverage does not guarantee high detection.** ReplaceRTP reached the pktcap input almost completely (99.88%) but stayed weakly separated (AUROC 0.6950 / 0.5427).
2. **A high AUROC does not describe detection at low FPR.** C_R had an AUROC of 0.9912 but a TPR of 30.22% at the 0.1% validation target, and test FPRs exceeded every validation target.
3. **High detection performance cannot be attributed directly to the pretrained representation.** Packet count, burst-count deviation, and a metadata distance performed comparably or better in several settings. The source of netFound's remaining separation was not identified.
4. **Some baselines use information that netFound does not receive** (e.g., destination ports), so those comparisons are not like-for-like. No baseline received exactly the same input information as netFound.
5. **TOW-IDS results do not show generalization to unseen connections.** No packet is shared between splits, but almost all test subflows come from long-lived flows that also contribute benign subflows to the memory bank.
6. **CarDS results are sensitive to preprocessing and to the evaluation samples**: the choice of benign negatives, the V1/V2 views, and the corrected splitter. Some differences between benign sessions were not controlled.

Other limitations from the paper:

- Only netFound-small was evaluated for detection, after input-stage modifications.
- Protocols removed by the filter (AVTP, gPTP) were not evaluated.
- The unmodified field extraction truncates IPv6 addresses, which removed direction information on CarDS.
- Masked pooling was chosen after comparing both pooling variants on TOW-IDS test data, and the threshold and rule analyses were added after initial results.
- Fine-tuning, inference cost, real-time feasibility, and long-term drift were not evaluated.

## Repository structure

```
.
├── README.md
├── LICENSE                     MIT for the code written for this study (see scope note inside)
├── THIRD_PARTY_NOTICES.md      netFound license, datasets, external repositories
├── requirements.txt            package versions of the environment that produced results/
├── paper/
│   └── frozen-netfound-automotive-ethernet-ids.pdf   final 14-page manuscript
├── figures/
│   ├── fig1_overview.{pdf,png} ... fig6_baselines.{pdf,png}   paper Figs. 1-6 (PDF = vector originals)
│   └── src/
│       ├── make_figures.py     regenerates paper Figs. 4-6 from results/ (checks every value)
│       ├── fig_overview.tex    TikZ source of Fig. 1
│       └── fig_tokenization.tex TikZ source of Fig. 2
├── netfound_overlay/
│   └── pre_process_src/Tokenize_subflow_meta_pktcap.py   the pktcap tokenizer (derived from netFound, MIT)
├── setup/
│   └── apply_overlay.sh        copies repro/, results/, and the pktcap tokenizer into a netFound checkout
├── repro/                      one directory per pipeline stage: run_all.sh + scripts + README
└── results/                    outputs of each stage: report (*.md), CSV tables, manifest.json
    ├── PAPER_SUMMARY.md        key numbers per research question with their source files
    └── METHOD_CHECKS.md        implementation checks and errata
```

The per-stage READMEs in `repro/` and the reports in `results/` were written in Korean during the study. Tables, file names, and code are language-independent.

| Stage | What it does | Paper | Prerequisites | Recorded runtime |
|---|---|---|---|---|
| `00_dataset` | TOW-IDS raw-data checks; reproduces the AERO time-based split (AERO Table II, 12/12 counts) | II-D | TOW-IDS, AERO clone | ~1 min |
| `01_coverage` | netFound protocol-filter coverage per attack | III-A, Fig. 3a | 00 | ~30 s |
| `01b_netfound_funnel` | packet survival through every netFound preprocessing stage (default tokenization) | III-A, Fig. 3a | 01 | ~2 min |
| `01c_fm_coverage` | ET-BERT, YaTC, NetMamba preprocessing coverage on TOW-IDS | App. A, Table 3 | clones of the three repositories | ~11 min |
| `02_shortcut` | pktcap and fixed12 subflows, frozen netFound-small embeddings, kNN scores, simple baselines, packet-count controls | III-B, III-D, III-E, Figs. 4a, 6a | 01, 01b, 1 GPU | ~15–20 min (A40) |
| `02b_tow_threshold` | validation-calibrated thresholds, input checks | III-C, Fig. 5 | 02, 1 GPU | ~6 min |
| `03_simple_baselines` | TOW-IDS post-hoc rules | App. C, Table 6 | 00 | ~2 min |
| `c0_cards_dataset` | CarDS checks, V1/V2 views, recording-level split | II-D | CarDS (~11 GB derived data) | ~2–3 min |
| `c1_cards_coverage` | netFound and other-FM coverage on CarDS, splitter defect | III-A, Fig. 3b, App. A | c0 (~30 GB derived data) | ~1 h (32 processes) |
| `c3_cards_baselines` | CarDS post-hoc rules and collection diagnostics | App. C, D, Tables 7–8 | c0 | ~15 min (16 processes) |
| `c2_cards_shortcut` | CarDS subflows, embeddings, kNN, baselines, thresholds, evaluations (a)/(b), V1/V2 | III-B–III-F, Figs. 4b, 5, 6b–c, Table 2, App. B, D | c0, c1, c3, 1 GPU | ~95 min (full run) |
| `c2b_fixed1_tolerance` | bf16 tolerance of the fixed1 de-duplication check | II-D | c2, 1 GPU | ~3 min |
| `x1_leakage_checks` | split-overlap and leakage checks | II-D, IV-F | 02, c2, c3 | ~3 min |
| `cards_probe` | low-level probe of two CarDS pcapng files (used by the c0 tests) | — | CarDS | — |

Runtimes are those recorded during the study on a server with NVIDIA A40 GPUs. Intermediate data are written to `data/derived/<stage>/` inside the netFound checkout and are not part of this repository.

## Setup and reproduction

### What was verified for this release

- `setup/apply_overlay.sh` was applied to a fresh netFound checkout at upstream commit `b3ab5a3`. Every netFound file that `repro/` uses (`src/`, `pre_process_src/`, `configs/`, `scripts/`) then matched the original experiment tree.
- The TOW-IDS stages `00_dataset`, `01_coverage`, `01b_netfound_funnel`, `02_shortcut` (including frozen netFound-small embedding on one A40 GPU and kNN scoring), and `03_simple_baselines` were re-run in order from that checkout, with no earlier outputs present. All metric and score CSVs were byte-identical to `results/`. The only differences were timestamps, platform strings, and git heads in the manifests, and the cross-checks against earlier study outputs, which those outputs are needed for and which are now marked `skipped` (see the release note below). This run used the netFound C++ binaries and the checkpoint from the study environment; building them from source was not repeated.
- `figures/src/make_figures.py` regenerates paper Figs. 4–6 pixel-identically from `results/`, and the TikZ sources compile to Figs. 1–2 pixel-identically.
- The other stages (`01c_fm_coverage`, `02b_tow_threshold`, all CarDS stages `c0`–`c3`, `c2b_fixed1_tolerance`, `x1_leakage_checks`) were not re-run for this release. Their results in `results/` are the study outputs, and their reproducibility checks from the study are recorded in the stage READMEs (in Korean).

### 1. netFound and its preprocessing tools

```bash
git clone https://github.com/SNL-UCSB/netFound.git
cd netFound
git checkout b3ab5a3aa72640cc725ef207fb0145b039a57d35
```

Build netFound's C++ preprocessing binaries (`pre_process_src/1_filter`, `pre_process_src/3_field_extraction`) and install PcapPlusPlus as described in the netFound README (Dockerfile/Makefile). The study used PcapPlusPlus `PcapSplitter` v24.09 at `/usr/local/pcapplusplus/bin`; set `PCAPPLUSPLUS_BIN` if yours is elsewhere. Wireshark's `capinfos` is used for cross-checks.

### 2. Python environment

The results were produced with Python 3.10.21 and the package versions in [`requirements.txt`](requirements.txt) (torch 2.9.1+cu128).

```bash
python -m pip install -r /path/to/automotive-ethernet-netfound-evaluation/requirements.txt
```

The `run_all.sh` scripts call the interpreter given by `PYTHON` (default: `~/.conda/envs/netfound/bin/python`), so set `PYTHON` to your environment's interpreter.

### 3. netFound-small checkpoint

The scripts load the checkpoint from `checkpoints/netFound-small` inside the netFound checkout:

```bash
hf download snlucsb/netFound-small --revision e27221dfe97994ff880e892a32901fdd233817c5 --local-dir checkpoints/netFound-small
```

### 4. Datasets (not included)

- **TOW-IDS**: IEEE DataPort, doi:[10.21227/bz0w-zc12](https://doi.org/10.21227/bz0w-zc12). Put `Automotive_Ethernet_with_Attack_original_10_17_19_50_training.pcap`, `Automotive_Ethernet_with_Attack_original_10_17_20_04_test.pcap`, `y_train.csv`, and `y_test.csv` in one directory and set `TOWIDS_RAW_DIR` to it.
- **CarDS**: TUdatalib, doi:[10.48328/tudatalib-2179](https://doi.org/10.48328/tudatalib-2179). Set `CARDS_DIR` to a directory containing `curated.zip` and `nested_zips/{train,test}_Ethernet.zip`, extracted from `curated.zip`.

### 5. External repositories (code only)

Clone these into one directory and set `EXTERNAL_DIR` to it (default `~/external`). For the AERO clone, set `AERO_REPO_DIR` (default `~/external/AERO`). The commits used are listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

- AERO re-implementation: https://github.com/sallysooo/AERO (stage 00, read only)
- ET-BERT, YaTC, NetMamba (stages 01c and c1, preprocessing code only; no models are run)

### 6. Apply the overlay and run the stages

```bash
/path/to/automotive-ethernet-netfound-evaluation/setup/apply_overlay.sh /path/to/netFound
cd /path/to/netFound
export PYTHON=$(which python) TOWIDS_RAW_DIR=/data/tow-ids CARDS_DIR=/data/cards CUDA_VISIBLE_DEVICES=0

# TOW-IDS
bash repro/00_dataset/run_all.sh
bash repro/01_coverage/run_all.sh
bash repro/01b_netfound_funnel/run_all.sh
bash repro/01c_fm_coverage/run_all.sh
bash repro/02_shortcut/run_all.sh          # GPU
bash repro/02b_tow_threshold/run_all.sh    # GPU
bash repro/03_simple_baselines/run_all.sh

# CarDS
bash repro/c0_cards_dataset/run_all.sh
bash repro/c1_cards_coverage/run_all.sh
bash repro/c3_cards_baselines/run_all.sh
bash repro/c2_cards_shortcut/run_all.sh    # GPU
bash repro/c2b_fixed1_tolerance/run_all.sh # GPU
bash repro/x1_leakage_checks/run_all.sh
```

Each stage overwrites its `results/<stage>/` directory in the checkout. Compare the regenerated results with this repository's copy, for example `diff -r results/02_shortcut /path/to/automotive-ethernet-netfound-evaluation/results/02_shortcut`. The GPU stages require exactly one visible GPU.

Each stage's README lists more environment variables (output and derived-data locations, process counts).

**Release note.** During the study, some steps also compared their outputs with artifacts of earlier runs that are not distributed: `01_coverage` (E4 table), `01b_netfound_funnel/02` (earlier `data/tow_test_*` tokenizer outputs), and `02_shortcut/01–03` (old subflow arrows, label table, and embedding pickles). For this release, these comparisons are skipped when the artifacts are absent, and a "skipped" row is written instead. The computed results are unaffected. In addition, `repro/00_dataset/aero_provenance.json` and the corresponding lines of `results/00_dataset/` were reworded to remove personal correspondence, absolute paths in `results/*/manifest.json` were replaced by `~`, and e-mail addresses were redacted.

### 7. Figures

```bash
python figures/src/make_figures.py      # writes figures/regenerated/fig{2_auroc,3_threshold,4_baselines}.pdf
mkdir -p figures/regenerated
pdflatex -output-directory=figures/regenerated figures/src/fig_overview.tex
pdflatex -output-directory=figures/regenerated figures/src/fig_tokenization.tex
```

`make_figures.py` reads `results/` of this repository and needs only `pandas` and `matplotlib`. The PDF file names follow the manuscript project: `fig2_auroc`, `fig3_threshold`, and `fig4_baselines` are paper Figs. 4–6. The coverage heatmap (paper Fig. 3) is not generated by this script.

### Resources

- One NVIDIA A40 (46 GB) was used for the embedding stages, with bfloat16 inference.
- Derived data recorded during the study: about 2 GB for TOW-IDS stage 02, and about 11 GB (c0), 44 GB (c1), and 51 GB (c2) for CarDS.

## Citation

If you use the code or results in this repository, please cite the repository itself. The releases are archived on Zenodo:

- **All versions (concept DOI):** [10.5281/zenodo.25368636](https://doi.org/10.5281/zenodo.25368636). Use this to cite the project as a whole; it always resolves to the latest release.
- **Version 1.0.0 (version DOI):** [10.5281/zenodo.25368637](https://doi.org/10.5281/zenodo.25368637). Use this to cite exactly the v1.0.0 release (tag `v1.0.0`, released 2026-12-18), for example when reporting results obtained with it.

Citation metadata is in [`CITATION.cff`](CITATION.cff); on GitHub, use **Cite this repository** in the sidebar to get the reference in APA or BibTeX format. These DOIs identify the research software and results in this repository. They do not indicate that the accompanying manuscript has been peer reviewed or formally published.

## Paper and references

**This study:** J. Im, "Evaluating Frozen netFound-small for Automotive Ethernet Intrusion Detection: Input Coverage and Simple Traffic Baselines," author's manuscript, 2026. [`paper/frozen-netfound-automotive-ethernet-ids.pdf`](paper/frozen-netfound-automotive-ethernet-ids.pdf). This manuscript was prepared as part of a graduate course assignment. It has not been submitted to a journal or conference for peer review and has not been formally published. It uses the IEEE Access LaTeX template only for formatting.

Main sources:

- **netFound**: S. Beltiukov et al., "netFound: Principled design for network foundation models," arXiv:2310.17025v5, 2026. Code: https://github.com/SNL-UCSB/netFound. Checkpoint: https://huggingface.co/snlucsb/netFound-small
- **TOW-IDS**: M. L. Han, B. I. Kwak, and H. K. Kim, "TOW-IDS: Intrusion detection system based on three overlapped wavelets for automotive Ethernet," *IEEE Trans. Inf. Forensics Security*, vol. 18, pp. 411–422, 2023, doi:10.1109/TIFS.2022.3221893. Dataset: doi:10.21227/bz0w-zc12
- **CarDS**: W. Hellemans et al., "CarDS – Controller area network and automotive Ethernet realistic data set," in *Proc. ACSAC*, 2025, pp. 798–814, doi:10.1109/ACSAC67867.2025.00069. Dataset: doi:10.48328/tudatalib-2179
- **AERO** (TOW-IDS split): S. Jeong, H. K. Kim, M. L. Han, and B. I. Kwak, *IEEE Trans. Ind. Informat.*, vol. 20, no. 3, pp. 4651–4662, 2024, doi:10.1109/TII.2023.3324949
- **X-SPUR** (rule-evaluation window): J. Kim and S. Jeong, *IEEE Trans. Ind. Informat.*, early access, 2026, doi:10.1109/TII.2026.3736030
- **ET-BERT** (WWW 2022), **YaTC** (AAAI 2023), **NetMamba** (ICNP 2024): input-coverage comparison in Appendix A

The full list of 26 references is in the paper.

## License

The code written for this study is released under the MIT License ([`LICENSE`](LICENSE)); its scope is stated in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). The pktcap tokenizer is derived from netFound and remains under netFound's MIT license. Datasets, the netFound checkpoint, and external repositories are not included and keep their own terms; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
