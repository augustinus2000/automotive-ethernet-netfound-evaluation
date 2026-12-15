# Third-party notices

This repository does **not** redistribute datasets, model weights, or third-party source code,
except for one file derived from netFound (below).

## License scope of this repository

The MIT License in [`LICENSE`](LICENSE) (Copyright (c) 2026 Junhyeok Im) covers the code written
for this study (`repro/`, `setup/`, `figures/src/`).
`netfound_overlay/pre_process_src/Tokenize_subflow_meta_pktcap.py` is derived from netFound and
remains under netFound's MIT license (Copyright (c) 2025 Systems & Networking Lab, UCSB), reproduced
below. The datasets, the netFound code and checkpoint, and the other external repositories are not
part of this repository and keep their own terms.

## netFound (code, MIT License)

`netfound_overlay/pre_process_src/Tokenize_subflow_meta_pktcap.py` is derived from
`pre_process_src/Tokenize.py` of netFound (https://github.com/SNL-UCSB/netFound, upstream
commit `b3ab5a3aa72640cc725ef207fb0145b039a57d35`). The file is kept byte-identical to the
version used to produce `results/`. The pipeline in `repro/` runs inside a netFound checkout and
imports netFound modules from there; that code is not copied into this repository.

```
MIT License

Copyright (c) 2025 Systems & Networking Lab, UCSB

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## netFound-small checkpoint

Not included. Published on Hugging Face as `snlucsb/netFound-small` (model card: license MIT).
The results were produced with revision `e27221dfe97994ff880e892a32901fdd233817c5`.

## Datasets (not included)

| Dataset | Source | Notes |
|---|---|---|
| TOW-IDS ("Automotive Ethernet Intrusion Dataset") | IEEE DataPort, doi:10.21227/bz0w-zc12 | CC BY 4.0 (per DataCite record). Paper: Han, Kwak, Kim, IEEE TIFS 18:411-422, 2023. |
| CarDS | TUdatalib, doi:10.48328/tudatalib-2179 | CC BY-SA 4.0. Paper: Hellemans et al., ACSAC 2025, pp. 798-814. MAC/IP addresses in the release are pseudonymized. |

`results/` contains statistics computed from these datasets (counts, AUROC values, per-trace summaries),
not the packet captures themselves.

## Code used without redistribution

These repositories were cloned separately (default `~/external/`) and only read or called by
`repro/` scripts. None of their code is included here. YaTC, NetMamba, and the AERO
re-implementation had no license file at the commits used, so they must be obtained from their authors' repositories.

| Repository | Commit used | Used by | License file at that commit |
|---|---|---|---|
| https://github.com/sallysooo/AERO | `38765ca` | `repro/00_dataset` (split rules read from code) | none |
| https://github.com/linwhitehat/ET-BERT | `d594706` | `repro/01c_fm_coverage`, `repro/c1_cards_coverage` | MIT |
| https://github.com/NSSL-SJTU/YaTC | `a220b75` | `repro/01c_fm_coverage`, `repro/c1_cards_coverage` | none |
| https://github.com/wangtz19/NetMamba | `bef641e` | `repro/01c_fm_coverage`, `repro/c1_cards_coverage` | none |

Command-line tools: PcapPlusPlus `PcapSplitter` v24.09 and Wireshark `capinfos` 3.6.2 were installed system-wide.
