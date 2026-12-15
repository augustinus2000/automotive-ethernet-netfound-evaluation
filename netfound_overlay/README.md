# netfound_overlay

Files that are added to a netFound checkout (upstream commit `b3ab5a3`) by `setup/apply_overlay.sh`.

| File | Role |
|---|---|
| `pre_process_src/Tokenize_subflow_meta_pktcap.py` | The **pktcap** tokenizer: splits each flow into consecutive, non-overlapping windows of up to 12 bursts (at most 6 packets per burst; windows with more than 72 packets are split chronologically into pseudo-bursts). It is derived from netFound's `Tokenize.py` (MIT, see `THIRD_PARTY_NOTICES.md`) and is byte-identical to the version used for `results/`. |

The **fixed12** and **fixed1** controls are not separate tokenizers; they are built by
`repro/02_shortcut/01_build_subflows.py` (TOW-IDS) and `repro/c2_cards_shortcut/02_build_subflows.py` (CarDS).
