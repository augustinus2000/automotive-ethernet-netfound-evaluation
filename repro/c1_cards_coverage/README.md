# repro/c1_cards_coverage — CarDS에서 foundation model 전처리 커버리지 (C1)

TOW-IDS의 1·1b·1c단계를 CarDS Ethernet에 적용한다. netFound는 원본 전처리 1–4단계를 실제로 실행한다. YaTC와 NetMamba는 공개 전처리 함수를 flow마다 실행하고, ET-BERT는 규칙으로 재현한다. 결과는 `results/c1_cards_coverage/CARDS_COVERAGE.md`에 정리된다.

## 실행

```bash
bash repro/c0_cards_dataset/run_all.sh     # 먼저 C0 산출물(pcapng, parquet)이 있어야 함
bash repro/c1_cards_coverage/run_all.sh
```

- 소요 시간: 약 1시간(32 프로세스). 대부분 netFound `Tokenize.py`와 03의 4단계 검증이다.
- 출력은 두 곳으로 나뉜다.
  - 작은 결과 파일: `results/c1_cards_coverage/` (git 추적). `CARDS_COVERAGE.md`, CSV, `manifest.json`
  - 중간 파일: `data/derived/c1_cards_coverage/` (git 제외, 약 30 GB, 파일 약 300만 개). **실행할 때마다 지우고 다시 만든다.**
- 환경 변수: `C1_OUT_DIR`, `C1_DERIVED_DIR`, `C1_NPROC`(기본 32), `PCAPPLUSPLUS_BIN`, `EXTERNAL_DIR`(기본 `~/external`, 읽기 전용), `PYTHON`

## 범위와 결정

- trace: P1 train 10 / val 2 / test 10, `eval_attack_extra` 6. CAN 분류 trace는 제외한다.
- 분할과 평가 집합은 `repro/c0_cards_dataset/splits.assign_split_cards`와 `eval_masks`만 쓴다.
- view
  - V2 병합: 주 기준
  - V1 Tx만: 민감도
  - V0 원본 pcapng 그대로: 진단 전용. netFound default로만 돌리고, (a)(b) trace에 한정한다
- 원본 동작이 아닌 행에는 이름에 그렇게 표시한다.
  - YaTC·NetMamba의 "IPv6 처리 가정 상한"
  - NetMamba augment
  - "netFound 분할 보정"

## 파일

| 파일 | 내용 |
|---|---|
| `cc_common.py` | 경로, trace 목록(짧은 stem `cNN`), pcap/pcapng 리더·라이터, `KeyIndex` 매핑, 5-tuple 분할기 `split_connections` |
| `01_write_inputs.py` | V2·V1 pcap을 쓰고(comment 없음, `ts_ns` 사용), V0은 하드 링크로 둔다. 입력 → `obs_idx` 맵을 만들고 사전 점검(ulimit, inode, 디스크)을 한다 |
| `02_netfound_run.py` | netFound 원본 `1_filter` → `2_pcap_splitting.sh` → `3_extract_fields.sh` → `Tokenize.py`(default, larger) |
| `02b_netfound_fixsplit.py` | 진단: V2에서 ②만 `split_connections`로 바꾸고 ③④는 원본으로 실행한다 |
| `03_netfound_map.py` | 단계마다 `obs_idx`로 1:1 매핑하고 검증한다. 실패하면 exit 1 |
| `04_fm_split_crosscheck.py` | 다른 FM용 5-tuple 분할. YaTC `read_MFR_bytes`와 NetMamba `read_5hp_list`를 flow마다 실행한다 |
| `05_analyze.py` | 커버리지, netFound 정보 손실, 앞 N패킷 곡선, 공격 flow 표, TOW-IDS 1b 비교 |
| `05b_pcapsplitter_repro.py` | PcapSplitter 재열기 실패를 합성 pcap으로 재현한다(flow 수 N, 같은 방향 / 역방향, `-p 1000`) |
| `06_report.py` | `CARDS_COVERAGE.md`, `manifest.json` |

## 매핑

- 키는 (timestamp ns, caplen, wirelen, blake2b-128(바이트))다.
- 같은 키가 여러 번 나오면 입력 순서대로 FIFO로 맞추고, 출력 파일 안에서 입력 순서가 유지되는지 확인한다.
- 같은 키를 가진 레코드는 바이트가 같다. 그래서 내용으로 파일을 나누는 도구는 이들을 같은 파일로 보낸다.
- ③: 추출 레코드가 flow 파일의 앞부분(prefix)과 timestamp가 같아야 한다. 주소 앞 32비트와 포트는 프레임 바이트와 같아야 한다.
- ③: 추출 파일은 flow 파일마다 최대 하나다.
- ④: 원본 `Tokenize.get_bursts_from_flow_file()`로 남는 패킷을 다시 구한다. 행마다 counts·bytes·directions·iats·flow_duration이 arrow 결과와 같아야 한다.
- ④: V2 default는 `--label` 없이 한 번 더 실행해서, `labels` 열 외에는 결과가 같은지 확인한다.

## 알려진 도구 문제

- PcapSplitter(PcapPlusPlus 24.09)는 열린 flow 파일을 250개까지만 유지한다. 닫힌 flow에 역방향 패킷이 오면 다시 열기에 실패하고, 그 뒤 패킷을 쓰지 않는다. 종료 코드는 0이다.
- netFound 원본 실행에는 이 동작을 그대로 남긴다. 다른 FM의 분할에는 PcapSplitter를 쓰지 않는다(`CARDS_COVERAGE.md` 4.3).
