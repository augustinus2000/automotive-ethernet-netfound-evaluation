# repro/c0_cards_dataset — CarDS Ethernet 데이터 검증과 분할 정의 (C0)

CarDS curated의 Ethernet trace 76개를 zip에서 바로 스트리밍으로 읽어 패킷 표를 만든다. 그 표로 라벨, Rx/Tx 중복 관측, 이상 timestamp, 가명 주소를 검증하고 분할을 정의한다. 결과는 `results/c0_cards_dataset/CARDS_DATASET.md`에 정리된다.

## 실행

```bash
bash repro/c0_cards_dataset/run_all.sh
```

- 소요 시간: 약 2–3분(16 프로세스). 처음 실행할 때는 압축 해제 시간이 더 든다.
- 환경 변수:
  - `CARDS_DIR`: 입력 위치(읽기 전용). 기본값 `~/tow_ids_sparse_exp/data/external/cards`
  - `C0_OUT_DIR`: 결과 위치. 기본값 `results/c0_cards_dataset`
  - `C0_DERIVED_DIR`: 파생 데이터 위치(약 11 GB, git 제외). 기본값 `data/derived/c0_cards_dataset`
  - `C0_NPROC`: 프로세스 수. 기본값 16
  - `PYTHON`: 인터프리터. 기본값 `~/.conda/envs/netfound/bin/python`
- 필요 패키지: numpy, pandas, pyarrow. 교차 검증에는 scapy와 capinfos를 쓴다.

## 파일

| 파일 | 내용 |
|---|---|
| `cards_common.py` | 경로, trace 목록(`catalog`), 시나리오 파싱, 상수(off-timeline 기준, 쌍 판정 창, 링크 매핑) |
| `pcapng.py` | struct 기반 스트리밍 pcapng 리더와 Ethernet/IPv4/IPv6 헤더 디코더 |
| `01_extract.py` | 입력 zip sha256 기록. benign·ethernet 28개 trace를 풀고 CRC 대조 |
| `02_packets.py` | trace별 관측 parquet(76개): 헤더 필드, comment 필드, timestamp 보정, Rx/Tx 쌍, view 열 |
| `03_checks.py` | `03_*.csv` 표 |
| `test_c0.py` | scapy·capinfos 대조, probe 재현, 데이터 전제, 분할 불변식 → `04_tests.csv`. 실패하면 종료 코드 ≠ 0 |
| `04_report.py` | `CARDS_DATASET.md`, `manifest.json`(실행 시각 없음, 재실행 시 같은 내용) |
| `splits.py` | **공식 분할 `assign_split_cards`**와 평가 마스크 `eval_masks` |

## 이후 단계에서 쓰는 방법

```python
import cards_common as C, splits as S, pandas as pd
cat = S.assign_split_cards(C.catalog())            # trace별 p1_role, p1plus_role, eval_* 플래그
row = cat[cat.p1_role == "train"].iloc[0]
pk = pd.read_parquet(C.packets_path(row.trace))
v2 = pk[pk.v2]                                      # 주 기준(병합, 쌍은 Tx 시각)
v1 = pk[pk.v1]                                      # 민감도(Tx만)
```

- 분할은 `assign_split_cards`만 쓴다. threshold는 val benign으로만 정한다.
- `results/c0_cards_dataset/03_address_presence.csv`는 CarDS 가명 주소를 포함하므로 공개 배포 시 CC-BY-SA 4.0을 적용한다.
- 탐지 특징에서 뺄 열은 `CARDS_DATASET.md` 10절에 있다(comment 필드 전체, 인터페이스, 쌍 정보, 지연, `ts_imputed`, 캡처 날짜·세션).
