# repro/00_dataset — TOW-IDS 원본 데이터 검증 (0단계)

원본 pcap 2개와 원본 라벨 2개를 **읽기만 해서** 패킷 수, 프로토콜, 크기, 공격 특성, 시간 구조, AERO 분할을 직접 계산한다. 계산 결과를 논문 값과 대조한 뒤 `results/00_dataset/DATASET_CHECK.md`를 생성한다.

## 실행

```bash
bash repro/00_dataset/run_all.sh
```

- 소요 시간: 약 80초(pcap 파싱, scapy 표본 대조, 공식 분할 테스트).
- 출력: `results/00_dataset/`의 CSV, `DATASET_CHECK.md`, `manifest.json`. 실행할 때마다 덮어쓰며, 다른 파일은 건드리지 않는다.
- 환경 변수:
  - `TOWIDS_RAW_DIR`: 입력 위치. 기본값 `~/tow_ids_sparse_exp/data/raw`
  - `AERO_REPO_DIR`: sallysooo/AERO clone 위치(읽기 전용). 기본값 `~/external/AERO`. 없으면 7절은 '확인 불가'로 표시된다
  - `DATASET_OUT_DIR`: 출력 위치. 기본값 `<repo>/results/00_dataset`
  - `PYTHON`: Python 인터프리터. 기본값 `~/.conda/envs/netfound/bin/python`
- 필요 패키지: Python 3.10, numpy, pandas, scapy(파서 표본 대조에만 사용).

## 입력

| 파일 | 용도 |
|---|---|
| `Automotive_Ethernet_with_Attack_original_10_17_19_50_training.pcap` | dump1 = train (1,203,737 packets) |
| `Automotive_Ethernet_with_Attack_original_10_17_20_04_test.pcap` | dump2 = test (791,611 packets) |
| `y_train.csv`, `y_test.csv` | 헤더 없음. `패킷 번호(1-based), Normal/Abnormal, 공격 유형` |

- 라벨에는 timestamp가 없다. **i번째 라벨 행 = pcap 파일 순서상 i번째 패킷**이다.
- `common.attach_labels`는 다음을 확인하고, 하나라도 어긋나면 중단한다: 행 수가 같은지, 번호가 1..N으로 연속인지, binary 라벨과 공격 유형이 서로 맞는지.
- 각 입력 파일의 sha256은 `manifest.json`에 기록된다.

## 파일

| 파일 | 내용 |
|---|---|
| `paper_reference.json` | 논문 값. 사용자가 옮겨 준 인쇄값 그대로이며, 오타·비율 오류를 고치지 않았다 |
| `common.py` | 경로 설정, `struct` 기반 pcap 파서(Ethernet/VLAN/IPv4/UDP/gPTP/AVTP·MPEG-TS 헤더), 라벨 결합, 프로토콜 그룹 분류 |
| `run_checks.py` | 검증 1~7 수행, scapy 표본 대조, CSV 저장, 보고서 생성 |
| `splits.py` | **공식 분할 함수**. `assign_split(df, dump)` / `load_split(dump)` |
| `test_splits.py` | 공식 분할 회귀 테스트. `keep_length` 기준으로 Table II 12칸이 일치하는지 확인하며, 실패하면 exit 1. pytest로도 실행 가능 |
| `aero_provenance.json` | sallysooo/AERO 출처의 근거 요약(사용자 제공). 이메일 원문은 넣지 않았다 |
| `aero_code.py` | sallysooo/AERO 코드 대조. 소스를 읽어 정규식으로 규칙을 추출하며, 그 코드를 실행하지는 않는다 |
| `run_all.sh` | 전체 실행 진입점. `run_checks.py` 다음에 `test_splits.py`를 실행한다 |

## 공식 분할 (`splits.assign_split`)

- 시간 기준은 pcap 첫 패킷이다.
- 구간: train `[5, train_end)`, val `[train_end, val_end)`, test `[test_start, 마지막 패킷 − 5s]`.
  - 구간 값은 AERO Table II 그대로다.
  - 이 구간 밖의 패킷(처음 5초, dump2의 91.88–91.89 s, 마지막 5초)은 `excluded`가 된다.
- **필터는 분할에 넣지 않는다.** 모든 패킷이 반환되며 아래 열이 붙는다.
  - `dump`, `packet_idx`(원본 패킷 번호, 1부터), `t_rel`, `split`, `binary_label`, `attack_type`, `wirelen`
  - `protocol_group`: 헤더 파싱으로 정한 그룹
  - `keep_length`: wire length ∈ {60, 68, 82, 90, 434}
  - `keep_protocol`: protocol_group ∈ {VLAN/AVTP, gPTP, IPv4/UDP, IPv4/other}
- AERO Table II 수치는 `keep_length == True`인 패킷만 셀 때 재현된다. `test_splits.py`가 실행할 때마다 이를 확인한다.
- 이 정의가 AERO 재현 코드(original)와 같은 결과를 내는 조건도 `test_splits.py`가 함께 확인한다.
  - 첫 패킷과 마지막 패킷이 `keep_length`에 포함된다.
  - 경계 시각에 정확히 걸치는 패킷이 없다. 그래서 구간 양끝을 포함하든 안 하든 결과가 같다.
  - 중복 timestamp를 +1 ms 이동해도 split이 바뀌지 않는다. 현재 대상은 dump2 패킷 104426 하나이며 train 안에 머문다.

## 판정 규칙

- 각 검사의 판정 기준은 보고서의 "판정 기준" 열에 그대로 출력된다.
- "확인 불가"는 두 경우다: 비교할 논문 수치가 없는 관찰 항목, 또는 pcap만으로 검증할 수 없는 가정(예: UDP 포트 = CAN arbitration ID).

## 주의

- **길이 필터 `{60, 68, 82, 90, 434}`의 출처**
  - AERO 재현 저장소 [sallysooo/AERO](https://github.com/sallysooo/AERO)의 `Modularization/src/utils/data_utils.py`(original)에 있는 wire length 기반 프로토콜 판별 규칙이다. commit은 `results/00_dataset/08_aero_repo_info.json`에 기록되어 있다.
  - 출처는 **확인됨**: AERO 1저자의 지도로 작성된 PyTorch 재현 코드다(원본 TensorFlow 구현은 아님). 근거는 저자 이메일과 X-SPUR 저자 정보이며, 요약을 `aero_provenance.json`에 적었다.
  - original 규칙에는 `y_desc == 'P_I'`이면 PTP로 바꾸는 **라벨 의존 특례**가 있다. 정상 60B gPTP Sync는 UDP 칸으로 간다. 그래서 이 규칙을 탐지 특징으로 그대로 쓰면 라벨 누수가 된다.
  - `~/tow_ids_sparse_exp/scripts/extract_aero_features.py`는 같은 규칙을 다시 구현한 것이다. 규칙 단위로 비교하면 같다.
- 같은 스크립트의 `paper_benign/paper_attack` 값은 AERO Table II와 같은지 비교만 한다. 계산의 근거로는 쓰지 않는다.
- AERO 분할 재현 검사(`run_checks.py` 6절)에는 패킷 필터 변형 3개(`none` / `length` / `protocol`)가 있다.
  - `protocol`은 VLAN/AVTP, gPTP, IPv4/UDP, IPv4/other만 남기고, ARP, 0x88f5, 0x22ea, IPv6, AVTP(untagged)를 뺀다.
  - Table II 12칸을 정확히 재현하는 것은 `length`뿐이다. `protocol`은 benign 6칸이 부족하다.
  - 두 필터가 서로 다르게 고르는 패킷은 `results/00_dataset/06_filter_set_difference.csv`에 있다.
