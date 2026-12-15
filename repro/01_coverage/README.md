# repro/01_coverage — 전처리 방식별 공격 커버리지 (1단계)

**범위는 netFound 1단계 필터(`pre_process_src/1_filter`)까지다.** `2_pcap_splitting`, `3_field_extraction`, `Tokenize`는 1b단계에서 다룬다.

## 실행

```bash
bash repro/01_coverage/run_all.sh
```

- 소요 시간: 약 30초.
- 출력은 두 곳으로 나뉜다.
  - 작은 결과 파일: `results/01_coverage/` (git 추적). `COVERAGE.md`, CSV, `manifest.json`.
  - 중간 파일: `data/derived/01_coverage/` (git 제외). netFound 필터 출력 pcap과 남은 `packet_idx`(.npy).
- 중간 파일의 경로와 sha256은 `results/01_coverage/manifest.json`에 기록된다.
- 환경 변수:
  - `TOWIDS_RAW_DIR`: 원본 pcap과 라벨 위치. 기본값 `~/tow_ids_sparse_exp/data/raw`
  - `COVERAGE_OUT_DIR`: 작은 결과 파일 위치. 기본값 `<repo>/results/01_coverage`
  - `COVERAGE_DERIVED_DIR`: 중간 파일 위치. 기본값 `<repo>/data/derived/01_coverage`
  - `PYTHON`: Python 인터프리터. 기본값 `~/.conda/envs/netfound/bin/python`

## 방식

분할은 항상 `repro/00_dataset/splits.assign_split`을 import해서 쓴다. 각 방식은 패킷 단위 표시 열이다.

| 방식 | 남기는 패킷 |
|---|---|
| `none` | 전체 |
| `aero_length` | `keep_length`: wire length ∈ {60, 68, 82, 90, 434} |
| `header_protocol` | `keep_protocol`: VLAN/AVTP, gPTP, IPv4/UDP, IPv4/other |
| `netfound_filter` | 원본 pcap에 `pre_process_src/1_filter`를 실제로 실행한 결과 |

## 파일

| 파일 | 내용 |
|---|---|
| `cov_common.py` | 경로 설정, raw pcap 읽기, 0단계 모듈(`common`, `splits`) import, 방식 열 결합 |
| `01_run_netfound_filter.py` | `1_filter`를 `1_filter.sh`와 같은 인자로 실행하고, 출력을 `packet_idx`로 매핑한다 |
| `02_analyze.py` | 소스 조건과 실제 실행의 교차 확인, 프로토콜 수, 커버리지, 사라지는 그룹, 방식 간 차이, E4 비교 |
| `03_report.py` | `COVERAGE.md`와 `manifest.json` 생성 |
| `e4_reference.json` | `PROJECT_AUDIT.md`에 인용된 E4 전체 값 |

### 매핑

- 매핑 키는 (timestamp ns, caplen, wirelen, blake2b-128(프레임 바이트))다.
- `1_filter`는 패킷을 바꾸지 않고 입력 순서대로 쓰므로, 출력 레코드를 입력의 다음 일치 레코드와 순서대로 맞춘다.
- 다음 중 하나라도 어긋나면 중단한다.
  - 입력에서 키가 유일하다.
  - 출력 레코드 하나가 입력 레코드 하나에만 대응한다(1:1).
  - 입력 순서가 유지된다.
  - 매핑된 패킷의 바이트가 같다.

### 교차 확인

- `1_filter.cpp:67-84`의 조건을 메타데이터에 적용한 결과가 실제 실행 결과와 패킷 단위로 같은지 비교한다.
- 조건: (IPv4 비단편 또는 IPv6) 이면서 (TCP / UDP / ICMPv4).
