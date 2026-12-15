# repro/01b_netfound_funnel — netFound 원본 전처리 단계별 패킷 생존 (1b단계)

**범위**

- 포함: netFound 원본 전처리 4단계
  ① `1_filter`(1단계 결과를 그대로 사용) → ② `2_pcap_splitting.sh` → ③ `3_extract_fields.sh` → ④ `Tokenize.py`
- 제외: 모델 입력 단계, 사용자 추가 토크나이저 `Tokenize_subflow*.py`

## 실행

```bash
bash repro/01_coverage/run_all.sh        # 먼저 1단계 산출물이 있어야 함
bash repro/01b_netfound_funnel/run_all.sh
```

- 소요 시간: 약 2분.
- 출력은 두 곳으로 나뉜다.
  - 작은 결과 파일: `results/01b_netfound_funnel/` (git 추적). `FUNNEL.md`, CSV, `manifest.json`.
  - 중간 파일: `data/derived/01b_netfound_funnel/<dump>/` (git 제외). flow pcap, 추출 바이너리, arrow shard, tokenizer 로그.
- 중간 파일 디렉터리는 **실행할 때마다 지우고 다시 만든다**. 이 단계가 만든 파일만 지운다.
- 같은 입력이면 출력이 같다. 중간 파일의 sha256까지 같으며, 다른 것은 manifest의 생성 시각뿐이다.
- 환경 변수:
  - `TOWIDS_RAW_DIR`: 원본 pcap과 라벨 위치. 기본값 `~/tow_ids_sparse_exp/data/raw`
  - `FUNNEL_OUT_DIR`: 작은 결과 파일 위치. 기본값 `<repo>/results/01b_netfound_funnel`
  - `FUNNEL_DERIVED_DIR`: 중간 파일 위치. 기본값 `<repo>/data/derived/01b_netfound_funnel`
  - `PCAPPLUSPLUS_BIN`: PcapSplitter가 있는 디렉터리. 기본값 `/usr/local/pcapplusplus/bin`
  - `PYTHON`: Python 인터프리터. 기본값 `~/.conda/envs/netfound/bin/python`

## 실행하는 원본 명령

`PATH` 앞에 `PCAPPLUSPLUS_BIN`만 추가하고, 나머지는 원본 명령 그대로다.

1. `pre_process_src/2_pcap_splitting.sh <filtered> <split>`
2. `pre_process_src/3_extract_fields.sh <split> <extracted> ""`
   - 셋째 인자 `""`는 `scripts/preprocess_data.py`가 TCP 옵션 없이 호출할 때와 같다.
3. `Tokenize.py --conf_file configs/DefaultConfigNoTCPOptions.json --input_dir … --output_dir …`에 아래 변형별 인자를 붙인다.

| 변형 | `--flow_size_limit` | `--burst_size_limit` | `--burst_split_border` | 비고 |
|---|---|---|---|---|
| `default` | 12 | 6 | 1e7 | `Tokenize.py` 기본값 |
| `larger` | 64 | 8 | 1e7 | **기존 출력(`data/tow_test_larger`)으로부터 추정한 설정. 실행 명령 기록 없음.** dump1에서 기존 출력이 재현되는지로 검증한다 |

- ④는 `--label RESERVED_FILENAME`을 붙여 실행한다. 원본이 지원하는 옵션이며, 각 행에 원본 flow 파일 경로가 기록된다.
- `default`는 이 옵션 없이도 한 번 더 실행해서, `labels` 열 외에는 결과가 같은지 확인한다.

## 파일

| 파일 | 내용 |
|---|---|
| `fn_common.py` | 경로 설정, 변형 정의, 0단계·1단계 모듈 import |
| `01_run_stages.py` | 1단계 결과 pcap의 sha256을 확인하고 ②~④ 원본 스크립트를 실행한다 |
| `02_map_analyze.py` | 단계별로 `packet_idx`에 매핑하고 검증한다. 단계별 생존, flow 표, C_D/C_R flow 분석, 예전 실행과 비교 |
| `03_report.py` | `FUNNEL.md`와 `manifest.json` 생성 |

### 매핑 방법

| 단계 | 매핑 키 | 검증 |
|---|---|---|
| ② flow pcap | (timestamp ns, blake2b-128(바이트)) | 1:1 |
| ③ 추출 레코드 | timestamp ns | IP, 포트, UDP 길이가 같은지 |
| ④ arrow 행 | `labels`의 파일 경로 | 아래 참고 |

- ④는 원본 `Tokenize.get_bursts_from_flow_file()`과 `tokenize_file()`을 import해서 호출한다. 그 결과에 같은 제한을 적용해 남은 패킷을 구한다.
- 행마다 burst 구성, 바이트, 방향, IAT, flow_duration이 arrow 결과와 모두 같아야 통과한다.
- 검증이 하나라도 실패하면 `02_map_analyze.py`가 exit 1로 끝난다.
