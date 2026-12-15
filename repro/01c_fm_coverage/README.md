# repro/01c_fm_coverage — 다른 foundation model 전처리의 TOW-IDS 커버리지 (1c단계)

- 대상은 ET-BERT, YaTC, NetMamba의 **공개 전처리 코드**다. 모델 다운로드와 실행은 하지 않는다.
- 코드는 `~/external/` 아래에 clone해 두었고 읽기만 한다. commit은 `results/01c_fm_coverage/manifest.json`에 기록된다.
- 실행: `bash repro/01c_fm_coverage/run_all.sh` (약 11분).
- 출력은 두 곳으로 나뉜다.
  - 작은 결과 파일: `results/01c_fm_coverage/`. `FM_COVERAGE.md`, CSV, manifest.
  - 중간 파일: `data/derived/01c_fm_coverage/` (git 제외). flow pcap, `flow_map.npz`.

## 단계

| 스크립트 | 내용 |
|---|---|
| `01_split_map.py` | 원본 pcap을 `PcapSplitter -m connection`으로 나누고, 모든 패킷을 `packet_idx`에 1:1로 매핑한다 |
| `02_code_crosscheck.py` | 각 flow pcap에 YaTC `read_MFR_bytes`와 NetMamba `read_5hp_list`(기본/augment)를 원본 그대로 실행해, 앞 5패킷만 쓰이는지와 예외·0 슬롯 여부를 확인한다 |
| `03_coverage_report.py` | 모델별 규칙으로 dump × split × 클래스 생존 비율을 계산하고 보고서를 만든다 |

## 근사 (원본과 다른 부분)

- flow 분할기는 `PcapSplitter -m connection`으로 대체했다. 원래 도구는 ET-BERT의 SplitCap, NetMamba의 ShieldGPT splitter다.
- ET-BERT의 tshark 정리 필터와 flowcontainer 조건은 규칙으로 재현했다. tshark와 SplitCap이 설치되어 있지 않아 ET-BERT 코드는 실행하지 않았다.
- NetMamba augment 모드는 기본 설정이 아니다. 별도 행으로 보고한다.
