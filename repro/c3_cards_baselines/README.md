# repro/c3_cards_baselines — CarDS Ethernet 단순 규칙 baseline (C3)

TOW-IDS 3단계(`repro/03_simple_baselines`)를 CarDS Ethernet에 적용한다.

- 실행: `bash repro/c3_cards_baselines/run_all.sh`. C0이 먼저 실행되어 있어야 한다. 약 15분(16 프로세스).
- 출력은 두 곳으로 나뉜다.
  - 작은 결과 파일: `results/c3_cards_baselines/`. `CARDS_BASELINES.md`, CSV, JSON, manifest.
  - 중간 파일: `data/derived/c3_cards_baselines/` (git 제외).
    - `fields/<trace>.parquet`: 다시 파싱한 헤더 필드.
    - `scores/<view>.parquet`: 행별 규칙 점수.

## 원칙

| 항목 | 기준 |
|---|---|
| 분할·평가 집합 | `repro/c0_cards_dataset/splits.assign_split_cards`, `eval_masks`만 사용 |
| 정상 범위 학습 | P1 train benign trace 10개 |
| threshold | P1 val benign trace 2개의 benign 단위만 |
| test 라벨 | 평가에만 사용 |
| 규칙 | 특정 공격의 값을 미리 넣지 않은 일반 규칙. 같은 trace의 과거 행과 train 통계만 사용(causal) |
| 특징 | `c3_common.FEATURE_COLS` + `FIELD_COLS` 화이트리스트. CARDS_DATASET 10절의 제외 항목은 평가·진단에만 사용 |
| view | V2 병합이 주 결과. V1(Tx만)과 V2_noimp(`ts_imputed` 행 제외)는 민감도 분석 |

## 파일

| 파일 | 내용 |
|---|---|
| `c3_common.py` | 경로, 상수, 특징 화이트리스트, 규칙 정의, 공격 유형(trace 이름) |
| `01_fields.py` | zip에서 프레임을 다시 읽어 TCP 플래그·window·옵션, L4 payload 해시, RTP 헤더를 관측마다 뽑는다. C0 parquet와 `h_frame`으로 정렬을 확인한다 |
| `02_scores.py` | view별로 R1–R10과 R9orig를 계산한다. 단계: trace별 준비 → train benign 학습 → 점수 |
| `02b_dev_rtp_check.py` | R9 수정의 근거. P1과 평가 집합 어디에도 안 쓰는 dev trace의 RTP SSRC와 간격 |
| `03_evaluate.py` | 패킷 / X-SPUR 창 단위. (a)·(b)·other_fp·attack_extra, val threshold, 합집합 |
| `04_diagnostics.py` | 세션 지름길 진단: 제외 항목 점수와 오라클 분리도(평가 집합 라벨 사용, 주 결과 아님) |
| `test_c3.py` | 검사 → `05_tests.csv`. 정렬, 화이트리스트, bookkeeping 불변, 인과성, scapy 대조, 분할, threshold, 행 수 |
| `06_report.py` | `CARDS_BASELINES.md`, `manifest.json` |
| `reference.json` | 사용자가 제공한 참고 비교값(X-SPUR, AERO 재구현). 단위가 달라 직접 비교하지 않는다 |
