# repro/03_simple_baselines — TOW-IDS 다섯 공격의 단순 규칙 baseline (3단계)

- 실행: `bash repro/03_simple_baselines/run_all.sh` (약 2분).
- 출력은 두 곳으로 나뉜다.
  - 작은 결과 파일: `results/03_simple_baselines/`. `BASELINES.md`, CSV, manifest.
  - 중간 파일: `data/derived/03_simple_baselines/packets.parquet` (git 제외).

## 원칙

| 항목 | 기준 |
|---|---|
| 정상 범위 학습 | train split 정상 패킷만 |
| threshold | val split 정상 단위만 |
| test 라벨 | 평가에만 사용 |
| 규칙 | 특정 공격의 값을 미리 넣지 않은 일반 규칙. 과거 패킷과 train 통계만 사용(causal) |

## 규칙

| 규칙 | 내용 |
|---|---|
| R1 | 처음 보는 UDP 목적지 포트 |
| R2 | 처음 보는 MAC·IP 주소 |
| R3a | gPTP Sync 간격 |
| R3b | gPTP 같은 sequenceId 반복 |
| R4 | AVTP PDU 중복 |
| R5 | 포트별 처음 보는 payload |
| R6 | 프로토콜별 속도 z-score |
| R7 | 스트림별 속도 z-score |

합친 규칙은 두 가지를 둔다.

- `union_each_alpha`: 각 규칙을 α로 맞춘 합집합.
- `union_calibrated`: 합집합 전체의 val FPR이 α가 되도록 맞춘 것.

## 평가

- 단위: 패킷, X-SPUR 방식(X-SPUR §III-A: flow 안 최대 10패킷 창, stride 1; 10패킷 미만 flow는 그 길이의 창 하나), AERO 방식(keep_length 2048패킷 창, stride 1).
- 이전 X-SPUR 정의(정확히 10패킷 창만, 짧은 flow 제외)는 `xspur_flow_10pkt_window_exact` 단위로 남겨 비교한다.
- 지표: AUROC·AUPRC가 주 지표다. val 기준 threshold(α = 0.1%, 1%)에서의 FNR·FPR과 val 표본 수도 함께 보고한다.
- 참고 비교값(AERO, X-SPUR FNR)은 `reference_fnr.json`에 있다. 사용자가 제공한 값이며, 평가 단위가 달라 직접 비교하지 않는다.
