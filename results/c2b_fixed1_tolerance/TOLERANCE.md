# TOLERANCE — C2 fixed1 중복 제거 검사의 cos 0.999976 원인 (C2b단계, 우선순위 낮음)

C2 `04_embed.py`는 fixed1에서 같은 모델 입력을 한 번만 임베딩하고, 표본 4,096행을 직접 임베딩한 값과 비교한다. 처음 정한 기준 cos ≥ 0.99999에 미달해(최솟값 0.999976) 0.9999로 완화했다(METHOD_CHECKS A5 a3). C2 기록: cos min 0.999976, median 0.999994; noise floor (same rows, batches grouped by protocol) cos min 0.999976, median 0.999994.

## 방법

- 표본: C2와 같은 4,096행이다(`default_rng(0)`, V2 분할 보정 fixed1 전체 7,816,767행에서 추출).
- fixed1 행은 burst 1개·패킷 1개다. 배치가 한 행에 바꾸는 것은 burst 폭(배치 안 최대 burst 크기 + 1, `netFoundDataCollator.py:172`)과 배치 크기뿐이다. 표본의 폭: protocol 6: 혼자 13 → 가장 긴 행과 짝지으면 13 (636행), protocol 17: 혼자 7 → 가장 긴 행과 짝지으면 13 (3,460행).
- 조건: 혼자(배치 1, 두 번), [행, 같은 행 복사](배치 2, 폭 그대로), [행, 가장 긴 행](배치 2, 폭 증가), C2와 같은 배치 256(표본 순서 / 프로토콜별 정렬). 각각 bf16(C2와 같음)과 fp32(같은 가중치를 float32로)로 실행했다.
- 모델·pooling·구동 코드는 C2 `04_embed.encode`와 같다(dtype만 인자로 바꿈).

## 결과 (`01_tolerance.csv`)

| dtype | 바꾼 것 | 비교 | 행 | cos 최솟값 | 1 − cos 최댓값 | 최대 절대 차이 | 완전히 같은 행 |
|---|---|---|---|---|---|---|---|
| bf16 | determinism | alone vs alone (repeat) | 4,096 | 1.000000 | 1.2e-07 | 0.0e+00 | 4,096 |
| bf16 | batch size | alone vs [row, copy] (same width) | 4,096 | 0.999989 | 1.1e-05 | 4.0e-02 | 1,521 |
| bf16 | padding | [row, copy] vs [row, longest] (rows whose width grows) | 3,460 | 0.999976 | 2.4e-05 | 5.6e-02 | 0 |
| bf16 | padding | [row, copy] vs [row, longest] (rows already longest width) | 636 | 1.000000 | 1.2e-07 | 0.0e+00 | 636 |
| bf16 | C2 noise floor | batch 256 sample order vs grouped by protocol | 4,096 | 0.999976 | 2.4e-05 | 4.7e-02 | 768 |
| bf16 | C2 vs alone | batch 256 sample order vs alone | 4,096 | 0.999981 | 1.9e-05 | 4.0e-02 | 0 |
| fp32 | determinism | alone vs alone (repeat) | 4,096 | 1.000000 | 1.2e-07 | 0.0e+00 | 4,096 |
| fp32 | batch size | alone vs [row, copy] (same width) | 4,096 | 1.000000 | 1.8e-07 | 2.4e-06 | 0 |
| fp32 | padding | [row, copy] vs [row, longest] (rows whose width grows) | 3,460 | 1.000000 | 1.8e-07 | 2.9e-06 | 0 |
| fp32 | padding | [row, copy] vs [row, longest] (rows already longest width) | 636 | 1.000000 | 1.2e-07 | 0.0e+00 | 636 |
| fp32 | C2 noise floor | batch 256 sample order vs grouped by protocol | 4,096 | 1.000000 | 1.8e-07 | 5.0e-06 | 768 |
| fp32 | C2 vs alone | batch 256 sample order vs alone | 4,096 | 1.000000 | 1.8e-07 | 4.5e-06 | 0 |
| bf16 vs fp32 | precision | same batching (bs1_a) | 4,096 | 0.999960 | 4.0e-05 | 7.0e-02 | 0 |
| bf16 vs fp32 | precision | same batching (c2_direct) | 4,096 | 0.999958 | 4.2e-05 | 6.9e-02 | 0 |

## 해석

- C2의 잡음 기준(배치 256, 표본 순서 vs 프로토콜별)을 그대로 재현했다: bf16 cos 최솟값 0.999976.
- **bf16에서는** 폭(padding)이 커지는 것만으로 cos가 최소 0.999976까지 내려간다. 폭이 바뀌지 않는 행(이미 가장 긴 폭)은 완전히 같다. 배치 크기만 바꿔도(폭 그대로) 최소 0.999989이다. 같은 조건을 반복하면 완전히 같다(결정적).
- **fp32에서는** 같은 padding·배치 크기 변화가 1 − cos ≤ 1.8e-07(최대 절대 차이 ≤ 5e-06)로 float32 반올림 수준이다.
- 따라서 C2에서 본 0.999976 차이는 **padding 폭(그리고 배치 크기)이 바뀌어 연산 모양이 달라질 때 bf16 정밀도에서만 드러나는 차이**다. padding이 계산 결과를 바꾸는 것(마스크 누출)은 아니다. fp32에서는 같은 변화가 결과를 바꾸지 않기 때문이다.
- 참고: 같은 배치에서 bf16과 fp32의 차이(cos 최솟값 0.999958)가 padding 차이보다 크다. 즉 bf16 자체의 오차 범위 안에 있는 차이다.
- 확인하지 않은 것(**미검증**): GPU 커널 수준의 원인(행렬 곱 분할·누적 순서가 폭과 배치 크기에 따라 바뀌는지). 이 실험은 '정밀도를 올리면 사라진다'까지만 보여준다.
- C2 주 결과(bf16)는 바꾸지 않았다. 이 단계는 검증 기준 완화의 근거만 보강한다.
