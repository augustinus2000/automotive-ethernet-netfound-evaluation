# c2b_fixed1_tolerance — C2 fixed1 중복 제거 검사의 허용오차 원인

```bash
bash repro/c2b_fixed1_tolerance/run_all.sh     # GPU 1개(CUDA_VISIBLE_DEVICES=0), 약 3분
```

C2의 fixed1 중복 제거 검사는 cos 최솟값이 0.999976이었다. 이 차이가 padding 폭 때문인지 bf16 정밀도 때문인지 구분한다.
C2와 같은 표본 4,096행을 아래 조건으로 임베딩하고 행마다 cos를 비교한다(C2 결과는 바꾸지 않음).

- 조건: 혼자(배치 1, 두 번), [행, 복사](배치 크기만), [행, 가장 긴 행](padding 폭 증가), C2와 같은 배치 256(표본 순서 / 프로토콜별)
- 정밀도: 각각 bf16과 fp32

| 스크립트 | 출력 |
|---|---|
| `01_tolerance.py` | `01_tolerance.csv`, `01_sample.csv`; `data/derived/c2b_fixed1_tolerance/emb_*.npy` |
| `02_report.py` | `TOLERANCE.md`, `manifest.json` |
