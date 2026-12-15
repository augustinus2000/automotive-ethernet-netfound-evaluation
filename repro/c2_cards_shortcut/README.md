# repro/c2_cards_shortcut — CarDS에서 netFound subflow 표현과 단순 통계량·세션 지름길 비교 (C2)

TOW-IDS 2단계(`repro/02_shortcut`)를 CarDS Ethernet에 적용한다.

## 실행

```bash
bash repro/c0_cards_dataset/run_all.sh      # C0 (packets parquet, 분할)
bash repro/c1_cards_coverage/run_all.sh     # C1 (view pcap, 비교용 ①③ 결과)
bash repro/c3_cards_baselines/run_all.sh    # C3 (진단 정의 recent_delay, threshold 함수 import)
bash repro/c2_cards_shortcut/run_all.sh
```

- 2단계 결과(`data/derived/02_shortcut`)는 임베딩 driver 검사에만 읽는다.
- 출력
  - 작은 결과 파일: `results/c2_cards_shortcut/` (git 추적). `CARDS_SHORTCUT.md`, CSV, `manifest.json`.
  - 중간 파일: `data/derived/c2_cards_shortcut/` (git 제외, 실행할 때마다 다시 만듦). flow·추출 파일, subflow arrow, 임베딩, 점수.
- 환경 변수: `CUDA_VISIBLE_DEVICES`(기본 0, GPU 1개), `C2_OUT_DIR`, `C2_DERIVED_DIR`, `C2_NPROC`(기본 32), `PCAPPLUSPLUS_BIN`, `PYTHON`.

## 정해 둔 사항

| 항목 | 값 |
|---|---|
| 분할·평가 집합 | `repro/c0_cards_dataset/splits.assign_split_cards`, `eval_masks`만 사용(C1 `traces()`) |
| 주 입력 | V2 분할 보정: ①③ 원본, ②만 C1 5-tuple 분할기. **원본 동작 아님** |
| 보조 | V2 원본 실행(PcapSplitter, pktcap만, kNN과 주요 baseline), V1 분할 보정(pktcap, fixed12), V2_noimp |
| subflow | pktcap(원본 tokenizer 수정 없이), fixed12(2단계 정의), fixed1(N = 1, 헤더 내용만) |
| 점수 | netFound-small frozen, masked pooling, kNN k = 10 고정(다른 k는 민감도) |
| memory / threshold | P1 train benign / P1 val benign |
| 주 요약 | 공격 5개 AUROC의 macro 평균, (a) `eval_a_xspur`와 (b) `eval_b_session` |
| 세션 진단 | `D_*` 점수는 평가 교란 진단이며 주 결과가 아님 |
| (a)−(b) 표시 | AUROC 차이 ≥ 0.05 |

## 단계

| 스크립트 | 내용 |
|---|---|
| `01_build_flows.py` | C1 view pcap의 sha256 확인. ①(원본), ②(fix: C1 분할기 / orig: PcapSplitter), ③(원본) 실행. ①과 V2의 ③ 결과가 C1과 바이트 단위로 같은지 확인. flow 파일 → 입력 레코드 → C0 `obs_idx` 매핑과 추출 prefix 검사. PcapSplitter가 모두 쓴 trace에서 두 분할기의 flow 분할이 같은지 확인 |
| `02_build_subflows.py` | pktcap tokenizer를 수정 없이 실행하고, 원본 함수로 각 행의 패킷을 다시 구해 모든 행이 같은지 검사. fixed12, fixed1 생성(fixed1 벡터화 구현은 표본에서 일반 구현과 같은지 검사) |
| `03_label.py` | subflow 표: 특징, 라벨, 평가 집합, 진단 열. 단계별 커버리지, 패킷 수 분포, 간접 경로 지표, ReplaceRTP flow 구성 |
| `04_embed.py` | netFound-small 임베딩(masked), 행 식별자 저장과 순서 검증. fixed1은 같은 모델 입력을 한 번만 임베딩(표본 직접 임베딩과 비교). 2단계 임베딩 재현으로 driver 검사 |
| `05_score.py` | kNN, Mahalanobis, baseline, 진단 점수. (a)/(b)/extra AUROC·AUPRC, 패킷 수 매칭, threshold, 정상끼리 비교 진단, V2_noimp |
| `06_input_checks.py` | 제외 정보가 netFound 입력에 들어가는지 시험(T1 입력 형식, T2 MAC·VLAN, T3 주소·포트, T4 절대 시각, T5 모델 밖 열) |
| `07_report.py` | `CARDS_SHORTCUT.md`, `manifest.json` |
