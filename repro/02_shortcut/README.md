# repro/02_shortcut — subflow 방식에서 netFound 표현과 패킷 수 지름길 비교 (2단계)

## 실행

```bash
bash repro/01_coverage/run_all.sh          # 1단계 (필터 결과 pcap)
bash repro/01b_netfound_funnel/run_all.sh  # 1b단계 (추출 파일 sha256 대조용)
bash repro/02_shortcut/run_all.sh
```

- 소요 시간: 약 20분. GPU 1개(A40 기준)를 쓰며, 임베딩 추출과 kNN 계산에 사용한다.
- 재현성 확인(2026-10-15, commit `106949e`에서 `run_all.sh` 전체 재실행): `results/02_shortcut/`의 결과 파일과 임베딩·arrow·`subflows.parquet`의 sha256이 모두 같음. `manifest.json`에서는 생성 시각, git HEAD, `datasets` 캐시 파일(`cache-*.arrow`, 실행마다 이름이 달라짐) 항목만 바뀜.
- 출력은 두 곳으로 나뉜다.
  - 작은 결과 파일: `results/02_shortcut/` (git 추적). `SHORTCUT.md`, CSV, `manifest.json`.
  - 중간 파일: `data/derived/02_shortcut/` (git 제외, 실행할 때마다 다시 만듦). flow·추출 파일, subflow arrow, 임베딩, `subflows.parquet`.
- 환경 변수:
  - `CUDA_VISIBLE_DEVICES`: 사용할 GPU. 기본값 0
  - `TOWIDS_RAW_DIR`: 원본 pcap과 라벨 위치
  - `SHORTCUT_OUT_DIR`, `SHORTCUT_DERIVED_DIR`: 결과·중간 파일 위치
  - `PCAPPLUSPLUS_BIN`: PcapSplitter가 있는 디렉터리
  - `PYTHON`: Python 인터프리터

## 단계

| 스크립트 | 내용 |
|---|---|
| `01_build_subflows.py` | ②③ 원본 스크립트를 실행하고 1b 추출 파일과 sha256이 같은지 확인한다. `Tokenize_subflow_meta_pktcap.py`를 **수정 없이** 실행하고, 결과가 예전 arrow와 같은지 비교한다. 대조군 `fixed12`(12패킷 고정 길이)를 만든다 |
| `02_map_label.py` | subflow를 `packet_idx`로 매핑하고 검증한다. packet 라벨로 subflow 라벨을 다시 만들고 split을 배정한다(`splits.assign_split`) |
| `03_embed.py` | netFound-small 임베딩을 행 식별자와 함께 저장하고 행 순서를 검증한다. 예전 pickle을 재현하는지로 driver를 검증한다 |
| `04_score.py` | kNN(k=10 고정, 다른 k는 민감도), Mahalanobis, baseline, 패킷 수 매칭 AUROC, 분포, 경계 제외, 예전 감사 비교 |
| `05_report.py` | `SHORTCUT.md`와 `manifest.json` 생성 |

## 정해 둔 사항

| 항목 | 값 |
|---|---|
| k | 10, 미리 고정 (`sc_common.K_FIXED`) |
| fixed12 | 12패킷 고정. 패킷 수만 통제하며 duration과 burst 구조 차이는 남는다 |
| boundary | 패킷이 여러 split에 걸친 subflow. 평가에서 제외 |
| memory | dump1 + dump2의 train split 정상 subflow |
| test | test split. 두 dump 합산과 dump별 결과를 함께 보고 |

## pooling

| pooling | 정의 | 비고 |
|---|---|---|
| `masked` (주 결과) | attention_mask 위치만 평균 | 배치와 무관 |
| `original` | padding까지 평균 | 배치 구성에 따라 값이 달라진다. 예전 결과를 재현하는 배치 128로 arrow 순서대로 계산한다 |
