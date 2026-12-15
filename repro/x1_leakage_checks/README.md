# x1_leakage_checks — 데이터 누출 검증 (TOW-IDS 2단계, CarDS C2·C3)

```bash
bash repro/x1_leakage_checks/run_all.sh     # CPU, 약 3분
```

입력은 모두 읽기만 한다(TOW-IDS 원본 pcap, 2단계 `data/derived/02_shortcut`, CarDS zip·C0 parquet, C2 결과·표).
출력은 `results/x1_leakage_checks/`뿐이다. 요약과 해석은 `results/METHOD_CHECKS.md` B절.

| 스크립트 | 내용 | 출력 |
|---|---|---|
| `01_tow_preboundary.py` | subflow 밖 패킷으로 계산되는 값(방향·정렬 기준 패킷, IAT 참조 패킷)이 다른 split에 있는 subflow 수. 다시 만든 subflow가 2단계 행과 패킷·split까지 같은지 검사 | `01_preboundary_values.csv`, `01_preboundary_checks.csv` |
| `02_tow_overlap.py` | split 사이 패킷 공유, boundary subflow, 기억 집합과 같은 flow의 test subflow, dump1↔dump2 프레임 비교(사실 기록) | `02_*.csv` |
| `03_cards_traces.py` | 76개 trace의 sha256(zip 멤버, 로컬 pcapng 28개와 대조), 시간 구간 겹침, (프레임 해시, 시각) 교차 출현, 프레임 바이트 공유, C2 행의 role | `03_*.csv` |
| `04_cards_splitter_loss.py` | PcapSplitter가 쓰지 않은 패킷(원본 실행 − 분할 보정)을 P1 역할별로 | `04_splitter_loss.csv` |
| `05_manifest.py` | 코드·입력·출력 sha256 | `manifest.json` |

분할은 `repro/00_dataset/splits.assign_split`(TOW-IDS), `repro/c0_cards_dataset/splits.assign_split_cards`(CarDS)만 쓴다.
