# DATASET_CHECK — TOW-IDS 원본 데이터 검증 (0단계)

이 파일은 `repro/00_dataset/run_checks.py`가 자동 생성한다. 손으로 고치지 말고 스크립트를 다시 실행할 것.

- 생성: 2026-10-15T12:57:34
- 입력(읽기 전용): `~/tow_ids_sparse_exp/data/raw`
- 라벨↔패킷 대응: 라벨 CSV에는 timestamp가 없음. 1열이 1..N 연속 패킷 번호이며 pcap 파일 순서의 i번째 패킷에 대응함(스크립트가 행 수·연속성·binary/attack 일관성을 확인하고, 어긋나면 중단).
- 시간: 별도 표기가 없으면 pcap 첫 패킷 기준 상대 시각(초). 길이는 wire length(FCS 제외).
- 파서 검증(scapy 표본 대조): dump1 checked=2198 mismatched=0; dump2 checked=2199 mismatched=0
- 판정 집계: {'일치': 54, '확인 불가': 21, '불일치': 13, '확인됨': 1}
- '확인 불가'는 (a) 비교할 논문 수치가 없는 관찰 항목, 또는 (b) pcap만으로 검증할 수 없는 가정을 뜻한다. 어느 쪽인지는 '판정 기준' 열에 적었다.

## 항목별 판정 수

| item | 불일치 | 일치 | 확인 불가 | 확인됨 |
|---|---|---|---|---|
| 1 패킷 수 | 3 | 12 | 0 | 0 |
| 2 프로토콜 | 0 | 3 | 0 | 0 |
| 3 패킷 크기 | 0 | 6 | 0 | 0 |
| 4 공격 특성 | 0 | 12 | 6 | 0 |
| 5 시간 구조 | 0 | 4 | 2 | 0 |
| 6 AERO 분할 | 10 | 10 | 1 | 0 |
| 7 AERO 재현 코드 | 0 | 5 | 8 | 1 |
| 7 공식 분할 | 0 | 1 | 0 | 0 |
| 8 P_I 규칙 | 0 | 1 | 4 | 0 |

## 요약 표

| 항목 | 검사 | 논문/기준 | 계산 결과 | 판정 | 판정 기준 | 근거 파일(results/00_dataset/) |
|---|---|---|---|---|---|---|
| 1 패킷 수 | Normal train 패킷 수 | 9547,912 | 954,912 (인쇄값에서 숫자 하나를 지우면 계산값과 같음 → 오타로 판단) | 불일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | Normal test 패킷 수 | 660,777 | 660,777 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | Frame injection train 패킷 수 | 35,112 | 35,112 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | Frame injection test 패킷 수 | 16,962 | 16,962 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | PTP sync train 패킷 수 | 64,635 | 64,635 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | PTP sync test 패킷 수 | 26,013 | 26,013 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | Switch(MAC flood) train 패킷 수 | 33,765 | 33,765 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | Switch(MAC flood) test 패킷 수 | 16,809 | 16,809 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | CAN DoS train 패킷 수 | 85,466 | 85,466 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | CAN DoS test 패킷 수 | 41,203 | 41,203 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | CAN replay train 패킷 수 | 29,847 | 29,847 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | CAN replay test 패킷 수 | 29,847 | 29,847 | 일치 | 정수 값이 정확히 같으면 일치 | 01_counts_vs_table1.csv |
| 1 패킷 수 | train 비율 열(같은 split 기준) | train 열 6개 | 6개 중 0개 일치 | 불일치 | 인쇄 비율과 같은 split 계산 비율(소수 첫째 자리 반올림)이 ±0.05%p 이내 | 01_counts_vs_table1.csv |
| 1 패킷 수 | test 비율 열(같은 split 기준) | test 열 6개 | 6개 중 0개 일치 | 불일치 | 인쇄 비율과 같은 split 계산 비율(소수 첫째 자리 반올림)이 ±0.05%p 이내 | 01_counts_vs_table1.csv |
| 1 패킷 수 | 비율 열 train/test 뒤바뀜 여부 | train↔test 교차 비교 | 12개 중 12개가 반대 split의 계산 비율과 일치 | 일치 | 모든 인쇄 비율이 반대 split 계산 비율과 ±0.05%p 이내이면 '뒤바뀜' 가설 일치 | 01_counts_vs_table1.csv |
| 2 프로토콜 | dump1 CAN/UDP 비율 | 약 68% (AERO) | 66.92% | 일치 | IPv4/UDP 패킷 / 전체 패킷이 기준값 ±2%p 이내 | 02_protocol_shares.csv |
| 2 프로토콜 | dump2 CAN/UDP 비율 | 약 68% (AERO) | 68.42% | 일치 | IPv4/UDP 패킷 / 전체 패킷이 기준값 ±2%p 이내 | 02_protocol_shares.csv |
| 2 프로토콜 | dump1+dump2 합산 CAN/UDP 비율 | 약 68% (AERO) | 67.51% | 일치 | 합산 기준, ±2%p 이내 | 02_protocol_shares.csv |
| 3 패킷 크기 | dump1 AVTP 길이 | 434 | 100.00% 범위 내, 상위 길이 {434: 287012, 242: 1} | 일치 | 해당 그룹 패킷의 ≥99%가 기준 길이(wire length, FCS 제외) 범위 | 03_size_distribution.csv |
| 3 패킷 크기 | dump2 AVTP 길이 | 434 | 100.00% 범위 내, 상위 길이 {434: 197961} | 일치 | 해당 그룹 패킷의 ≥99%가 기준 길이(wire length, FCS 제외) 범위 | 03_size_distribution.csv |
| 3 패킷 크기 | dump1 gPTP 길이 | 60–90 | 100.00% 범위 내, 상위 길이 {60: 69048, 90: 4413, 68: 553} | 일치 | 해당 그룹 패킷의 ≥99%가 기준 길이(wire length, FCS 제외) 범위 | 03_size_distribution.csv |
| 3 패킷 크기 | dump2 gPTP 길이 | 60–90 | 100.00% 범위 내, 상위 길이 {60: 29183, 90: 3170, 68: 397} | 일치 | 해당 그룹 패킷의 ≥99%가 기준 길이(wire length, FCS 제외) 범위 | 03_size_distribution.csv |
| 3 패킷 크기 | dump1 CAN_UDP 길이 | 60 | 100.00% 범위 내, 상위 길이 {60: 805458} | 일치 | 해당 그룹 패킷의 ≥99%가 기준 길이(wire length, FCS 제외) 범위 | 03_size_distribution.csv |
| 3 패킷 크기 | dump2 CAN_UDP 길이 | 60 | 100.00% 범위 내, 상위 길이 {60: 541574} | 일치 | 해당 그룹 패킷의 ≥99%가 기준 길이(wire length, FCS 제외) 범위 | 03_size_distribution.csv |
| 4 공격 특성 | dump1 F_I: AVTP 페이로드에 MPEG-TS 헤더 | MPEG-TS 헤더(0x47 0x40) 존재 | F_I sync 0x47 100.00%, '47 40' 3.03% / 정상 AVTP sync 100.00%, '47 40' 10.18% | 일치 | F_I 프레임 ≥99%의 두 TS 위치에 0x47 존재 (정상과의 차이는 별도 행) | 04_fi_vs_normal_avtp.csv |
| 4 공격 특성 | dump1 F_I vs 정상 AVTP 분포 차이 | (논문 비교값 없음) | 고유 PDU 비율 F_I 0.0019 vs 정상 1.0000; 정상과 동일 PDU 0.00%; PUSI 3.03% vs 10.18%; seq 연속 93.83% vs 99.14%; IAT 중앙값 109us vs 125us | 확인 불가 | 관찰 항목. 헤더 위치·스트림 ID·MAC 등 정적 필드는 같고 위 분포가 다름 | 04_fi_vs_normal_avtp.csv |
| 4 공격 특성 | dump2 F_I: AVTP 페이로드에 MPEG-TS 헤더 | MPEG-TS 헤더(0x47 0x40) 존재 | F_I sync 0x47 100.00%, '47 40' 3.03% / 정상 AVTP sync 100.00%, '47 40' 10.18% | 일치 | F_I 프레임 ≥99%의 두 TS 위치에 0x47 존재 (정상과의 차이는 별도 행) | 04_fi_vs_normal_avtp.csv |
| 4 공격 특성 | dump2 F_I vs 정상 AVTP 분포 차이 | (논문 비교값 없음) | 고유 PDU 비율 F_I 0.0039 vs 정상 1.0000; 정상과 동일 PDU 0.00%; PUSI 3.03% vs 10.18%; seq 연속 93.36% vs 99.38%; IAT 중앙값 112us vs 125us | 확인 불가 | 관찰 항목. 헤더 위치·스트림 ID·MAC 등 정적 필드는 같고 위 분포가 다름 | 04_fi_vs_normal_avtp.csv |
| 4 공격 특성 | dump1 M_F: 주소가 정상 트래픽에 없음 | 정상에 없는 주소 | 정상(두 dump)에 존재 비율 최대 0.00% | 일치 | 4개 필드 모두 ≤0.1% | 04_mf_addresses.csv |
| 4 공격 특성 | dump1 M_F: MAC/IP 무작위 | 무작위 MAC/IP | 비트 평균 [0.499, 0.5, 0.499, 0.499], 고유 주소 [6000, 6000, 6000, 6000]개, 주소당 최대 6.0회 반복 | 일치 | 고유 주소의 비트 평균이 0.45–0.55 (반복 사용은 별도 기록) | 04_mf_addresses.csv |
| 4 공격 특성 | dump2 M_F: 주소가 정상 트래픽에 없음 | 정상에 없는 주소 | 정상(두 dump)에 존재 비율 최대 0.00% | 일치 | 4개 필드 모두 ≤0.1% | 04_mf_addresses.csv |
| 4 공격 특성 | dump2 M_F: MAC/IP 무작위 | 무작위 MAC/IP | 비트 평균 [0.501, 0.5, 0.501, 0.502], 고유 주소 [3000, 3000, 3000, 3000]개, 주소당 최대 6.0회 반복 | 일치 | 고유 주소의 비트 평균이 0.45–0.55 (반복 사용은 별도 기록) | 04_mf_addresses.csv |
| 4 공격 특성 | dump1 C_D: 최고 우선순위 ID, 정상과 다른 포트 | 최고 우선순위 arbitration ID | C_D 포트 60000 / 정상 CAN 포트 60001–60027; data {'0x0': 85466} | 일치 | C_D 포트가 정상 CAN 포트 최솟값보다 작고 정상 집합에 없음 (포트=ID, 낮을수록 우선이라는 가정) | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump1 C_D: 포트 = CAN arbitration ID 대응 | 포트 = arbitration ID | payload(9B)는 DLC 1B + data 8B로 ID 필드가 없음 | 확인 불가 | pcap만으로는 포트↔ID 매핑을 검증할 수 없음 | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump1 C_R: ID(포트)가 정상과 같음 | 정상과 같은 ID | C_R 포트 26개, 정상 포트의 부분집합=True | 일치 | C_R 포트 집합 ⊆ 같은 dump의 정상 포트 집합 | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump1 C_R: 데이터만 다름 | 데이터가 정상과 다름 | (포트, payload)가 정상(두 dump)에 없는 비율 100.00%; payload가 어느 포트의 정상에도 없는 비율 100.00% | 일치 | C_R (포트, payload) 쌍의 ≥99%가 정상에 없음 (재전송이면 같은 쌍이 나와야 함) | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump2 C_D: 최고 우선순위 ID, 정상과 다른 포트 | 최고 우선순위 arbitration ID | C_D 포트 60000 / 정상 CAN 포트 60001–60027; data {'0x0': 41203} | 일치 | C_D 포트가 정상 CAN 포트 최솟값보다 작고 정상 집합에 없음 (포트=ID, 낮을수록 우선이라는 가정) | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump2 C_D: 포트 = CAN arbitration ID 대응 | 포트 = arbitration ID | payload(9B)는 DLC 1B + data 8B로 ID 필드가 없음 | 확인 불가 | pcap만으로는 포트↔ID 매핑을 검증할 수 없음 | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump2 C_R: ID(포트)가 정상과 같음 | 정상과 같은 ID | C_R 포트 26개, 정상 포트의 부분집합=True | 일치 | C_R 포트 집합 ⊆ 같은 dump의 정상 포트 집합 | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump2 C_R: 데이터만 다름 | 데이터가 정상과 다름 | (포트, payload)가 정상(두 dump)에 없는 비율 100.00%; payload가 어느 포트의 정상에도 없는 비율 100.00% | 일치 | C_R (포트, payload) 쌍의 ≥99%가 정상에 없음 (재전송이면 같은 쌍이 나와야 함) | 04_cd_cr_udp.csv |
| 4 공격 특성 | dump1 P_I: gPTP 메시지 유형·Sync/Follow-Up 패턴 | (논문 비교값 없음) | P_I {'Sync': 64635}, Sync seq 고유값 1.0개, Follow_Up 동반 0.00%, Sync 간격 중앙값 1.124ms / 정상 {'Sync': 4413, 'Follow_Up': 4413, 'Pdelay_Req': 553}, Follow_Up 동반 100.00%, Sync 간격 125.1ms; 송신 MAC P_I 00:fc:70:00:00:02 / 정상 00:fc:70:00:00:02 | 확인 불가 | 관찰 항목(논문 수치 없음) | 04_pi_gptp.csv |
| 4 공격 특성 | dump2 P_I: gPTP 메시지 유형·Sync/Follow-Up 패턴 | (논문 비교값 없음) | P_I {'Sync': 26013}, Sync seq 고유값 1.0개, Follow_Up 동반 0.00%, Sync 간격 중앙값 1.121ms / 정상 {'Sync': 3170, 'Follow_Up': 3170, 'Pdelay_Req': 397}, Follow_Up 동반 100.00%, Sync 간격 125.1ms; 송신 MAC P_I 00:fc:70:00:00:02 / 정상 00:fc:70:00:00:02 | 확인 불가 | 관찰 항목(논문 수치 없음) | 04_pi_gptp.csv |
| 5 시간 구조 | dump1 정상 초당 패킷 수 | 약 1750 pkt/s (AERO Fig.3) | 공격 없는 1초 구간 272개의 중앙값 1762 (평균 1751) | 일치 | 정상 패킷 전체 기준 중앙값이 ±10% 이내 (정상 UDP만의 값은 CSV) | 05_pps.csv |
| 5 시간 구조 | dump1 공격 순서 | C_D → C_R → M_F → F_I → P_I | C_D → C_R → M_F → F_I → P_I | 일치 | 공격 유형별 첫 패킷 시각 순서 | 05_attack_segments.csv |
| 5 시간 구조 | dump1 pcap 길이 | (논문 수치 없음) | 552.200s, 평균 2180 pkt/s, timestamp 단조 증가=True | 확인 불가 | 관찰 항목 | 05_capture_info.csv |
| 5 시간 구조 | dump2 정상 초당 패킷 수 | 약 1750 pkt/s (AERO Fig.3) | 공격 없는 1초 구간 239개의 중앙값 1708 (평균 1683) | 일치 | 정상 패킷 전체 기준 중앙값이 ±10% 이내 (정상 UDP만의 값은 CSV) | 05_pps.csv |
| 5 시간 구조 | dump2 공격 순서 | C_D → C_R → M_F → F_I → P_I | C_D → C_R → M_F → F_I → P_I | 일치 | 공격 유형별 첫 패킷 시각 순서 | 05_attack_segments.csv |
| 5 시간 구조 | dump2 pcap 길이 | (논문 수치 없음) | 396.629s, 평균 1996 pkt/s, timestamp 단조 증가=True | 확인 불가 | 관찰 항목 | 05_capture_info.csv |
| 6 AERO 분할 | dump1 train 5.00–60.00s benign | 97,715 | 97,754 (차이 +39); 정확히 맞는 변형: 3개 (예: first_packet, [a,b), 필터=length, 끝=printed) | 불일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump1 train 5.00–60.00s intrusion | 0 | 0 (차이 +0) | 일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump1 val 60.00–71.11s benign | 19,606 | 19,614 (차이 +8); 정확히 맞는 변형: 3개 (예: first_packet, [a,b), 필터=length, 끝=printed) | 불일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump1 val 60.00–71.11s intrusion | 0 | 0 (차이 +0) | 일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump1 test 71.11–547.20s benign | 819,586 | 819,935 (차이 +349); 정확히 맞는 변형: 3개 (예: first_packet, [a,b), 필터=length, 끝=last_minus_5s) | 불일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump1 test 71.11–547.20s intrusion | 248,080 | 248,080 (차이 +0) | 일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump2 train 5.00–80.00s benign | 130,520 | 130,575 (차이 +55); 정확히 맞는 변형: 3개 (예: first_packet, [a,b), 필터=length, 끝=printed) | 불일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump2 train 5.00–80.00s intrusion | 0 | 0 (차이 +0) | 일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump2 val 80.00–91.88s benign | 19,943 | 19,949 (차이 +6); 정확히 맞는 변형: 3개 (예: first_packet, [a,b), 필터=length, 끝=printed) | 불일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump2 val 80.00–91.88s intrusion | 0 | 0 (차이 +0) | 일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump2 test 91.89–391.63s benign | 496,151 | 496,369 (차이 +218); 정확히 맞는 변형: 6개 (예: first_packet, [a,b), 필터=length, 끝=printed) | 불일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump2 test 91.89–391.63s intrusion | 129,226 | 129,227 (차이 +1); 정확히 맞는 변형: 18개 (예: first_packet, [a,b), 필터=none, 끝=last_minus_5s) | 불일치 | 기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump1 시간 기준 = pcap 첫 패킷 | test 끝 547.20s | 첫 패킷 기준 pcap 길이 552.200s, 길이−5s = 547.200s | 일치 | test 끝값이 (첫 패킷 기준 마지막 패킷 시각 − 5s)와 0.01s 이내이면 첫 패킷 기준·마지막 5초 제외로 판단 | 05_capture_info.csv |
| 6 AERO 분할 | dump2 시간 기준 = pcap 첫 패킷 | test 끝 391.63s | 첫 패킷 기준 pcap 길이 396.629s, 길이−5s = 391.629s | 일치 | test 끝값이 (첫 패킷 기준 마지막 패킷 시각 − 5s)와 0.01s 이내이면 첫 패킷 기준·마지막 5초 제외로 판단 | 05_capture_info.csv |
| 6 AERO 분할 | dump2 검증 끝(91.88)–테스트 시작(91.89) 공백 | 구간 사이 0.01s | 91.88 ≤ t < 91.89 패킷 23개 (라벨 {'Normal': 23}) | 확인 불가 | 논문에 이 구간 처리 기술 없음. 개수만 보고 | 06_dump2_gap_91.88_91.89.csv |
| 6 AERO 분할 | extract_aero_features.py 값 = AERO Table II | Table II 12개 값 | 6/6행 동일 | 일치 | 스크립트의 paper_benign/paper_attack이 Table II와 같은지 (같으면 논문에서 옮긴 값으로 보고 계산 근거로 쓰지 않음) | 06_third_party_script_values.csv |
| 6 AERO 분할 | Table II 12개 값을 모두 재현하는 집계 정의 | Table II 전체 | 최소 오차 변형: 시간기준=first_packet, 경계=(a,b], 필터=length, test 끝=last_minus_5s → 총 절대오차 0, 정확히 맞은 칸 12/12 | 일치 | 변형 중 하나라도 12칸이 모두 같으면 일치. 길이 필터의 출처는 sallysooo/AERO data_utils.py(original)의 wirelen 규칙(7절). 이 저장소는 AERO 1저자 지도로 작성된 PyTorch 재현 코드(7절 출처) | 06_aero_variant_total_error.csv |
| 6 AERO 분할 | length 필터로 Table II 12칸 재현 | Table II 전체 | 정확히 맞은 칸 12/12, 총 절대오차 0 (benign 차이 +0,+0,+0,+0,+0,+0; intrusion 차이 +0,+0,+0,+0,+0,+0) | 일치 | 첫 패킷 기준, [a,b), test 끝 = 마지막 패킷−5s, 해당 필터 적용 시 12칸 모두 같으면 일치 | 06_aero_split_variants.csv |
| 6 AERO 분할 | protocol 필터로 Table II 12칸 재현 | Table II 전체 | 정확히 맞은 칸 6/12, 총 절대오차 5105 (benign 차이 -296,-57,-2608,-417,-62,-1665; intrusion 차이 +0,+0,+0,+0,+0,+0) | 불일치 | 첫 패킷 기준, [a,b), test 끝 = 마지막 패킷−5s, 해당 필터 적용 시 12칸 모두 같으면 일치 | 06_aero_split_variants.csv |
| 6 AERO 분할 | dump1 길이 필터와 프로토콜 필터가 같은 패킷 집합을 고름 | 동일 집합 | 길이 필터에만 포함 3,085개, 프로토콜 필터에만 포함 70개 | 불일치 | 두 필터의 선택 결과가 패킷 단위로 완전히 같으면 일치 | 06_filter_set_difference.csv |
| 6 AERO 분할 | dump2 길이 필터와 프로토콜 필터가 같은 패킷 집합을 고름 | 동일 집합 | 길이 필터에만 포함 2,230개, 프로토콜 필터에만 포함 50개 | 불일치 | 두 필터의 선택 결과가 패킷 단위로 완전히 같으면 일치 | 06_filter_set_difference.csv |
| 7 AERO 재현 코드 | sallysooo/AERO 출처 | AERO 저자 측 코드 여부 | 확인됨: PyTorch re-implementation of AERO prepared in the AERO authors' lab (the original TensorFlow implementation is not public) | 확인됨 | 저장소 밖 근거(사용자 제공): Provenance was confirmed privately by the repository owner; personal correspondence is not included in this public release | aero_provenance.json (repro/00_dataset/) |
| 7 AERO 재현 코드 | original wirelen 규칙 = {60,68,82,90,434} | {60,68,82,90,434} | {60: 'UDP', 68: 'PTP', 90: 'PTP', 82: 'AVTP', 434: 'AVTP'} | 일치 | data_utils.py의 df.loc[wirelen ...] 규칙에서 추출한 길이 집합이 같으면 일치 | 08_aero_code_rules.csv |
| 7 AERO 재현 코드 | original 규칙(라벨 특례 포함)이 남기는 패킷 = keep_length | 같은 패킷 집합 | 두 dump 모두 패킷 단위로 동일 | 일치 | P_I는 전부 60B라 라벨 특례가 집합을 바꾸지 않는지 확인 | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | original 분할 방식 | Table II 구간, 첫 패킷 기준, test 끝 = 마지막−5s | 구간 인자 Table II와 동일; monotime=abstime−min=True; [a,b] 양끝 포함 query=True; test는 끝 None 후 max−5s=True; 중복 timestamp +1ms 이동·재정렬=True | 일치 | 코드의 args와 trim 로직이 공식 분할 정의와 같은지 | 08_aero_code_rules.csv |
| 7 AERO 재현 코드 | extract_aero_features.py가 이 코드의 규칙을 따름 | 같은 규칙 | 길이 집합·길이→프로토콜·P_I 특례·양끝 포함·마지막 5초 제거 모두 동일; 자체 주석에 'third-party' 언급=True; 중복 timestamp 이동 없음=True | 일치 | 규칙 단위 비교. 코드는 복사가 아니라 재작성이므로 '이 저장소에서 왔다'는 직접 증거는 없음(주석의 public third-party implementation 언급만 있음) | 08_aero_code_rules.csv |
| 7 AERO 재현 코드 | M_F 프로토콜 칸 | (코드 규칙 적용 결과) | 60B→orig UDP/ver2 (dropped) (50,574) | 확인 불가 | 관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산) | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | ARP 프로토콜 칸 | (코드 규칙 적용 결과) | 42B→orig (dropped)/ver2 (dropped) (568); 60B→orig UDP/ver2 (dropped) (1,749) | 확인 불가 | 관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산) | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | 0x88f5 프로토콜 칸 | (코드 규칙 적용 결과) | 60B→orig UDP/ver2 (dropped) (2,116) | 확인 불가 | 관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산) | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | 0x22ea 프로토콜 칸 | (코드 규칙 적용 결과) | 60B→orig UDP/ver2 (dropped) (1,324) | 확인 불가 | 관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산) | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | 정상 gPTP Sync 프로토콜 칸 | (코드 규칙 적용 결과) | 60B→orig UDP/ver2 PTP (7,583) | 확인 불가 | 관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산) | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | P_I (gPTP Sync) 프로토콜 칸 | (코드 규칙 적용 결과) | 60B→orig PTP/ver2 PTP (90,648) | 확인 불가 | 관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산) | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | AVTP(untagged) 프로토콜 칸 | (코드 규칙 적용 결과) | 82B→orig AVTP/ver2 AVTP (126) | 확인 불가 | 관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산) | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | ver2에서 M_F가 빠지는 이유 | ver2: CAM table overflow 미탐지 | M_F는 IPv4 proto 0 → _is_ipv4_udp 거짓 → '' → trim_etc_protocols로 제거 (P_I만 라벨 특례로 복구) | 일치 | ver2 규칙 적용 시 M_F 전부 (dropped)이면 README 설명과 일치 | 08_aero_protocol_assignment.csv |
| 7 AERO 재현 코드 | original 프로토콜 칸의 라벨 의존 | (재현 코드 특성) | 정상 gPTP Sync(60B) 7,583개는 UDP, 같은 60B Sync인 P_I는 라벨 특례로 PTP → 프로토콜 특징(FG1/FG3)이 라벨에 따라 달라짐 | 확인 불가 | 관찰 항목. 이후 단계에서 이 규칙을 탐지 특징으로 쓰면 라벨 누수 | 08_aero_protocol_assignment.csv |
| 7 공식 분할 | splits.assign_split + keep_length로 Table II 12칸 | Table II 전체 | 12/12칸 일치, 문제 0건 | 일치 | test_splits.py: 12칸 + 불변조건(첫·마지막 패킷 keep_length, 경계 위 패킷 없음, 중복 timestamp 이동이 split을 바꾸지 않음) | 07_split_test.csv |
| 8 P_I 규칙 | P_I 특례 위치 | (코드 위치) | Modularization/src/utils/data_utils.py:173 `df.loc[df['y_desc'] == 'P_I', 'ProtocolType'] = 'PTP'`; Modularization/src/utils/data_utils_ver2.py:231 `if ydesc == 'P_I' and proto == '':`; Modularization/src/utils/data_utils_ver2.py:232 `proto = 'PTP'`; Modularization/src/utils/data_utils.py:119 `def _load_towids_dataset(cls, path_pcap, usec_unit, path_csv=None, **kwargs):` | 확인 불가 | 관찰 항목(코드 텍스트 검색) | 09_pi_rule_code_trace.csv |
| 8 P_I 규칙 | 특례 결과가 FG1·FG3·test 특징 생성에 쓰이는지 | (호출 흐름) | ProtocolType → FG1(data_utils.py:236), FG3(:299); test = args[2], args[5] (:570) → process_split(:505, :519, :539); eval_by_attack.py:63, :85, :122(6개 구간) | 확인 불가 | 관찰 항목(코드 텍스트 검색, 실행 안 함) | 09_pi_rule_code_trace.csv |
| 8 P_I 규칙 | 라벨에 따라 프로토콜 판별이 달라지는 test 패킷 | (계산) | 88,295개 (전부 60B, 특례가 없으면 UDP) — dump1 63,890, dump2 24,405; train/val 0개 | 확인 불가 | 관찰 항목. keep_length 기준 test 구간의 P_I 패킷 | 09_pi_rule_effect.csv |
| 8 P_I 규칙 | 영향받는 test 윈도우 (window 2048, stride 1) | (계산) | 264,811 / 1,688,949 (15.68%); 이상 윈도우 1,107,657 중 23.91% | 확인 불가 | 관찰 항목. 창 안에 P_I 패킷이 1개 이상이면 영향 | 09_pi_rule_effect.csv |
| 8 P_I 규칙 | 윈도우 정의 교차 확인: test 이상 윈도우 수 | 1,107,657 (validate_test.py:80 주석) | 1,107,657 | 일치 | 같은 창 정의로 계산한 test 이상 윈도우 수가 저장소 기록값과 같으면 일치 | 09_pi_rule_effect.csv |

## 상세

### 1. 패킷 수 (TOW-IDS Table I)

| cls | label | split | printed_count | computed_count | printed_ratio | computed_ratio_same_split | computed_ratio_other_split |
|---|---|---|---|---|---|---|---|
| Normal | Normal | train | 9547,912 | 954912 | 83.500 | 79.329 | 83.472 |
| Normal | Normal | test | 660,777 | 660777 | 79.300 | 83.472 | 79.329 |
| Frame injection | F_I | train | 35,112 | 35112 | 2.100 | 2.917 | 2.143 |
| Frame injection | F_I | test | 16,962 | 16962 | 2.900 | 2.143 | 2.917 |
| PTP sync | P_I | train | 64,635 | 64635 | 3.300 | 5.370 | 3.286 |
| PTP sync | P_I | test | 26,013 | 26013 | 5.400 | 3.286 | 5.370 |
| Switch(MAC flood) | M_F | train | 33,765 | 33765 | 2.100 | 2.805 | 2.123 |
| Switch(MAC flood) | M_F | test | 16,809 | 16809 | 2.800 | 2.123 | 2.805 |
| CAN DoS | C_D | train | 85,466 | 85466 | 5.200 | 7.100 | 5.205 |
| CAN DoS | C_D | test | 41,203 | 41203 | 7.100 | 5.205 | 7.100 |
| CAN replay | C_R | train | 29,847 | 29847 | 3.800 | 2.480 | 3.770 |
| CAN replay | C_R | test | 29,847 | 29847 | 2.500 | 3.770 | 2.480 |

split 합계(계산): train 1,203,737, test 791,611.

### 2. 프로토콜 구성

| dump | measure | packets | denominator | share |
|---|---|---|---|---|
| dump1 | IPv4/UDP (all labels) | 805527 | 1203737 | 0.6692 |
| dump1 | CAN-over-UDP dport 60000-60999 (all labels) | 805458 | 1203737 | 0.6691 |
| dump1 | IPv4/UDP (Normal only, / Normal) | 690214 | 954912 | 0.7228 |
| dump1 | group=0x22ea | 778 | 1203737 | 0.0006 |
| dump1 | group=0x88f5 | 1214 | 1203737 | 0.0010 |
| dump1 | group=ARP | 1350 | 1203737 | 0.0011 |
| dump1 | group=AVTP(untagged) | 74 | 1203737 | 0.0001 |
| dump1 | group=IPv4/UDP | 805527 | 1203737 | 0.6692 |
| dump1 | group=IPv4/other | 33765 | 1203737 | 0.0281 |
| dump1 | group=IPv6 | 2 | 1203737 | 0.0000 |
| dump1 | group=VLAN/AVTP | 287013 | 1203737 | 0.2384 |
| dump1 | group=gPTP | 74014 | 1203737 | 0.0615 |
| dump2 | IPv4/UDP (all labels) | 541624 | 791611 | 0.6842 |
| dump2 | CAN-over-UDP dport 60000-60999 (all labels) | 541574 | 791611 | 0.6841 |
| dump2 | IPv4/UDP (Normal only, / Normal) | 470574 | 660777 | 0.7122 |
| dump2 | group=0x22ea | 546 | 791611 | 0.0007 |
| dump2 | group=0x88f5 | 902 | 791611 | 0.0011 |
| dump2 | group=ARP | 967 | 791611 | 0.0012 |
| dump2 | group=AVTP(untagged) | 52 | 791611 | 0.0001 |
| dump2 | group=IPv4/UDP | 541624 | 791611 | 0.6842 |
| dump2 | group=IPv4/other | 16809 | 791611 | 0.0212 |
| dump2 | group=VLAN/AVTP | 197961 | 791611 | 0.2501 |
| dump2 | group=gPTP | 32750 | 791611 | 0.0414 |

전체 조합(EtherType × VLAN ID × inner type × IP proto × label)은 `02_protocol_breakdown.csv`.

### 3. 패킷 크기

caplen == wirelen 비율: {'dump1': 1.0, 'dump2': 1.0} (잘린 패킷 없음 여부).

VLAN 없는 0x22f0 프레임 수(크기 기준에서 제외, 상세는 CSV): {'dump1': 74, 'dump2': 52}.

그룹·PTP 메시지·라벨별 길이 분포는 `03_size_distribution.csv`.

### 4-1. F_I vs 정상 AVTP

| dump | label | frames | ts1_sync_0x47 | ts2_sync_0x47 | ts1_bytes_47_40 | ts2_bytes_47_40 | ts1_pusi | ts1_pid_65 | ts1_afc_3 | unique_pdu_ratio | pdu_identical_to_normal | seq_step_1 | iat_us_median | n_src_mac | n_stream_id | sdl_392 | tvd |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | Normal | 251901.0000 | 1.0000 | 1.0000 | 0.1018 | 0.1019 | 0.1018 | 0.9308 | 0.1190 | 1.0000 | nan | 0.9914 | 125.0000 | 1.0000 | 1.0000 | 1.0000 | nan |
| dump1 | F_I | 35112.0000 | 1.0000 | 1.0000 | 0.0303 | 0.0303 | 0.0303 | 0.9848 | 0.0455 | 0.0019 | 0.0000 | 0.9383 | 109.0000 | 1.0000 | 1.0000 | 1.0000 | nan |
| dump1 | TVD(Normal,F_I) ts1_b1 | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0715 |
| dump1 | TVD(Normal,F_I) ts1_pid | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0582 |
| dump1 | TVD(Normal,F_I) ts1_afc | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0736 |
| dump1 | TVD(Normal,F_I) ts1_cc | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.5001 |
| dump1 | TVD(Normal,F_I) ts2_b1 | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0716 |
| dump1 | TVD(Normal,F_I) ts2_pid | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0428 |
| dump1 | TVD(Normal,F_I) seq_step | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0535 |
| dump2 | Normal | 180999.0000 | 1.0000 | 1.0000 | 0.1018 | 0.1020 | 0.1018 | 0.9308 | 0.1190 | 1.0000 | nan | 0.9938 | 125.0000 | 1.0000 | 1.0000 | 1.0000 | nan |
| dump2 | F_I | 16962.0000 | 1.0000 | 1.0000 | 0.0303 | 0.0303 | 0.0303 | 0.9848 | 0.0455 | 0.0039 | 0.0000 | 0.9336 | 112.0000 | 1.0000 | 1.0000 | 1.0000 | nan |
| dump2 | TVD(Normal,F_I) ts1_b1 | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0715 |
| dump2 | TVD(Normal,F_I) ts1_pid | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0584 |
| dump2 | TVD(Normal,F_I) ts1_afc | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0736 |
| dump2 | TVD(Normal,F_I) ts1_cc | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.5004 |
| dump2 | TVD(Normal,F_I) ts2_b1 | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0717 |
| dump2 | TVD(Normal,F_I) ts2_pid | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0429 |
| dump2 | TVD(Normal,F_I) seq_step | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | nan | 0.0615 |

TS 위치: AVTP 헤더 24B + CIP 8B + SPH 4B 뒤(오프셋 36)와 그다음 source packet(오프셋 228). '47 40'은 sync byte 0x47 다음 바이트가 0x40(PUSI=1, PID 상위 비트 0)인 경우.

### 4-2. M_F 주소

| dump | field | packets | unique | unique_ratio | in_normal_any_dump | bit_mean | multicast_bit | max_repeats |
|---|---|---|---|---|---|---|---|---|
| dump1 | src_mac | 33765 | 6000 | 0.1777 | 0.0000 | 0.4993 | 0.4947 | 6.0000 |
| dump1 | dst_mac | 33765 | 6000 | 0.1777 | 0.0000 | 0.5005 | 0.5002 | 6.0000 |
| dump1 | ip_src | 33765 | 6000 | 0.1777 | 0.0000 | 0.4994 | nan | 6.0000 |
| dump1 | ip_dst | 33765 | 6000 | 0.1777 | 0.0000 | 0.4993 | nan | 6.0000 |
| dump1 | (src_mac,dst_mac,ip_src,ip_dst) tuples | 33765 | 6000 | nan | nan | nan | nan | nan |
| dump2 | src_mac | 16809 | 3000 | 0.1785 | 0.0000 | 0.5008 | 0.5067 | 6.0000 |
| dump2 | dst_mac | 16809 | 3000 | 0.1785 | 0.0000 | 0.4998 | 0.5080 | 6.0000 |
| dump2 | ip_src | 16809 | 3000 | 0.1785 | 0.0000 | 0.5013 | nan | 6.0000 |
| dump2 | ip_dst | 16809 | 3000 | 0.1785 | 0.0000 | 0.5020 | nan | 6.0000 |
| dump2 | (src_mac,dst_mac,ip_src,ip_dst) tuples | 16809 | 3000 | nan | nan | nan | nan | nan |

### 4-3. C_D / C_R (CAN-over-UDP)

| dump | label | packets | dports | n_dports | dports_subset_of_normal | min_dport | normal_can_port_min | normal_can_port_max | n_src_mac | n_src_ip | n_sport | unique_payloads | port_payload_seen_in_normal_same_dump | port_payload_seen_in_normal_any_dump | payload_seen_in_normal_any_port | dlc_values | top_data |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | Normal | 690214 | 67,5353,60001,60002,60003,60004,60005,60006,60007,60008,60009,60010,60011,60012,60013,60014,60015,60016,60017,60018,60019,60020,60021,60022,60023,60024,60025,60026,60027 | 29 | True | 67 | 60001 | 60027 | 5 | 3 | 28 | 164135 | nan | nan | nan | {8: 647759, 5: 35318, 2: 7068, 1: 68} | {'0x1400000000000000': 35376, '0xff00ff0000': 35336} |
| dump1 | C_D | 85466 | 60000 | 1 | False | 60000 | 60001 | 60027 | 1 | 1 | 1 | 1 | 0.0000 | 0.0000 | 1.0000 | {8: 85466} | {'0x0': 85466} |
| dump1 | C_R | 29847 | 60001,60002,60003,60004,60005,60006,60007,60008,60009,60010,60011,60012,60013,60014,60015,60016,60017,60018,60019,60020,60021,60022,60023,60024,60025,60026 | 26 | True | 60001 | 60001 | 60027 | 1 | 1 | 25 | 7932 | 0.0000 | 0.0000 | 0.0000 | {8: 28003, 5: 1536, 2: 308} | {'0x150000000000f00f': 1538, '0x2110ff00fff00f': 1537} |
| dump2 | Normal | 470574 | 67,60001,60002,60003,60004,60005,60006,60007,60008,60009,60010,60011,60012,60013,60014,60015,60016,60017,60018,60019,60020,60021,60022,60023,60024,60025,60026,60027 | 28 | True | 67 | 60001 | 60027 | 4 | 2 | 28 | 124834 | nan | nan | nan | {8: 441627, 5: 24076, 2: 4821, 1: 50} | {'0x1400000000000000': 24119, '0xff00ff0000': 24086} |
| dump2 | C_D | 41203 | 60000 | 1 | False | 60000 | 60001 | 60027 | 1 | 1 | 1 | 1 | 0.0000 | 0.0000 | 1.0000 | {8: 41203} | {'0x0': 41203} |
| dump2 | C_R | 29847 | 60001,60002,60003,60004,60005,60006,60007,60008,60009,60010,60011,60012,60013,60014,60015,60016,60017,60018,60019,60020,60021,60022,60023,60024,60025,60026 | 26 | True | 60001 | 60001 | 60027 | 1 | 1 | 26 | 7932 | 0.0000 | 0.0000 | 0.0000 | {8: 28003, 5: 1536, 2: 308} | {'0x150000000000f00f': 1538, '0x2110ff00fff00f': 1537} |

### 4-4. P_I (gPTP)

| dump | label | packets | msg_types | src_macs | dst_macs | n_clock_id | sync_n | sync_unique_seq | sync_seq_top | sync_flags | sync_with_followup_same_seq | sync_interval_ms_median | sync_logint |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | Normal | 9379 | {'Sync': 4413, 'Follow_Up': 4413, 'Pdelay_Req': 553} | 00:fc:70:00:00:02 | 01:80:c2:00:00:0e | 1.0000 | 4413.0000 | 4413.0000 | {29827: 1, 25415: 1} | {520: 4413} | 1.0000 | 125.1360 | {-3: 4413} |
| dump1 | P_I | 64635 | {'Sync': 64635} | 00:fc:70:00:00:02 | 01:80:c2:00:00:0e | 1.0000 | 64635.0000 | 1.0000 | {18895: 64635} | {520: 64635} | 0.0000 | 1.1240 | {-3: 64635} |
| dump1 | Normal Sync inside P_I window | 623 | nan | nan | nan | nan | nan | nan | nan | nan | nan | 125.1370 | nan |
| dump2 | Normal | 6737 | {'Sync': 3170, 'Follow_Up': 3170, 'Pdelay_Req': 397} | 00:fc:70:00:00:02 | 01:80:c2:00:00:0e | 1.0000 | 3170.0000 | 3170.0000 | {34299: 1, 31130: 1} | {520: 3170} | 1.0000 | 125.1370 | {-3: 3170} |
| dump2 | P_I | 26013 | {'Sync': 26013} | 00:fc:70:00:00:02 | 01:80:c2:00:00:0e | 1.0000 | 26013.0000 | 1.0000 | {18895: 26013} | {520: 26013} | 0.0000 | 1.1210 | {-3: 26013} |
| dump2 | Normal Sync inside P_I window | 236 | nan | nan | nan | nan | nan | nan | nan | nan | nan | 125.1370 | nan |

### 5. 시간 구조

capture 정보

| dump | first_ts | last_ts | duration_s | packets | mean_pps | ts_monotonic |
|---|---|---|---|---|---|---|
| dump1 | 1599904264.715221 | 1599904816.915384 | 552.200163 | 1203737 | 2179.892511 | True |
| dump2 | 1599904979.795192 | 1599905376.423838 | 396.628646 | 791611 | 1995.849286 | True |

공격 구간(간격 > 1.0s이면 구간 분리, 시각은 pcap 첫 패킷 기준 초)

| dump | attack | segment | start_s | end_s | length_s | packets |
|---|---|---|---|---|---|---|
| dump1 | C_D | 1 | 79.147 | 137.497 | 58.350 | 85466 |
| dump1 | C_R | 1 | 170.429 | 214.111 | 43.682 | 29847 |
| dump1 | M_F | 1 | 266.023 | 286.022 | 19.999 | 16788 |
| dump1 | M_F | 2 | 292.292 | 312.290 | 19.998 | 16977 |
| dump1 | F_I | 1 | 365.724 | 405.874 | 40.150 | 24684 |
| dump1 | F_I | 2 | 411.643 | 428.552 | 16.909 | 10428 |
| dump1 | P_I | 1 | 470.122 | 510.221 | 40.099 | 35478 |
| dump1 | P_I | 2 | 515.002 | 548.056 | 33.054 | 29157 |
| dump2 | C_D | 1 | 91.944 | 121.739 | 29.795 | 41203 |
| dump2 | C_R | 1 | 154.502 | 199.998 | 45.497 | 29847 |
| dump2 | M_F | 1 | 249.890 | 269.889 | 19.999 | 16809 |
| dump2 | F_I | 1 | 304.006 | 331.709 | 27.704 | 16962 |
| dump2 | P_I | 1 | 363.945 | 393.432 | 29.487 | 26013 |

초당 패킷 수

| dump | measure | seconds | median | mean | p5 | p95 |
|---|---|---|---|---|---|---|
| dump1 | normal pkt/s (attack-free full seconds) | 272 | 1761.5 | 1751.4 | 1602.3 | 1829.0 |
| dump1 | normal_udp pkt/s (attack-free full seconds) | 272 | 1288.0 | 1272.2 | 1127.8 | 1303.0 |
| dump1 | total pkt/s (attack-free full seconds) | 272 | 1761.5 | 1751.4 | 1602.3 | 1829.0 |
| dump2 | normal pkt/s (attack-free full seconds) | 239 | 1708.0 | 1683.0 | 1548.7 | 1786.1 |
| dump2 | normal_udp pkt/s (attack-free full seconds) | 239 | 1233.0 | 1205.7 | 1069.8 | 1273.1 |
| dump2 | total pkt/s (attack-free full seconds) | 239 | 1708.0 | 1683.0 | 1548.7 | 1786.1 |

### 6. AERO Table II 분할

기본 정의 결과

| dump | split | start | end | end_used | benign | intrusion | paper_benign | paper_intrusion | d_benign | d_intrusion |
|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | train | 5.00 | 60.00 | 60.00 | 97754 | 0 | 97715 | 0 | 39 | 0 |
| dump1 | val | 60.00 | 71.11 | 71.11 | 19614 | 0 | 19606 | 0 | 8 | 0 |
| dump1 | test | 71.11 | 547.20 | 547.20 | 819935 | 248080 | 819586 | 248080 | 349 | 0 |
| dump2 | train | 5.00 | 80.00 | 80.00 | 130575 | 0 | 130520 | 0 | 55 | 0 |
| dump2 | val | 80.00 | 91.88 | 91.88 | 19949 | 0 | 19943 | 0 | 6 | 0 |
| dump2 | test | 91.89 | 391.63 | 391.63 | 496369 | 129227 | 496151 | 129226 | 218 | 1 |

변형별 총 절대오차(6구간 × benign/intrusion 합)

| time_base | closure | packet_filter | end_mode | err | cells_exact |
|---|---|---|---|---|---|
| first_packet | (a,b] | length | last_minus_5s | 0 | 12 |
| first_packet | [a,b) | length | last_minus_5s | 0 | 12 |
| first_packet | [a,b] | length | last_minus_5s | 0 | 12 |
| first_packet | (a,b] | length | printed | 2 | 10 |
| first_packet | [a,b) | length | printed | 2 | 10 |
| first_packet | [a,b] | length | printed | 2 | 10 |
| first_packet | (a,b] | none | printed | 676 | 5 |
| first_packet | (a,b] | none | last_minus_5s | 676 | 6 |
| first_packet | [a,b) | none | printed | 676 | 5 |
| first_packet | [a,b) | none | last_minus_5s | 676 | 6 |
| first_packet | [a,b] | none | printed | 676 | 5 |
| first_packet | [a,b] | none | last_minus_5s | 676 | 6 |
| first_packet_floor_sec | (a,b] | length | printed | 2046 | 4 |
| first_packet_floor_sec | [a,b) | length | printed | 2046 | 4 |
| first_packet_floor_sec | [a,b] | length | printed | 2046 | 4 |
| first_packet_floor_sec | (a,b] | none | printed | 2269 | 4 |
| first_packet_floor_sec | [a,b) | none | printed | 2269 | 4 |
| first_packet_floor_sec | [a,b] | none | printed | 2269 | 4 |
| first_packet_floor_sec | (a,b] | protocol | last_minus_5s | 2693 | 6 |
| first_packet_floor_sec | [a,b) | protocol | last_minus_5s | 2693 | 6 |
| first_packet_floor_sec | [a,b] | protocol | last_minus_5s | 2693 | 6 |
| first_packet_floor_sec | (a,b] | length | last_minus_5s | 2890 | 6 |
| first_packet_floor_sec | [a,b) | length | last_minus_5s | 2890 | 6 |
| first_packet_floor_sec | [a,b] | length | last_minus_5s | 2890 | 6 |
| first_packet_floor_sec | (a,b] | none | last_minus_5s | 3550 | 6 |
| first_packet_floor_sec | [a,b) | none | last_minus_5s | 3550 | 6 |
| first_packet_floor_sec | [a,b] | none | last_minus_5s | 3550 | 6 |
| first_packet | (a,b] | protocol | last_minus_5s | 5105 | 6 |
| first_packet | [a,b) | protocol | last_minus_5s | 5105 | 6 |
| first_packet | [a,b] | protocol | last_minus_5s | 5105 | 6 |
| first_packet | (a,b] | protocol | printed | 5107 | 5 |
| first_packet | [a,b) | protocol | printed | 5107 | 5 |
| first_packet | [a,b] | protocol | printed | 5107 | 5 |
| first_packet_floor_sec | (a,b] | protocol | printed | 6653 | 4 |
| first_packet_floor_sec | [a,b) | protocol | printed | 6653 | 4 |
| first_packet_floor_sec | [a,b] | protocol | printed | 6653 | 4 |

변형: 시간 기준(첫 패킷 / 첫 패킷 초 단위 내림) × 경계(`[a,b)`, `(a,b]`, `[a,b]`) × 패킷 필터(none / length: sallysooo/AERO data_utils.py(original)의 wirelen 규칙 [60, 68, 82, 90, 434] / protocol: ['IPv4/UDP', 'IPv4/other', 'VLAN/AVTP', 'gPTP']만 유지) × test 끝(인쇄값 / 마지막 패킷−5s 정확값). 길이 필터의 출처는 7절(AERO 재현 코드 대조) 참고. AERO 논문 본문에 이 규칙이 있는지는 별도 확인 필요.

필터별 재현 결과(첫 패킷 기준, [a,b), test 끝 = 마지막 패킷−5s; 차이 순서는 dump1 train,val,test, dump2 train,val,test)

| packet_filter | cells_exact | total_abs_err | d_benign | d_intrusion |
|---|---|---|---|---|
| none | 6 | 676 | +39,+8,+350,+55,+6,+218 | +0,+0,+0,+0,+0,+0 |
| length | 12 | 0 | +0,+0,+0,+0,+0,+0 | +0,+0,+0,+0,+0,+0 |
| protocol | 6 | 5105 | -296,-57,-2608,-417,-62,-1665 | +0,+0,+0,+0,+0,+0 |

길이 필터와 프로토콜 필터의 선택 차이

| dump | selected_by | group | wirelen | label | packets |
|---|---|---|---|---|---|
| dump1 | length_only | 0x22ea | 60 | Normal | 778 |
| dump1 | length_only | 0x88f5 | 60 | Normal | 1214 |
| dump1 | length_only | ARP | 60 | Normal | 1019 |
| dump1 | length_only | AVTP(untagged) | 82 | Normal | 74 |
| dump1 | protocol_only | IPv4/UDP | 160 | Normal | 1 |
| dump1 | protocol_only | IPv4/UDP | 342 | Normal | 52 |
| dump1 | protocol_only | IPv4/UDP | 384 | Normal | 16 |
| dump1 | protocol_only | VLAN/AVTP | 242 | Normal | 1 |
| dump2 | length_only | 0x22ea | 60 | Normal | 546 |
| dump2 | length_only | 0x88f5 | 60 | Normal | 902 |
| dump2 | length_only | ARP | 60 | Normal | 730 |
| dump2 | length_only | AVTP(untagged) | 82 | Normal | 52 |
| dump2 | protocol_only | IPv4/UDP | 342 | Normal | 38 |
| dump2 | protocol_only | IPv4/UDP | 384 | Normal | 12 |

dump2 91.88–91.89s 패킷

| idx | t_rel | label | group | wirelen |
|---|---|---|---|---|
| 155754 | 91.880867 | Normal | IPv4/UDP | 60 |
| 155755 | 91.882325 | Normal | VLAN/AVTP | 434 |
| 155756 | 91.882361 | Normal | VLAN/AVTP | 434 |
| 155757 | 91.882452 | Normal | VLAN/AVTP | 434 |
| 155758 | 91.882577 | Normal | VLAN/AVTP | 434 |
| 155759 | 91.882636 | Normal | IPv4/UDP | 60 |
| 155760 | 91.882704 | Normal | VLAN/AVTP | 434 |
| 155761 | 91.882827 | Normal | VLAN/AVTP | 434 |
| 155762 | 91.882948 | Normal | VLAN/AVTP | 434 |
| 155763 | 91.883073 | Normal | VLAN/AVTP | 434 |
| 155764 | 91.883198 | Normal | VLAN/AVTP | 434 |
| 155765 | 91.883325 | Normal | VLAN/AVTP | 434 |
| 155766 | 91.883450 | Normal | VLAN/AVTP | 434 |
| 155767 | 91.883574 | Normal | VLAN/AVTP | 434 |
| 155768 | 91.883582 | Normal | IPv4/UDP | 60 |
| 155769 | 91.883698 | Normal | VLAN/AVTP | 434 |
| 155770 | 91.883824 | Normal | VLAN/AVTP | 434 |
| 155771 | 91.883948 | Normal | VLAN/AVTP | 434 |
| 155772 | 91.884480 | Normal | IPv4/UDP | 60 |
| 155773 | 91.885406 | Normal | IPv4/UDP | 60 |
| 155774 | 91.886271 | Normal | IPv4/UDP | 60 |
| 155775 | 91.887165 | Normal | IPv4/UDP | 60 |
| 155776 | 91.888375 | Normal | IPv4/UDP | 60 |

`~/tow_ids_sparse_exp/scripts/extract_aero_features.py`의 paper_benign/paper_attack 값 비교

| dump | split | script_benign | script_attack | paper_benign | paper_intrusion | same |
|---|---|---|---|---|---|---|
| dump1 | train | 97715 | 0 | 97715 | 0 | True |
| dump1 | val | 19606 | 0 | 19606 | 0 | True |
| dump1 | test | 819586 | 248080 | 819586 | 248080 | True |
| dump2 | train | 130520 | 0 | 130520 | 0 | True |
| dump2 | val | 19943 | 0 | 19943 | 0 | True |
| dump2 | test | 496151 | 129226 | 496151 | 129226 | True |

### 7. AERO 재현 코드 대조

저장소 `https://github.com/sallysooo/AERO` commit `38765ca067174eacca6f5458d4bc88aac9563819` (2025-08-16 16:18:44 +0900), 작업 트리 변경 없음=True. 커밋 작성자: Jisoo Kim <<redacted>>, kimjisoo <<redacted>>, sallysooo <<redacted>>. README는 스스로를 AERO의 'modular PyTorch reproduction'이라고 소개하며, **출처: 확인됨** — PyTorch re-implementation of AERO prepared in the AERO authors' lab (the original TensorFlow implementation is not public). 근거(사용자 제공, 스크립트로 독립 검증하지 않음): Provenance was confirmed privately by the repository owner; personal correspondence is not included in this public release. 코드는 읽기만 했고 실행하지 않았다.

**original (`data_utils.py`)**: wire length로 프로토콜 판별 — 60B→UDP, 68/90B→PTP, 82/434B→AVTP, 그 외는 '' → 제거. 추가로 `y_desc == 'P_I'`이면 PTP로 덮어씀(라벨 사용). 중복 timestamp는 +1ms씩 밀고 abstime으로 재정렬. monotime = abstime − 첫 패킷. 분할은 `trim(start, end)`가 `start <= monotime <= end`(양끝 포함), test는 끝 None으로 자른 뒤 `max − 5s`로 다시 자름. train/valid/test = 각 dump의 Train/Validation/Test 구간을 이어붙임(splits = train [0,3], valid [1,4], test [2,5]), 창 2048·stride 1, test 창 라벨은 창 안 최대값.

**ver2 (`data_utils_ver2.py`)**: EtherType 파싱으로 판별 — (VLAN이면 내부) 0x22F0→AVTP, 0x88F7→PTP, IPv4이고 proto 17→UDP, 그 외 '' → 제거; P_I가 ''이면 PTP로 복구. train/valid에 이상 라벨이 없음을 assert. 분할 구간·trim은 original과 같음.

규칙 추출 결과

| source | rule | value |
|---|---|---|
| original | length_map | {60: 'UDP', 68: 'PTP', 90: 'PTP', 82: 'AVTP', 434: 'AVTP'} |
| original | label_special | [('P_I', 'PTP')] |
| original | drop_unassigned | True |
| original | split_args | [('dataset_train', 'Train', '5', '60', 'False'), ('dataset_train', 'Validation', '60', '71.11', 'False'), ('dataset_train', 'Test', '71.11', 'None', 'True'), ('dataset_test', 'Train', '5', '80', 'False'), ('dataset_test', 'Validation', '80', '91.88', 'False'), ('dataset_test', 'Test', '91.89', 'None', 'True')] |
| original | inclusive_query | True |
| original | last5_rule | True |
| original | dup_ts_shift_1ms | True |
| original | sorted_by_abstime | True |
| original | time_base_first_packet | True |
| ver2 | ethertype_avtp | True |
| ver2 | ethertype_ptp | True |
| ver2 | ipv4_udp_only | True |
| ver2 | unknown_dropped | True |
| ver2 | vlan_single_tag_at_12 | True |
| ver2 | label_special_if_missed | True |
| ver2 | train_valid_benign_assert | True |
| ver2 | no_wirelen_rule | True |
| extract_aero_features.py | valid_lengths | [60, 68, 82, 90, 434] |
| extract_aero_features.py | udp_60 | True |
| extract_aero_features.py | ptp_68_90 | True |
| extract_aero_features.py | avtp_82_434 | True |
| extract_aero_features.py | label_special_pi | True |
| extract_aero_features.py | inclusive_query | True |
| extract_aero_features.py | trim_last5 | True |
| extract_aero_features.py | mentions_third_party | True |
| extract_aero_features.py | dup_ts_shift | False |

원본 패킷 종류별 original / ver2 프로토콜 칸 (두 dump 합산은 CSV에서 dump별로 확인)

| kind | label | wirelen | orig | ver2 | packets |
|---|---|---|---|---|---|
| 0x22ea | Normal | 60 | UDP | (dropped) | 1324 |
| 0x88f5 | Normal | 60 | UDP | (dropped) | 2116 |
| ARP | Normal | 42 | (dropped) | (dropped) | 568 |
| ARP | Normal | 60 | UDP | (dropped) | 1749 |
| AVTP(untagged) | Normal | 82 | AVTP | AVTP | 126 |
| IPv4/UDP | C_D | 60 | UDP | UDP | 126669 |
| IPv4/UDP | C_R | 60 | UDP | UDP | 59694 |
| IPv4/UDP | Normal | 60 | UDP | UDP | 1160669 |
| IPv4/UDP | Normal | 160 | (dropped) | UDP | 1 |
| IPv4/UDP | Normal | 342 | (dropped) | UDP | 90 |
| IPv4/UDP | Normal | 384 | (dropped) | UDP | 28 |
| IPv4/other | M_F | 60 | UDP | (dropped) | 50574 |
| IPv6 | Normal | 70 | (dropped) | (dropped) | 1 |
| IPv6 | Normal | 238 | (dropped) | (dropped) | 1 |
| VLAN/AVTP | F_I | 434 | AVTP | AVTP | 52074 |
| VLAN/AVTP | Normal | 242 | (dropped) | AVTP | 1 |
| VLAN/AVTP | Normal | 434 | AVTP | AVTP | 432899 |
| gPTP/Follow_Up | Normal | 90 | PTP | PTP | 7583 |
| gPTP/Pdelay_Req | Normal | 68 | PTP | PTP | 950 |
| gPTP/Sync | Normal | 60 | UDP | PTP | 7583 |
| gPTP/Sync | P_I | 60 | PTP | PTP | 90648 |

ver2 규칙으로 집계한 분할별 패킷 수(참고)

| dump | split | benign | intrusion |
|---|---|---|---|
| dump1 | train | 97427 | 0 |
| dump1 | val | 19551 | 0 |
| dump1 | test | 817042 | 214315 |
| dump2 | train | 130113 | 0 |
| dump2 | val | 19883 | 0 |
| dump2 | test | 494526 | 112417 |

공식 분할 테스트 (`repro/00_dataset/test_splits.py`)

| dump | split | benign | intrusion | paper_benign | paper_intrusion | ok |
|---|---|---|---|---|---|---|
| dump1 | train | 97715 | 0 | 97715 | 0 | True |
| dump1 | val | 19606 | 0 | 19606 | 0 | True |
| dump1 | test | 819586 | 248080 | 819586 | 248080 | True |
| dump2 | train | 130520 | 0 | 130520 | 0 | True |
| dump2 | val | 19943 | 0 | 19943 | 0 | True |
| dump2 | test | 496151 | 129226 | 496151 | 129226 | True |

전체 패킷의 split 배정(필터 없음): {"dump1": {"train": 97754, "val": 19614, "test": 1068016, "excluded": 18353}, "dump2": {"train": 130575, "val": 19949, "test": 625595, "excluded": 15492}}; test 끝: {"dump1": 547.200163, "dump2": 391.628646}; AERO 중복 timestamp 이동 대상(keep_length): {"dump1": [], "dump2": [{"dump": "dump2", "packet_idx": 104426, "t_rel": 62.05059, "split": "train"}]}

### 8. AERO 재현 코드의 P_I 라벨 의존 규칙

저장소 commit `38765ca067174eacca6f5458d4bc88aac9563819`. 코드는 텍스트로 검색만 했고 실행하지 않았다. 수치는 이 저장소(`repro/00_dataset`)의 파서·`splits.assign_split`·`keep_length`로 계산했다.

**코드 위치와 호출 흐름**

| file | line | code | role |
|---|---|---|---|
| Modularization/src/utils/data_utils.py | 173 | df.loc[df['y_desc'] == 'P_I', 'ProtocolType'] = 'PTP' | P_I 특례: 라벨이 P_I인 패킷의 ProtocolType을 PTP로 설정 |
| Modularization/src/utils/data_utils_ver2.py | 231 | if ydesc == 'P_I' and proto == '': | ver2 P_I 특례(조건): 파싱 결과가 ''일 때만 |
| Modularization/src/utils/data_utils_ver2.py | 232 | proto = 'PTP' | ver2 P_I 특례(대입) |
| Modularization/src/utils/data_utils.py | 119 | def _load_towids_dataset(cls, path_pcap, usec_unit, path_csv=None, **kwargs): | 특례가 들어 있는 로더 |
| Modularization/src/utils/data_utils.py | 112 | self.df = df[df['ProtocolType'] != ''].copy() | ProtocolType이 ''인 패킷 제거(생성자) |
| Modularization/src/utils/data_utils.py | 340 | dataset_train = PktDataset.towids_train() | 모듈 import 시 dump1 로드 |
| Modularization/src/utils/data_utils.py | 341 | dataset_test = PktDataset.towids_test() | 모듈 import 시 dump2 로드 |
| Modularization/src/utils/data_utils.py | 357 | def do(dataset, purpose, time_start, time_end, trim_last_5sec): | 구간 자르기(ProtocolType 열 유지) |
| Modularization/src/utils/data_utils.py | 236 | proto_seq = df['ProtocolType'].map(idx).values # [2, 0, 0, 1, 2] | FG1 전이 행렬 입력 |
| Modularization/src/utils/data_utils.py | 299 | protos = df['ProtocolType'].map(idx).values | FG3 시간 통계 입력 |
| Modularization/src/utils/data_utils.py | 265 | def do_fg2_payload(self, window_size=2048, byte_start=0x22, byte_end=0x22 + 9) -> np.array: | FG2 (ProtocolType 미사용) |
| Modularization/src/utils/data_utils.py | 505 | _, dataset_sub = do(*arg) | process_split: 6개 구간 모두 자름 |
| Modularization/src/utils/data_utils.py | 519 | T = dataset.do_fg1_transition_matrix() | process_split: FG1 생성 |
| Modularization/src/utils/data_utils.py | 539 | S = dataset.do_fg3_statistics() | process_split: FG3 생성 |
| Modularization/src/utils/data_utils.py | 570 | splits = {'train': [0, 3], 'valid': [1, 4], 'test': [2, 5]} | test = args[2](dump1 Test), args[5](dump2 Test) |
| Modularization/src/training/step5.2-threshold_determining.py | 22 | _, _, test_loader = get_processed_dataloader() | test 특징 사용처 |
| Modularization/src/training/validate_test.py | 71 | _, _, test_loader = get_processed_dataloader() | test 특징 사용처 |
| Modularization/src/training/validate_test.py | 80 | # Number of anomalous samples(test_labels : 1) in test set: 1107657 | 저장소에 기록된 test 이상 창 수 |
| Modularization/src/evaluation/eval_by_attack.py | 63 | T = dataset.do_fg1_transition_matrix(window_size=window_size) | 공격별 평가: FG1 직접 생성 |
| Modularization/src/evaluation/eval_by_attack.py | 85 | S = dataset.do_fg3_statistics(window_size=window_size)  # (num_windows,3,3) | 공격별 평가: FG3 직접 생성 |
| Modularization/src/evaluation/eval_by_attack.py | 122 | for split_idx in range(6): | 공격별 평가: 6개 구간 모두 |

흐름(original): `_load_towids_dataset`에서 wirelen 규칙 뒤 `y_desc == 'P_I'` 행의 `ProtocolType`을 `'PTP'`로 설정 → 모듈 import 시 dump1·dump2 전체에 적용 → `do()`가 구간을 잘라도 `ProtocolType` 열 유지 → `process_split`이 train [0,3], valid [1,4], test [2,5] 각각에 대해 FG1(`proto_seq`)과 FG3(`protos`)를 `ProtocolType`으로 계산. FG2는 `ProtocolType`을 쓰지 않음. test 특징은 `step5.2-threshold_determining.py`, `validate_test.py`의 `test_loader`와 `eval_by_attack.py`(6개 구간 직접 계산)에서 사용됨. ver2는 파싱 결과가 `''`일 때만 특례가 적용됨.

**영향 계산** (window 2048, stride 1; 창 끝 = `arange(2048, n+1, 1)`, 창 = 끝 직전 2048개 패킷)

| dump | split | packets | pi_packets | pi_wirelen | pi_proto_without_rule | pi_ver2_rule_fires | windows | windows_with_pi | windows_with_pi_ratio | abnormal_windows | windows_with_pi_ratio_of_abnormal |
|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | train | 97715 | 0 | {} | [] | 0 | 95668 | 0 | 0.0000 | 0 | nan |
| dump1 | val | 19606 | 0 | {} | [] | 0 | 17559 | 0 | 0.0000 | 0 | nan |
| dump1 | test | 1067666 | 63890 | {60: 63890} | ['UDP'] | 0 | 1065619 | 193266 | 0.1814 | 725582 | 0.2664 |
| dump2 | train | 130520 | 0 | {} | [] | 0 | 128473 | 0 | 0.0000 | 0 | nan |
| dump2 | val | 19943 | 0 | {} | [] | 0 | 17896 | 0 | 0.0000 | 0 | nan |
| dump2 | test | 625377 | 24405 | {60: 24405} | ['UDP'] | 0 | 623330 | 71545 | 0.1148 | 382075 | 0.1873 |

test 합계: P_I 패킷 88,295개, 윈도우 1,688,949개 중 P_I 포함 264,811개(15.68%), 이상 윈도우 1,107,657개(저장소 기록값 1,107,657).

## 입력 파일과 실행 환경

```json
{
  "generated_at": "2026-10-15T12:57:34",
  "raw_dir": "~/tow_ids_sparse_exp/data/raw",
  "files": {
    "Automotive_Ethernet_with_Attack_original_10_17_19_50_training.pcap": {
      "path": "~/tow_ids_sparse_exp/data/raw/Automotive_Ethernet_with_Attack_original_10_17_19_50_training.pcap",
      "bytes": 198979326,
      "sha256": "b1796c35ac3249517f8f19b6c6b725d07fee49b1494e2d5d107cc3fa53efe5d2"
    },
    "y_train.csv": {
      "path": "~/tow_ids_sparse_exp/data/raw/y_train.csv",
      "bytes": 26326022,
      "sha256": "0bc5be54d4d4319f61ce15185473a09e99a4ef68514b13a258762957e83a6164"
    },
    "Automotive_Ethernet_with_Attack_original_10_17_20_04_test.pcap": {
      "path": "~/tow_ids_sparse_exp/data/raw/Automotive_Ethernet_with_Attack_original_10_17_20_04_test.pcap",
      "bytes": 134309632,
      "sha256": "7cf9aaf9158ae9809edac2b562fff568526151ad9eec756ee005af674a13d3ac"
    },
    "y_test.csv": {
      "path": "~/tow_ids_sparse_exp/data/raw/y_test.csv",
      "bytes": 17173503,
      "sha256": "9510565cce11e28acc6c99625212f5bb0c9f001f2795576fd7a9bbe2ed5a2e06"
    }
  },
  "aero_repo": {
    "url": "https://github.com/sallysooo/AERO",
    "path": "~/external/AERO",
    "commit": "38765ca067174eacca6f5458d4bc88aac9563819",
    "commit_date": "2025-08-16 16:18:44 +0900",
    "dirty": false,
    "authors": [
      "Jisoo Kim <<redacted>>",
      "kimjisoo <<redacted>>",
      "sallysooo <<redacted>>"
    ],
    "files": {
      "Modularization/src/utils/data_utils.py": "dcc6f454b77bbb39ca539aa706c4ad253a6c8e941d9ff4e9dd3f80fcca629522",
      "Modularization/src/utils/data_utils_ver2.py": "713d24e72b93efad9b49f7039f3ad69afbc4a9a2d7d6815923d71f47551a4de2"
    }
  },
  "python": "3.10.21",
  "numpy": "2.2.6",
  "pandas": "2.3.3",
  "platform": "Linux-6.8.0-138-generic-x86_64-with-glibc2.35"
}
```
