# CARDS_DATASET — CarDS Ethernet 데이터 검증과 분할 정의 (C0)

- 재현: `bash repro/c0_cards_dataset/run_all.sh` (약 3분, 16 프로세스). 이 문서와 `results/c0_cards_dataset/`의 CSV는 모두 이 스크립트가 만든다.
- 입력: CarDS curated(TU Darmstadt tudatalib, handle 5080), `nested_zips/{train,test}_Ethernet.zip`. 읽기 전용.
- 라이선스: CC-BY-SA-4.0. 인용: Hellemans et al., ACSAC 2025. 가공 데이터를 공개 배포하면 CC-BY-SA 4.0을 적용한다. 파생 데이터(`data/derived/c0_cards_dataset/`, 약 11 GB)는 git에 넣지 않는다.
- MAC·IP 주소, ICMP, 메타데이터 헤더는 데이터 제공자가 가명 처리했다.
- 범위: Ethernet 트래픽. 76개 trace를 모두 파싱하고, benign과 ethernet 분류 28개 trace는 pcapng로 풀어 둔다(C1용).

## 1. 입력과 압축 해제

| file | size | sha256 | crc32 | curated.zip 내부와 같음 |
|---|---|---|---|---|
| nested_zips/train_Ethernet.zip | 2,428,171,511 | 38f5a43627a650d39652aa3748d30134d71879eed2b40a6be9c117d38cdfa790 | f8f26901 | 예 |
| nested_zips/test_Ethernet.zip | 1,842,038,010 | e5d74e4503f71774220babb789f45150f22c7c698a7dd5998c8b683aa6735119 | 41a25bba | 예 |


- 풀어 둔 trace: 28개, 9.45 GB. 위치는 `data/derived/c0_cards_dataset/pcapng/<curated split>/<분류>/<이름>.pcapng`. zip 항목과 CRC32가 같다: 28/28 (`01_extract.csv`).
- 패킷 표: 76개 trace 각각에 대해 `data/derived/c0_cards_dataset/packets/<...>.parquet`(관측 1행)과 `.stats.json`. 열 정의는 `repro/c0_cards_dataset/02_packets.py` 머리말에 있다.

## 2. pcapng 형식과 파서 검증

- 모든 trace의 블록은 SHB 1개, IDB 1개(linktype 1 = Ethernet, µs, offset 없음), EPB(패킷)뿐이다.
- 모든 EPB에 comment가 있고, 필드는 `Interface, Direction, Port, Propagation, Origin, Label` 6개로 고정이다. `Label`은 `benign` 또는 `malicious`다.
- 0단계 파서(`repro/00_dataset/common.py`)는 고치지 않았다. C0 전용 스트리밍 리더 `pcapng.py`를 새로 만들었다(IPv6 주소·포트 포함).
  - 여러 section, big-endian, 2진 `if_tsresol`, `if_tsoffset`도 구현했다. 다만 CarDS에는 이런 경우가 없어서 검증하지 않았다.
- 교차 검증(`04_tests.csv`, 11절):
  - scapy `PcapNgReader`와 모든 패킷의 바이트·timestamp·comment가 같다(가장 작은 trace).
  - capinfos와 패킷 수, 첫·마지막 timestamp가 같다(28개 trace).
  - probe 수치(`results/cards_probe`)를 재현한다.

## 3. 라벨: 분류별 malicious 패킷

| curated_split | category | traces | observations | malicious | traces_with_malicious |
|---|---|---|---|---|---|
| test | advanced | 3 | 1,510,504 | 0 | 0 |
| test | benign | 5 | 1,586,886 | 0 | 0 |
| test | dos | 2 | 1,091,852 | 0 | 0 |
| test | ethernet | 5 | 2,585,904 | 156,027 | 5 |
| test | fuzzing | 3 | 1,439,373 | 0 | 0 |
| test | replay | 3 | 1,565,766 | 0 | 0 |
| test | spoofing | 3 | 1,330,777 | 0 | 0 |
| test | uds | 1 | 3,144,246 | 0 | 0 |
| test | v_mode | 3 | 2,213,051 | 0 | 0 |
| train | advanced | 5 | 2,533,331 | 0 | 0 |
| train | benign | 12 | 7,772,908 | 0 | 0 |
| train | dos | 3 | 1,055,338 | 0 | 0 |
| train | ethernet | 6 | 3,280,075 | 344,899 | 6 |
| train | fuzzing | 5 | 3,087,944 | 0 | 0 |
| train | replay | 6 | 2,924,414 | 0 | 0 |
| train | spoofing | 4 | 1,964,995 | 0 | 0 |
| train | uds | 1 | 5,672,298 | 0 | 0 |
| train | v_mode | 6 | 4,106,336 | 0 | 0 |


- **ethernet 외 분류(CAN 대상 공격 7종)의 Ethernet trace에는 malicious 패킷이 0개다.** 이 분류들의 Ethernet 트래픽은 라벨상 전부 benign이다.
- 공격 유형은 파일 이름에만 있다. ethernet 분류 trace 11개는 모두 malicious를 포함한다.

## 4. Rx/Tx 중복 관측과 view 정의

### 4.1 관측 구조

- 링크마다 인라인 장치가 있다. 프레임을 한 포트에서 받고(`Direction: Rx`, `(received)`) 다른 포트로 내보낸다(`Tx`, `(relayed)`). 그래서 같은 프레임이 두 번 기록된다.
- 쌍 판정 기준(`02_packets.pair`):
  - 바이트가 같고, 같은 링크이며, 같은 전파 방향이다.
  - Tx가 Rx보다 10 ms 이내에 뒤에 온다(FIFO).
  - 공격 trace에서는 공격 장치가 한 링크를 두 인터페이스로 나눈다. 그래서 `{8: 2, 11: 5, 12: 6}`를 같은 링크로 본다.
- 쌍 23,219,131개를 찾았다. 창을 50 ms로 넓혀도 23,219,131개로 같다.
- **쌍 안에서 라벨이 다른 경우는 0건이다.** Tx가 Rx보다 앞선 경우도 0건이다.

| group | n_obs | pairs | rx_only | rx_only_gptp | tx_only | tx_only_benign | tx_only_malicious | malicious_obs | malicious_paired | malicious_rx |
|---|---|---|---|---|---|---|---|---|---|---|
| test/CAN 분류 | 12,295,569 | 5,977,509 | 326,091 | 288,415 | 14,460 | 14,460 | 0 | 0 | 0 | 0 |
| test/benign | 1,586,886 | 752,755 | 70,636 | 33,477 | 10,740 | 10,740 | 0 | 0 | 0 | 0 |
| test/ethernet | 2,585,904 | 1,165,298 | 97,787 | 66,582 | 157,521 | 1,494 | 156,027 | 156,027 | 0 | 0 |
| train/CAN 분류 | 21,344,656 | 10,343,522 | 643,097 | 605,419 | 14,515 | 14,515 | 0 | 0 | 0 | 0 |
| train/benign | 7,772,908 | 3,582,890 | 547,723 | 307,802 | 59,405 | 59,405 | 0 | 0 | 0 | 0 |
| train/ethernet | 3,280,075 | 1,397,157 | 140,859 | 85,364 | 344,902 | 3 | 344,899 | 344,899 | 0 | 0 |


- **malicious 관측은 전부 짝이 없는 Tx다.** Rx인 malicious는 0개이고, 짝이 있는 malicious는 0개다. 공격 장치가 Tx 쪽에서 주입하기 때문이다.
- 짝 없는 Rx 1,826,193개 중 1,387,059개가 gPTP다(link-local이라 중계되지 않는다). gPTP가 아닌 짝 없는 Rx가 100개 이상인 trace의 인터페이스별 내역은 아래와 같다.

| group | name | top |
|---|---|---|
| test/CAN 분류 | Advanced-SlowDriving-Uni-ICWarningLights-NA_2 | Eth 3 GWE --> ECU (received): 179 |
| test/benign | SS-Uni-NA-IVI_Update | Eth 6 GWE --> ECU (received): 37,159 |
| test/ethernet | ReverseDriving-Uni-RearCamera-ReplaceRTP_3 | Eth 8 ECU --> GWE (received): 28,891, Eth 2 GWE --> ECU (received): 1,650 |
| test/ethernet | SS-Uni-IVI-Nmap_sA_MACSpoofing_vlan3_1 | Eth 12 ECU --> GWE (received): 408 |
| test/ethernet | SS-Uni-IVI-RestAPI_Crash_vlan3 | Eth 12 ECU --> GWE (received): 168 |
| test/CAN 분류 | Vmode-SS-Uni-KeyFob-Delay | Eth 6 GWE --> ECU (received): 34,798, Eth 1 GWE --> ECU (received): 2,541 |
| train/benign | SS-Uni-NA-BusSilence | Eth 6 GWE --> ECU (received): 64,741, Eth 1 GWE --> ECU (received): 4,385 |
| train/benign | SS-Uni-NA-BusSilenceWakeUp | Eth 6 GWE --> ECU (received): 12,428, Eth 4 GWE --> ECU (received): 692 |
| train/benign | SS-Uni-NA-IgnitionOff | Eth 6 GWE --> ECU (received): 40,184, Eth 1 GWE --> ECU (received): 2,186 |
| train/benign | SS-Uni-NA-IgnitionOff_FailedUpdate | Eth 3 GWE --> ECU (received): 29,102, Eth 4 GWE --> ECU (received): 24,481 |
| train/benign | SS-Uni-NA-IgnitionOff_LockUnlock | Eth 6 GWE --> ECU (received): 39,892, Eth 1 GWE --> ECU (received): 2,483 |
| train/ethernet | ReverseDriving-Uni-RearCamera-ReplaceRTP_2 | Eth 8 ECU --> GWE (received): 51,508, Eth 2 GWE --> ECU (received): 2,707 |
| train/ethernet | SS-Uni-IVI-Nmap_sA_MACSpoofing_vlan3_3 | Eth 12 ECU --> GWE (received): 410, Eth 6 GWE --> ECU (received): 4 |
| train/ethernet | SS-Uni-IVI-Nmap_sS_MACSpoofing_IPSpoofing_InvalidIP_vlan3 | Eth 12 ECU --> GWE (received): 486 |
| train/ethernet | SS-Uni-IVI-Nmap_sS_p49000_50000_vlan3 | Eth 12 ECU --> GWE (received): 379 |
| train/CAN 분류 | Fuzzing-SS-Uni-CAN4-RandIDs_WholePayload_20ms | Eth 5 GWE --> ECU (received): 221, Eth 6 GWE --> ECU (received): 1 |
| train/CAN 분류 | Vmode-SS-Uni-KeyFob-Drop | Eth 6 GWE --> ECU (received): 34,752, Eth 1 GWE --> ECU (received): 2,541 |


  - ReplaceRTP에서는 `Eth 8 ECU --> GWE (received)`에 몰려 있다. 카메라가 보낸 원본을 공격 장치가 중계하지 않고 malicious 프레임으로 바꾼 것으로 해석한다.
  - 다른 benign/CAN trace에서는 trace마다 수천 개 수준이다. 원인은 확인하지 않았다(12절).

- 짝 없는 benign Tx는 아래 8개 trace에 100개 이상 있다. 그 밖에 16개 trace에 1–50개씩 있다.

| group | name | tx_only_benign | by_iface |
|---|---|---|---|
| test/benign | SS-Uni-NA-IVI_Update | 10,740 | Eth 6 ECU --> GWE (relayed): 10,740 |
| test/ethernet | ReverseDriving-Uni-RearCamera-ReplaceRTP_3 | 1,439 | Eth 2 ECU --> GWE (relayed): 1,439 |
| test/CAN 분류 | Vmode-SS-Uni-KeyFob-Delay | 14,455 | Eth 6 ECU --> GWE (relayed): 14,455 |
| train/benign | SS-Uni-NA-BusSilence | 24,908 | Eth 6 ECU --> GWE (relayed): 24,908 |
| train/benign | SS-Uni-NA-BusSilenceWakeUp | 4,603 | Eth 6 ECU --> GWE (relayed): 4,603 |
| train/benign | SS-Uni-NA-IgnitionOff | 14,454 | Eth 6 ECU --> GWE (relayed): 14,454 |
| train/benign | SS-Uni-NA-IgnitionOff_LockUnlock | 15,440 | Eth 6 ECU --> GWE (relayed): 15,440 |
| train/CAN 분류 | Vmode-SS-Uni-KeyFob-Drop | 14,507 | Eth 6 ECU --> GWE (relayed): 14,507 |


  - ReplaceRTP_3을 빼면 모두 `Eth 6 ECU --> GWE (relayed)`다. 같은 방향의 Rx 기록이 빠진 것으로 보인다.

### 4.2 view (결정)

| view | 정의 | 용도 |
|---|---|---|
| V0 | 모든 관측(`parquet` 전체) | 진단 전용 |
| **V2 병합** | `v2 == True`: 쌍은 1행(**Tx 관측 = Tx 시각**), 짝 없는 관측은 그대로 | **주 기준** |
| V1 Tx만 | `v1 == True`: Tx 관측 | 민감도 분석 |
| (V3 Rx만) | — | malicious가 0%만 남으므로 쓰지 않는다 |

- V2에서 쌍의 시각은 항상 Tx 시각이다. malicious는 모두 Tx 관측이다. 따라서 benign 쌍에 Rx 시각을 쓰면 '시각의 출처'가 라벨과 엮인다.
- 남는 차이: V2에서 짝 없는 Rx(benign만 있음, 예: gPTP)는 Rx 시각을 갖는다. 이런 행은 V2 행 중 1,826,193/25,646,867개다. V1에는 이런 행이 없다.

## 5. 이상 timestamp (off-timeline)

- trace 중앙값에서 1일 넘게 떨어진 패킷: 2,273개, 75/76 trace.

| proto | dport | wirelen | label | n |
|---|---|---|---|---|
| IPv6/UDP | 13,400 | 106 | benign | 2,273 |


- **모두 DoIP(UDP 13400), 106 B, benign 패킷이고, 이 종류의 패킷은 전부 off-timeline이다.** 날짜는 2026-03-12다.
  - 가명 처리할 때 DoIP 메타데이터를 다시 쓰면서 timestamp가 다시 찍힌 것으로 추정한다. 원인은 데이터 저자 확인이 필요하다.
  - 파일 안의 위치는 주 timeline과 맞는다.
- 처리(결정, T2):
  - `ts_ns`는 파일 순서상 바로 앞 on-timeline 패킷의 시각으로 둔다. `ts_imputed = True`로 표시하고, 원래 값은 `ts_ns_raw`에 남긴다.
  - Rx/Tx 쌍 판정은 `ts_ns_raw`로 한다.
  - 시간 기반 지표는 보정 패킷을 뺀 민감도 분석도 함께 보고한다.
- 따로 있는 실제 공백: `Benign-Standstill-University-NA-IgnitionOff_FailedUpdate`의 1,099 s(전체 2,100 s). 그대로 둔다.

## 6. 가명 주소의 일관성

- 송신 MAC(benign 관측, 76개 trace 전체): 15개. 그중 P1 train에 있는 것은 14개다. 이 14개가 나오는 trace 수는 73–76개다.
- 송신 IPv6(benign): 30개. 그중 P1 train에 있는 것은 28개다. 76개 trace 전부에 나오는 것은 15개다.
- **같은 장치는 trace가 달라도 같은 가명을 갖는다.** 2025-02~04 캡처와 2025-09 캡처 사이에서도 같다. 따라서 '처음 보는 주소' 규칙은 가명 처리 때문에 무효가 되지는 않는다.
- 가명 MAC은 I/G(그룹) 비트를 보존하지 않는다. benign 송신 MAC 15개 중 8개가 그룹 비트를 켜고 있다. 그래서 그룹 비트는 이상 신호로 쓰지 않는다.

P1 train benign trace(10개)에 없는 주소를 '새 주소'로 센다.

| curated_split | name | benign_src_mac_new | benign_src_ip6_new | malicious_src_mac | malicious_src_mac_new | malicious_src_ip6 | malicious_src_ip6_new |
|---|---|---|---|---|---|---|---|
| test | ReverseDriving-Uni-RearCamera-ReplaceRTP_3 | 0 | 0 | 2 | 1 | 3 | 1 |
| test | SS-Uni-Emergency-Nmap_sS_p49000_50000_MACSpoofing_IPSpoofing_vlan4 | 0 | 0 | 2 | 2 | 2 | 1 |
| test | SS-Uni-IVI-Nmap_sA_MACSpoofing_vlan3_1 | 1 | 1 | 2 | 2 | 1 | 1 |
| test | SS-Uni-IVI-Nmap_sF_p49000_50000_IPSpoofing_vlan3 | 0 | 0 | 1 | 1 | 1 | 0 |
| test | SS-Uni-IVI-RestAPI_Crash_vlan3 | 0 | 1 | 1 | 1 | 1 | 1 |
| train | ReverseDriving-Uni-RearCamera-ReplaceRTP_2 | 0 | 0 | 2 | 1 | 3 | 1 |
| train | SS-Uni-Emergency-Nmap_sS_IPSpoofing_vlan4_4 | 0 | 0 | 1 | 1 | 1 | 0 |
| train | SS-Uni-IVI-Nmap_sA_MACSpoofing_vlan3_3 | 0 | 0 | 2 | 2 | 2 | 2 |
| train | SS-Uni-IVI-Nmap_sA_p49000_50000_IPSpoofing_vlan3 | 0 | 0 | 1 | 1 | 1 | 0 |
| train | SS-Uni-IVI-Nmap_sS_MACSpoofing_IPSpoofing_InvalidIP_vlan3 | 0 | 0 | 1 | 1 | 1 | 1 |
| train | SS-Uni-IVI-Nmap_sS_p49000_50000_vlan3 | 0 | 0 | 1 | 1 | 1 | 1 |


- malicious 패킷 중에 새 송신 MAC이 있는 공격 trace: 11/11.
- malicious 송신 IPv6가 전부 이미 알려진 주소인 trace(IP 스푸핑): 3/11. 이런 trace에서는 IP 기준 새 주소 규칙이 공격을 놓친다.
- benign 패킷에도 새 주소가 나오는 공격 trace: 2개(SS-Uni-IVI-Nmap_sA_MACSpoofing_vlan3_1, SS-Uni-IVI-RestAPI_Crash_vlan3). 이것은 오탐 원인이 된다.
- 공격 trace가 아닌 65개 trace에서 P1 train에 없는 송신 주소: MAC 0개, IPv6 0개(trace별 합).

## 7. trace별 요약

`curated split / 분류` 순서다. 패킷 수는 V2 기준이다. CAN 분류는 7절 끝에 묶어서 적는다.

| curated_split | category | name | activity | p1_role | capture_date | duration_s | n_obs | n_v2 | benign_v2 | malicious_v2 | n_v1 | n_imputed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| test | benign | ReverseDriving-Uni-NA-NA_2 | driving | test | 2025-02-10 | 60.1 | 836,080 | 422,218 | 422,218 | 0 | 413,862 | 12 |
| test | benign | SlowDriving-Uni-NA-NA_2 | driving | test | 2025-02-15 | 60.1 | 256,163 | 132,265 | 132,265 | 0 | 123,898 | 12 |
| test | benign | SS-Uni-NA-IVI_Update | ivi_activity | test | 2025-02-16 | 68.4 | 258,772 | 157,571 | 157,571 | 0 | 111,941 | 12 |
| test | benign | SS-Uni-NA-T1_RecognizeCar | diagnostic_tester | test | 2025-02-18 | 22.8 | 91,774 | 47,474 | 47,474 | 0 | 44,300 | 30 |
| test | benign | SS-Uni-NA-T2_ReadHVBatteryCheck | diagnostic_tester | test | 2025-02-18 | 36.7 | 144,097 | 74,603 | 74,603 | 0 | 69,494 | 30 |
| test | ethernet | ReverseDriving-Uni-RearCamera-ReplaceRTP_3 | driving | test | 2025-09-27 | 62.7 | 852,879 | 457,609 | 435,988 | 21,621 | 418,330 | 8 |
| test | ethernet | SS-Uni-Emergency-Nmap_sS_p49000_50000_MACSpoofing_IPSpoofing_vlan4 | standstill_idle | test | 2025-09-27 | 227.0 | 844,212 | 438,949 | 436,943 | 2,006 | 407,269 | 28 |
| test | ethernet | SS-Uni-IVI-Nmap_sA_MACSpoofing_vlan3_1 | standstill_idle | test | 2025-09-28 | 110.9 | 593,034 | 369,809 | 239,123 | 130,686 | 353,961 | 24 |
| test | ethernet | SS-Uni-IVI-Nmap_sF_p49000_50000_IPSpoofing_vlan3 | standstill_idle | test | 2025-09-28 | 12.9 | 55,258 | 29,379 | 27,670 | 1,709 | 27,588 | 6 |
| test | ethernet | SS-Uni-IVI-RestAPI_Crash_vlan3 | standstill_idle | test | 2025-09-28 | 64.8 | 240,521 | 124,860 | 124,855 | 5 | 115,671 | 16 |
| train | benign | FastDriving-DS-NA-NA | driving | train | 2025-02-12 | 180.1 | 762,711 | 393,892 | 393,892 | 0 | 368,819 | 48 |
| train | benign | ReverseDriving-DS-NA-NA | driving | train | 2025-02-12 | 60.1 | 846,130 | 427,249 | 427,249 | 0 | 418,881 | 18 |
| train | benign | SlowDriving-Uni-NA-Indicators | driving | val | 2025-02-10 | 120.1 | 476,493 | 246,607 | 246,607 | 0 | 229,886 | 36 |
| train | benign | SS-Uni-NA-BusSilence | ignition_off_or_bus_silence | train | 2025-03-14 | 207.1 | 400,064 | 259,993 | 259,993 | 0 | 164,979 | 24 |
| train | benign | SS-Uni-NA-BusSilenceWakeUp | ignition_off_or_bus_silence | train | 2025-03-11 | 43.5 | 102,572 | 63,153 | 63,153 | 0 | 44,022 | 23 |
| train | benign | SS-Uni-NA-IVI_DownloadGames | ivi_activity | train | 2025-02-18 | 228.2 | 926,250 | 479,013 | 479,013 | 0 | 447,237 | 48 |
| train | benign | SS-Uni-NA-IgnitionOff | ignition_off_or_bus_silence | train | 2025-03-11 | 120.1 | 258,645 | 165,765 | 165,765 | 0 | 107,334 | 16 |
| train | benign | SS-Uni-NA-IgnitionOff_FailedUpdate | ignition_off_or_bus_silence | train | 2025-02-07 | 2,099.9 | 2,454,537 | 1,321,702 | 1,321,702 | 0 | 1,132,835 | 214 |
| train | benign | SS-Uni-NA-IgnitionOff_LockUnlock | ignition_off_or_bus_silence | val | 2025-03-14 | 127.2 | 258,986 | 166,642 | 166,642 | 0 | 107,784 | 16 |
| train | benign | SS-Uni-NA-NA_1 | standstill_idle | train | 2025-02-10 | 120.0 | 468,463 | 242,586 | 242,586 | 0 | 225,877 | 24 |
| train | benign | SS-Uni-NA-T1_DeleteDTC_2 | diagnostic_tester | train | 2025-02-18 | 187.0 | 739,771 | 382,906 | 382,906 | 0 | 356,865 | 118 |
| train | benign | SS-Uni-NA-T2_ReadVIN | diagnostic_tester | train | 2025-02-18 | 19.6 | 78,286 | 40,510 | 40,510 | 0 | 37,776 | 20 |
| train | ethernet | ReverseDriving-Uni-RearCamera-ReplaceRTP_2 | driving | none | 2025-09-27 | 64.6 | 772,729 | 423,455 | 412,492 | 10,963 | 360,238 | 8 |
| train | ethernet | SS-Uni-Emergency-Nmap_sS_IPSpoofing_vlan4_4 | standstill_idle | none | 2025-09-27 | 226.2 | 848,191 | 441,843 | 437,839 | 4,004 | 410,352 | 28 |
| train | ethernet | SS-Uni-IVI-Nmap_sA_MACSpoofing_vlan3_3 | standstill_idle | none | 2025-09-28 | 123.1 | 642,281 | 395,262 | 264,572 | 130,690 | 377,709 | 24 |
| train | ethernet | SS-Uni-IVI-Nmap_sA_p49000_50000_IPSpoofing_vlan3 | standstill_idle | none | 2025-09-28 | 20.6 | 87,369 | 45,971 | 44,271 | 1,700 | 43,099 | 6 |
| train | ethernet | SS-Uni-IVI-Nmap_sS_MACSpoofing_IPSpoofing_InvalidIP_vlan3 | standstill_idle | none | 2025-09-28 | 155.2 | 837,081 | 527,492 | 331,677 | 195,815 | 505,404 | 30 |
| train | ethernet | SS-Uni-IVI-Nmap_sS_p49000_50000_vlan3 | standstill_idle | none | 2025-09-28 | 23.4 | 92,424 | 48,895 | 47,168 | 1,727 | 45,257 | 0 |


CAN 분류(Ethernet은 benign만 있음):

| curated_split | category | traces | duration_s | n_obs | n_v2 | malicious | date_from | date_to |
|---|---|---|---|---|---|---|---|---|
| test | advanced | 3 | 151.7 | 1,510,504 | 765,895 | 0 | 2025-02-10 | 2025-02-15 |
| test | dos | 2 | 120.1 | 1,091,852 | 554,289 | 0 | 2025-02-10 | 2025-02-15 |
| test | fuzzing | 3 | 307.0 | 1,439,373 | 741,055 | 0 | 2025-02-15 | 2025-04-24 |
| test | replay | 3 | 240.2 | 1,565,766 | 799,612 | 0 | 2025-02-10 | 2025-02-15 |
| test | spoofing | 3 | 180.0 | 1,330,777 | 677,919 | 0 | 2025-02-12 | 2025-02-15 |
| test | uds | 1 | 785.9 | 3,144,246 | 1,626,823 | 0 | 2025-02-18 | 2025-02-18 |
| test | v_mode | 3 | 300.2 | 2,213,051 | 1,152,467 | 0 | 2025-02-15 | 2025-03-27 |
| train | advanced | 5 | 479.6 | 2,533,331 | 1,299,049 | 0 | 2025-02-07 | 2025-02-15 |
| train | dos | 3 | 247.9 | 1,055,338 | 544,928 | 0 | 2025-02-12 | 2025-02-15 |
| train | fuzzing | 5 | 556.9 | 3,087,944 | 1,581,843 | 0 | 2025-02-07 | 2025-04-24 |
| train | replay | 6 | 583.0 | 2,924,414 | 1,501,439 | 0 | 2025-02-07 | 2025-02-15 |
| train | spoofing | 4 | 479.5 | 1,964,995 | 1,014,890 | 0 | 2025-02-07 | 2025-02-15 |
| train | uds | 1 | 1,417.3 | 5,672,298 | 2,934,809 | 0 | 2025-02-18 | 2025-02-18 |
| train | v_mode | 6 | 660.3 | 4,106,336 | 2,124,176 | 0 | 2025-02-15 | 2025-03-27 |


프로토콜 구성(V2, 그룹 내 비율 %):

| proto | test/benign | test/can_categories | test/ethernet | train/benign | train/can_categories | train/ethernet |
|---|---|---|---|---|---|---|
| ARP | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| IPv4/UDP | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| IPv4/other | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| IPv6/ICMPv6 | 0.16 | 0.17 | 0.19 | 0.19 | 0.21 | 0.17 |
| IPv6/TCP | 7.42 | 5.87 | 15.40 | 9.36 | 6.88 | 24.26 |
| IPv6/UDP | 88.40 | 89.39 | 79.72 | 83.05 | 87.39 | 71.02 |
| IPv6/other | 0.00 | 0.00 | 0.01 | 0.05 | 0.01 | 0.00 |
| gPTP | 4.01 | 4.56 | 4.69 | 7.35 | 5.50 | 4.53 |


- 트래픽은 거의 전부 IPv6다. IPv4와 AVTP는 사실상 없다. C1에서 FM 전처리가 IPv6를 지원하는지가 핵심이다.

## 8. 분할 (`splits.assign_split_cards`)

- **X-SPUR 목록 미공개로 curated 분할 사용.**
  - X-SPUR Table III의 trace 수(Train-Huge 38, Train 27, Validation 6, Test benign 5)는 curated benign 분류(train 12, test 5)로는 맞출 수 없다.
  - CAN 분류 trace를 넣으면 수는 맞출 수 있지만, trace 목록이 없으므로 같은 분할로 재현할 수 없다.
- trace 단위로 나눈다. 학습과 검증에는 benign trace만 쓰고, 검증 trace는 학습 trace와 다르다. 패킷 단위로 제외하는 구간은 없다.
- val 규칙: curated train benign 12개 중 `sha256(파일 이름)` 순으로 앞의 2개. 결과를 보기 전에 정했다.

| scheme | set | traces | benign_traces | attack_traces | can_category_traces | v2_benign | v2_malicious | duration_s | activities |
|---|---|---|---|---|---|---|---|---|---|
| P1 | train | 10 | 10 | 0 | 0 | 3,776,769 | 0 | 3,265.7 | {"diagnostic_tester": 2, "driving": 2, "ignition_off_or_bus_silence": 4, "ivi_activity": 1, "standstill_idle": 1} |
| P1 | val | 2 | 2 | 0 | 0 | 413,249 | 0 | 247.3 | {"driving": 1, "ignition_off_or_bus_silence": 1} |
| P1 | test | 10 | 5 | 5 | 0 | 2,098,710 | 156,027 | 726.3 | {"diagnostic_tester": 2, "driving": 3, "ivi_activity": 1, "standstill_idle": 4} |
| P1+ | train | 40 | 10 | 0 | 30 | 14,777,903 | 0 | 7,690.3 | {"diagnostic_tester": 2, "driving": 25, "ignition_off_or_bus_silence": 4, "ivi_activity": 1, "standstill_idle": 8} |
| P1+ | val | 2 | 2 | 0 | 0 | 413,249 | 0 | 247.3 | {"driving": 1, "ignition_off_or_bus_silence": 1} |
| P1+ | test | 10 | 5 | 5 | 0 | 2,098,710 | 156,027 | 726.3 | {"diagnostic_tester": 2, "driving": 3, "ivi_activity": 1, "standstill_idle": 4} |
| eval | eval_a_xspur | 10 | 5 | 5 | 0 | 2,098,710 | 156,027 | 726.3 | {"diagnostic_tester": 2, "driving": 3, "ivi_activity": 1, "standstill_idle": 4} |
| eval | eval_b_session | 5 | 0 | 5 | 0 | 1,264,579 | 156,027 | 478.4 | {"driving": 1, "standstill_idle": 4} |
| eval | eval_other_fp | 18 | 0 | 0 | 18 | 6,318,060 | 0 | 2,085.1 | {"driving": 13, "standstill_idle": 5} |
| eval | eval_attack_extra | 6 | 0 | 6 | 0 | 1,538,019 | 344,899 | 613.1 | {"driving": 1, "standstill_idle": 5} |


### 8.1 val 시나리오 구성

| curated_split | name | driving | activity | p1_role | duration_s | benign_v2 | tx_only_benign |
|---|---|---|---|---|---|---|---|
| test | ReverseDriving-Uni-NA-NA_2 | ReverseDriving | driving | test | 60.1 | 422,218 | 0 |
| test | SS-Uni-NA-IVI_Update | Standstill | ivi_activity | test | 68.4 | 157,571 | 10,740 |
| test | SS-Uni-NA-T1_RecognizeCar | Standstill | diagnostic_tester | test | 22.8 | 47,474 | 0 |
| test | SS-Uni-NA-T2_ReadHVBatteryCheck | Standstill | diagnostic_tester | test | 36.7 | 74,603 | 0 |
| test | SlowDriving-Uni-NA-NA_2 | SlowDriving | driving | test | 60.1 | 132,265 | 0 |
| train | FastDriving-DS-NA-NA | FastDriving | driving | train | 180.1 | 393,892 | 0 |
| train | ReverseDriving-DS-NA-NA | ReverseDriving | driving | train | 60.1 | 427,249 | 0 |
| train | SS-Uni-NA-BusSilence | Standstill | ignition_off_or_bus_silence | train | 207.1 | 259,993 | 24,908 |
| train | SS-Uni-NA-BusSilenceWakeUp | Standstill | ignition_off_or_bus_silence | train | 43.5 | 63,153 | 4,603 |
| train | SS-Uni-NA-IVI_DownloadGames | Standstill | ivi_activity | train | 228.2 | 479,013 | 0 |
| train | SS-Uni-NA-IgnitionOff | Standstill | ignition_off_or_bus_silence | train | 120.1 | 165,765 | 14,454 |
| train | SS-Uni-NA-IgnitionOff_FailedUpdate | Standstill | ignition_off_or_bus_silence | train | 2,099.9 | 1,321,702 | 0 |
| train | SS-Uni-NA-NA_1 | Standstill | standstill_idle | train | 120.0 | 242,586 | 0 |
| train | SS-Uni-NA-T1_DeleteDTC_2 | Standstill | diagnostic_tester | train | 187.0 | 382,906 | 0 |
| train | SS-Uni-NA-T2_ReadVIN | Standstill | diagnostic_tester | train | 19.6 | 40,510 | 0 |
| train | SS-Uni-NA-IgnitionOff_LockUnlock | Standstill | ignition_off_or_bus_silence | val | 127.2 | 166,642 | 15,440 |
| train | SlowDriving-Uni-NA-Indicators | SlowDriving | driving | val | 120.1 | 246,607 | 0 |


- val 2개: SlowDriving-Uni-NA-Indicators(driving), SS-Uni-NA-IgnitionOff_LockUnlock(ignition_off_or_bus_silence).
- 주행 상태와 활동이 서로 달라서 **한 시나리오로 치우치지 않았다.** 규칙을 조정하지 않는다.
- 남는 점:
  - 역할별 benign 활동 구성: train {"diagnostic_tester": 2, "driving": 2, "ignition_off_or_bus_silence": 4, "ivi_activity": 1, "standstill_idle": 1}, val {"driving": 1, "ignition_off_or_bus_silence": 1}, test {"diagnostic_tester": 2, "driving": 2, "ivi_activity": 1}. test에 없는 활동이 train/val에는 있다.
  - val의 SS-Uni-NA-IgnitionOff_LockUnlock에는 짝 없는 benign Tx가 있다(4.1). 그래서 V1과 V2의 val 표본 수가 다르다.
- P1+는 민감도 분석 전용이다. train에 curated train CAN 분류 30개를 더하고, val과 test는 P1과 같다.

### 8.2 평가 집합

| 플래그 | 내용 |
|---|---|
| `eval_a_xspur` | (a) X-SPUR 방식: test benign 5개 + test 공격 5개의 모든 패킷 |
| `eval_b_session` | (b) 같은 세션: test 공격 trace 5개 안의 benign과 malicious |
| `eval_other_fp` | 다른 세션 정상 트래픽의 오탐: curated test CAN 분류 18개(P1·P1+ 모두 학습에 안 씀) |
| `eval_attack_extra` | curated train 공격 trace 6개(학습에 안 씀). 보조 결과로 따로 보고 |

- 패킷 마스크는 `splits.eval_masks(pk, trace_row)`로 얻는다. 양성은 `malicious`다.
- Nmap FIN scan과 REST API crash는 curated test에만 있다. 이상 탐지는 공격을 학습하지 않으므로 이것은 문제가 되지 않는다.

## 9. 세션 교란 요인

공격 trace와 나머지 trace는 캡처 세션이 다르다. 아래 차이는 라벨과 거의 완전히 겹친다.

| group | traces | date_from | date_to | interfaces | delay_p50_us | delay_p99_us_min | delay_p99_us_max | pairs_across_interfaces |
|---|---|---|---|---|---|---|---|---|
| test/CAN 분류 | 18 | 2025-02-10 | 2025-04-24 | Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6 | 10.0 | 97.0 | 116.0 | 0 |
| test/benign | 5 | 2025-02-10 | 2025-02-18 | Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6 | 11.0 | 115.0 | 116.0 | 0 |
| test/ethernet | 5 | 2025-09-27 | 2025-09-28 | Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6,Eth 11 / Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6,Eth 12 / Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6,Eth 8 | 20.0 | 465.3 | 2,485.0 | 302,214 |
| train/CAN 분류 | 30 | 2025-02-07 | 2025-04-24 | Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6 / Eth 1,Eth 3,Eth 4,Eth 5,Eth 6 | 10.0 | 97.0 | 116.0 | 0 |
| train/benign | 12 | 2025-02-07 | 2025-03-14 | Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6 / Eth 1,Eth 3,Eth 4,Eth 5,Eth 6 | 10.5 | 97.0 | 116.0 | 0 |
| train/ethernet | 6 | 2025-09-27 | 2025-09-28 | Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6,Eth 11 / Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6,Eth 12 / Eth 1,Eth 2,Eth 3,Eth 4,Eth 5,Eth 6,Eth 8 | 20.5 | 416.0 | 2,498.0 | 374,965 |


1. **캡처 시기**: 공격 trace 11개는 2025-09-27~2025-09-28에 캡처됐다. 나머지 65개는 2025-02-07~2025-04-24에 캡처됐다. 두 기간은 겹치지 않는다.
2. **공격 trace에만 있는 인터페이스**: Eth 8, Eth 11, Eth 12. 공격 장치가 링크를 둘로 나눈 것이다(링크 사이 쌍 `pairs_across_interfaces`는 공격 trace에만 있다: 677,179 vs 0).
3. **Rx→Tx 지연(99분위)**: 공격 trace 416–2,498 µs, 나머지 97–116 µs. 공격 장치를 거친 링크에서 지연이 생긴다.
4. **짝 없는 Tx**: malicious 500,926개는 모두 짝 없는 Tx다. benign 중 짝 없는 Tx는 100,617/48,365,072개다(4.1).

- 따라서 C2·C3에서는 (a) X-SPUR 방식(`eval_a_xspur`)과 (b) 같은 세션(`eval_b_session`)을 모두 보고한다.
- (b)에서는 benign과 malicious가 같은 캡처 세션에서 나온다. 그래서 1–3번 요인이 trace 단위 차이로 지표에 섞이지 않는다.
- 패킷 단위 차이(인터페이스, 짝 여부, Rx→Tx 지연)는 (b)에도 남는다. 이것은 10절의 제외 목록으로 막는다.
- `eval_other_fp`는 다른 세션(2025-02~04) 정상 트래픽에서의 오탐을 잰다.

## 10. 탐지 특징에서 반드시 뺄 항목

- pcapng comment 필드 전체: `Interface`, `Direction`, `Port`, `Propagation`, `Origin`, `Label`(parquet 열 `interface, direction, port, propagation, origin, label, malicious`)
- 인터페이스 번호와 링크: `iface`, `link`, `iid`
- 쌍 정보: `paired`, `partner_idx`, `frame_id`, `v1`, `v2`(view 선택에만 쓴다)
- Rx→Tx 지연: `rxtx_delay_ns`
- timestamp 보정 표시: `ts_imputed`, `ts_ns_raw`
- 캡처 날짜·세션: 절대 시각(`ts_ns`의 날짜), trace 이름, curated split, 분류, 시나리오 열

시간 기반 특징은 trace 안의 상대 시각이나 간격으로만 만들고, 보정 패킷을 뺀 민감도 분석을 함께 보고한다.

## 11. 테스트 (`04_tests.csv`)

25/25 통과.

| check | expected | got | ok |
|---|---|---|---|
| scapy test/ethernet/Ethernet-Standstill-University-IVI-Nmap_sF_p49000_50000_IPSpoofing_vlan3: packet count | 55258 | 55258 | 예 |
| scapy: packets with different bytes / timestamp / comment | (0, 0, 0) | (0, 0, 0) | 예 |
| capinfos: traces with different packet count | 0 | 0 | 예 |
| capinfos: traces with different earliest/latest timestamp (us) | 0 | 0 | 예 |
| probe ReplaceRTP_3 benign / malicious / Rx / Tx / off-timeline | (831258, 21621, 434549, 418330, 8) | (831258, 21621, 434549, 418330, 8) | 예 |
| probe Benign-SlowDriving_2 benign / malicious / Rx / Tx / off-timeline | (256163, 0, 132265, 123898, 12) | (256163, 0, 132265, 123898, 12) | 예 |
| all traces: comment has exactly the 6 fields | True | True | 예 |
| all traces: blocks = 1 SHB + 1 IDB (linktype 1, us, no offset) + EPBs | (True, {'[[1, 1000000, 0]]'}) | (True, {'[[1, 1000000, 0]]'}) | 예 |
| pairs with different labels | 0 | 0 | 예 |
| pairs with Tx before Rx | 0 | 0 | 예 |
| malicious observations that are Rx or paired | (0, 0) | (0, 0) | 예 |
| V2 rows = observations - pairs | True | True | 예 |
| malicious count equal in V0 / V1 / V2 | True | True | 예 |
| CAN-category traces: malicious observations | 0 | 0 | 예 |
| benign-category traces: malicious observations | 0 | 0 | 예 |
| ethernet-category traces with malicious observations | 11 | 11 | 예 |
| off-timeline packets: (proto, dport, wirelen, label) values | {('IPv6/UDP', 13400, 106, 'benign')} | {('IPv6/UDP', 13400, 106, 'benign')} | 예 |
| off-timeline packets total = sum per trace | 2273 | 2273 | 예 |
| assign_split_cards deterministic | True | True | 예 |
| P1 val: curated train benign traces | (2, {'train'}, {'benign'}) | (2, {'train'}, {'benign'}) | 예 |
| P1 train: curated train benign traces | (10, {'train'}, {'benign'}) | (10, {'train'}, {'benign'}) | 예 |
| P1 test: 5 benign + 5 attack, curated test | (5, 5, {'test'}) | (5, 5, {'test'}) | 예 |
| P1+ train = P1 train + 30 curated train CAN-category traces; val/test unchanged | (40, True, True) | (40, True, True) | 예 |
| eval sets: a / b / other_fp / attack_extra traces | (10, 5, 18, 6) | (10, 5, 18, 6) | 예 |
| no attack trace in any train/val role | 0 | 0 | 예 |


## 12. 미해결 사항

- DoIP 패킷 timestamp가 다시 찍힌 원인(데이터 저자 확인 필요).
- 일부 trace에서 `Eth 6 ECU --> GWE` Rx 기록이 빠진 원인, 그리고 benign/CAN trace에서 gPTP가 아닌 짝 없는 Rx가 생기는 원인.
- X-SPUR Table III의 trace 목록(미공개).
- Origin 필드의 생성 방식. malicious는 모두 `unknown`이다. 특징에서 뺐으므로 결과에는 영향이 없다.
