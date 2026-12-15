# FM_COVERAGE — 다른 foundation model 전처리의 TOW-IDS 커버리지 (1c단계)

이 파일은 `repro/01c_fm_coverage/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.

## 범위와 방법

- 모델 다운로드·실행 없음. 공개 전처리 코드만 읽음(코드만 clone, 읽기 전용): `ET-BERT` d594706, `YaTC` a220b75, `NetMamba` bef641e (`~/external/`).
- 분할: `repro/00_dataset/splits.assign_split`. 비율 = 남은 패킷 / 원래 패킷. 모든 패킷은 원본 packet_idx로 매핑(1:1 확인).
- **근사(원본과 다른 부분)**
  - flow 분할: 세 모델의 원래 도구(ET-BERT `SplitCap.exe -s session`, NetMamba ShieldGPT `splitter -f five_tuple`, YaTC는 flow pcap 입력을 전제) 대신 `PcapSplitter -m connection`. TCP/UDP 연결별 파일 + 나머지 패킷 전부를 담은 파일(misc) 1개를 만든다. **misc 파일은 어느 모델에서도 flow로 쓰지 않는 것으로 계산**(YaTC는 예외로 중단, ET-BERT flowcontainer는 TCP/UDP만, NetMamba 논문은 non-IP 제외).
  - ET-BERT 정리 필터(`data_process/open_dataset_deal.py:43`, tshark `-Y`): `not arp and not dns and not stun and not dhcpv6 and not icmpv6 and not icmp and not dhcp and not llmnr and not nbns and not ntp and not igmp and frame.len > 80` 을 EtherType·IP protocol·포트·wire length 규칙으로 재현. Wireshark의 heuristic dissector는 재현하지 않음, mDNS(5353)는 dns로 셈.
  - ET-BERT flow 특징(`flowcontainer`, tshark 필요)은 'TCP/UDP flow, 3패킷 이상, 앞 5패킷' 규칙으로 재현. tshark·SplitCap이 없어 ET-BERT 코드는 실행하지 않음.
- **실제 코드로 교차 확인**: YaTC `data_process.read_MFR_bytes`, NetMamba `dataset/dataset_common.read_5hp_list`를 각 flow pcap에 실행(4절).
- NetMamba augment 모드는 **기본 설정 아님**(`dataset_all.py`에서 CrossPlatform·ISCXTor2016에만 사용).
- 모델별 입력에서의 바이트 범위(커버리지 계산에는 쓰지 않음): ET-BERT는 프레임 앞 38바이트(Ethernet 14 + IPv4 20 + 포트 4)를 고정 길이로 자름(`dataset_generation.py:144,199,205` `[76:]` 16진 문자 기준); YaTC·NetMamba는 `packet['IP']`부터 header 80 B + payload 240 B.

## 1. test split에서 남는 패킷 수(비율)

test 원래 패킷 수

| dump | Normal | C_D | C_R | P_I | F_I | M_F | ALL |
|---|---|---|---|---|---|---|---|
| dump1 | 819936 | 85466 | 29847 | 63890 | 35112 | 33765 | 1068016 |
| dump2 | 496369 | 41203 | 29847 | 24405 | 16962 | 16809 | 625595 |

| variant | dump | Normal | C_D | C_R | P_I | F_I | M_F | ALL |
|---|---|---|---|---|---|---|---|---|
| netFound: 1_filter (step 1) | dump1 | 591,807 (72.18%) | 85,466 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 707,120 (66.21%) |
| netFound: 1_filter (step 1) | dump2 | 352,721 (71.06%) | 41,203 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 423,771 (67.74%) |
| netFound: + Tokenize default (step 1b) | dump1 | 7 (0.00%) | 72 (0.08%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 79 (0.01%) |
| netFound: + Tokenize default (step 1b) | dump2 | 6 (0.00%) | 72 (0.17%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 78 (0.01%) |
| YaTC: TCP/UDP flow (approx) | dump1 | 591,807 (72.18%) | 85,466 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 707,120 (66.21%) |
| YaTC: TCP/UDP flow (approx) | dump2 | 352,721 (71.06%) | 41,203 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 423,771 (67.74%) |
| YaTC: + IPv4 flow (read_MFR_bytes ok) | dump1 | 591,806 (72.18%) | 85,466 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 707,119 (66.21%) |
| YaTC: + IPv4 flow (read_MFR_bytes ok) | dump2 | 352,721 (71.06%) | 41,203 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 423,771 (67.74%) |
| YaTC: + first 5 packets | dump1 | 1 (0.00%) | 5 (0.01%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 6 (0.00%) |
| YaTC: + first 5 packets | dump2 | 0 (0.00%) | 5 (0.01%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 5 (0.00%) |
| NetMamba: five-tuple flow (approx) | dump1 | 591,807 (72.18%) | 85,466 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 707,120 (66.21%) |
| NetMamba: five-tuple flow (approx) | dump2 | 352,721 (71.06%) | 41,203 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 423,771 (67.74%) |
| NetMamba: + first 5 packets (IPv4 = covered) | dump1 | 1 (0.00%) | 5 (0.01%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 6 (0.00%) |
| NetMamba: + first 5 packets (IPv4 = covered) | dump2 | 0 (0.00%) | 5 (0.01%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 5 (0.00%) |
| NetMamba augment [기본 설정 아님]: all packets (IPv4) | dump1 | 591,806 (72.18%) | 85,466 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 707,119 (66.21%) |
| NetMamba augment [기본 설정 아님]: all packets (IPv4) | dump2 | 352,721 (71.06%) | 41,203 (100.00%) | 29,847 (100.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 423,771 (67.74%) |
| ET-BERT: cleaning filter (approx) | dump1 | 220,956 (26.95%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 35,112 (100.00%) | 0 (0.00%) | 256,068 (23.98%) |
| ET-BERT: cleaning filter (approx) | dump2 | 139,109 (28.03%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 16,962 (100.00%) | 0 (0.00%) | 156,071 (24.95%) |
| ET-BERT packet-level: cleaned packets | dump1 | 220,956 (26.95%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 35,112 (100.00%) | 0 (0.00%) | 256,068 (23.98%) |
| ET-BERT packet-level: cleaned packets | dump2 | 139,109 (28.03%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 16,962 (100.00%) | 0 (0.00%) | 156,071 (24.95%) |
| ET-BERT flow-level: + TCP/UDP flow (approx) | dump1 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT flow-level: + TCP/UDP flow (approx) | dump2 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT flow-level: + flow >= 3 packets | dump1 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT flow-level: + flow >= 3 packets | dump2 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT flow-level: + first 5 packets | dump1 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT flow-level: + first 5 packets | dump2 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT pre-training corpus: TCP only | dump1 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT pre-training corpus: TCP only | dump2 | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |

## 2. 단계별 남는 비율 (split = all)

| variant | dump | Normal | C_D | C_R | P_I | F_I | M_F | ALL |
|---|---|---|---|---|---|---|---|---|
| netFound: 1_filter (step 1) | dump1 | 0.7228 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6692 |
| netFound: 1_filter (step 1) | dump2 | 0.7122 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6842 |
| netFound: + Tokenize default (step 1b) | dump1 | 0.0004 | 0.0008 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0003 |
| netFound: + Tokenize default (step 1b) | dump2 | 0.0005 | 0.0017 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0005 |
| YaTC: TCP/UDP flow (approx) | dump1 | 0.7228 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6692 |
| YaTC: TCP/UDP flow (approx) | dump2 | 0.7122 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6842 |
| YaTC: + IPv4 flow (read_MFR_bytes ok) | dump1 | 0.7228 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6692 |
| YaTC: + IPv4 flow (read_MFR_bytes ok) | dump2 | 0.7122 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6842 |
| YaTC: + first 5 packets | dump1 | 0.0001 | 0.0001 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0001 |
| YaTC: + first 5 packets | dump2 | 0.0002 | 0.0001 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0002 |
| NetMamba: five-tuple flow (approx) | dump1 | 0.7228 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6692 |
| NetMamba: five-tuple flow (approx) | dump2 | 0.7122 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6842 |
| NetMamba: + first 5 packets (IPv4 = covered) | dump1 | 0.0001 | 0.0001 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0001 |
| NetMamba: + first 5 packets (IPv4 = covered) | dump2 | 0.0002 | 0.0001 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0002 |
| NetMamba augment [기본 설정 아님]: all packets (IPv4) | dump1 | 0.7228 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6692 |
| NetMamba augment [기본 설정 아님]: all packets (IPv4) | dump2 | 0.7122 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6842 |
| ET-BERT: cleaning filter (approx) | dump1 | 0.2685 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | 0.2422 |
| ET-BERT: cleaning filter (approx) | dump2 | 0.2788 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | 0.2541 |
| ET-BERT packet-level: cleaned packets | dump1 | 0.2685 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | 0.2422 |
| ET-BERT packet-level: cleaned packets | dump2 | 0.2788 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | 0.2541 |
| ET-BERT flow-level: + TCP/UDP flow (approx) | dump1 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| ET-BERT flow-level: + TCP/UDP flow (approx) | dump2 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| ET-BERT flow-level: + flow >= 3 packets | dump1 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| ET-BERT flow-level: + flow >= 3 packets | dump2 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| ET-BERT flow-level: + first 5 packets | dump1 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| ET-BERT flow-level: + first 5 packets | dump2 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| ET-BERT pre-training corpus: TCP only | dump1 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| ET-BERT pre-training corpus: TCP only | dump2 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

## 3. 기타

- NetMamba 기본 설정에서 입력 슬롯을 차지하지만 정보가 없는(0으로 채워지는) 비-IPv4 패킷 수: dump1 1, dump2 0 (IPv6 mDNS flow).
- ET-BERT 정리 필터에서 걸리는 패킷 수(겹침 있음): dump1 {'arp': 1350, 'icmp': 0, 'icmpv6': 1, 'dns_mdns': 2, 'dhcp': 68, 'frame_len_le_80': 912167}; dump2 {'arp': 967, 'icmp': 0, 'icmpv6': 0, 'dns_mdns': 0, 'dhcp': 50, 'frame_len_le_80': 590378}

## 4. 실제 전처리 코드 교차 확인

flow pcap마다 원본 함수를 실행. `first5_only` = 전체 flow와 앞 5패킷만 담은 pcap의 출력이 같음. `zero_packet_slots` = 0으로만 채워진 패킷 자리 수. augment 창 수는 패킷 수 ≤ 3000인 flow만 실행(그보다 큰 flow는 메모리 때문에 건너뛰고 규칙으로 계산).

| dump | misc | packets | yatc_status | netmamba_status | netmamba_first5_only | netmamba_zero_packet_slots | netmamba_ip_zeroed | netmamba_aug_windows | yatc_first5_only | yatc_zero_packet_slots | netmamba_aug_expected | file |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | True | 398209 | exception: IndexError: Layer ['IP'] not found | ok | True | 5 | True | skipped (> 3000 packets) |  |  |  | tow_training-0001.pcap |
| dump1 | False | 68 | ok | ok | True | 0 | True | 64 | True | 0 | 64 | udp_0-0-0-0_68-255-255-255-255_67.pcap |
| dump1 | False | 3689 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_34691-192-168-10-3_60027.pcap |
| dump1 | False | 36874 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_36758-192-168-10-3_60020.pcap |
| dump1 | False | 18432 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_36980-192-168-10-3_60009.pcap |
| dump1 | False | 369 | ok | ok | True | 0 | True | 365 | True | 0 | 365 | udp_192-168-10-2_38163-192-168-10-3_60024.pcap |
| dump1 | False | 369 | ok | ok | True | 0 | True | 365 | True | 0 | 365 | udp_192-168-10-2_40487-192-168-10-3_60025.pcap |
| dump1 | False | 85466 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_41480-192-168-10-3_60000.pcap |
| dump1 | False | 18440 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_42238-192-168-10-3_60022.pcap |
| dump1 | False | 36907 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_42387-192-168-10-3_60023.pcap |
| dump1 | False | 36898 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_45633-192-168-10-3_60015.pcap |
| dump1 | False | 36900 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_46226-192-168-10-3_60010.pcap |
| dump1 | False | 36905 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_47443-192-168-10-3_60011.pcap |
| dump1 | False | 7376 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_47727-192-168-10-3_60026.pcap |
| dump1 | False | 36873 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_48944-192-168-10-3_60007.pcap |
| dump1 | False | 36875 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_49177-192-168-10-3_60001.pcap |
| dump1 | False | 36880 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_50044-192-168-10-3_60019.pcap |
| dump1 | False | 36875 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_50889-192-168-10-3_60004.pcap |
| dump1 | False | 36876 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_51000-192-168-10-3_60006.pcap |
| dump1 | False | 36903 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_51504-192-168-10-3_60014.pcap |
| dump1 | False | 36914 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_52314-192-168-10-3_60013.pcap |
| dump1 | False | 3691 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_52444-192-168-10-3_60002.pcap |
| dump1 | False | 18431 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_54871-192-168-10-3_60021.pcap |
| dump1 | False | 36881 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_57206-192-168-10-3_60017.pcap |
| dump1 | False | 36884 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_59889-192-168-10-3_60016.pcap |
| dump1 | False | 36854 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_59969-192-168-10-3_60012.pcap |
| dump1 | False | 18439 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_60774-192-168-10-3_60018.pcap |
| dump1 | False | 3691 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_60836-192-168-10-3_60003.pcap |
| dump1 | False | 36900 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_60836-192-168-10-3_60008.pcap |
| dump1 | False | 36866 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_60959-192-168-10-3_60005.pcap |
| dump1 | False | 1 | ok | ok | True | 4 | True | 1 | True | 4 | 1 | udp_192-168-10-3_5353-224-0-0-251_5353.pcap |
| dump1 | False | 1 | exception: IndexError: Layer ['IP'] not found | ok | True | 5 | True | 1 |  |  | 1 | udp_fe80--dea6-32ff-fe5e-4847_5353-ff02--fb_5353.pcap |
| dump2 | True | 249987 | exception: IndexError: Layer ['IP'] not found | ok | True | 5 | True | skipped (> 3000 packets) |  |  |  | tow_test-0001.pcap |
| dump2 | False | 50 | ok | ok | True | 0 | True | 46 | True | 0 | 46 | udp_0-0-0-0_68-255-255-255-255_67.pcap |
| dump2 | False | 25657 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_33621-192-168-10-3_60013.pcap |
| dump2 | False | 2564 | ok | ok | True | 0 | True | 2560 | True | 0 | 2560 | udp_192-168-10-2_34707-192-168-10-3_60002.pcap |
| dump2 | False | 25617 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_34769-192-168-10-3_60006.pcap |
| dump2 | False | 12815 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_35078-192-168-10-3_60022.pcap |
| dump2 | False | 25623 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_36212-192-168-10-3_60007.pcap |
| dump2 | False | 25650 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_36609-192-168-10-3_60010.pcap |
| dump2 | False | 25629 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_37454-192-168-10-3_60001.pcap |
| dump2 | False | 25617 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_38533-192-168-10-3_60005.pcap |
| dump2 | False | 2565 | ok | ok | True | 0 | True | 2561 | True | 0 | 2561 | udp_192-168-10-2_38601-192-168-10-3_60027.pcap |
| dump2 | False | 25641 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_40477-192-168-10-3_60011.pcap |
| dump2 | False | 25623 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_40616-192-168-10-3_60017.pcap |
| dump2 | False | 12819 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_41081-192-168-10-3_60018.pcap |
| dump2 | False | 25612 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_42755-192-168-10-3_60012.pcap |
| dump2 | False | 25624 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_42999-192-168-10-3_60020.pcap |
| dump2 | False | 25616 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_44488-192-168-10-3_60019.pcap |
| dump2 | False | 25650 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_45851-192-168-10-3_60023.pcap |
| dump2 | False | 25648 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_46243-192-168-10-3_60015.pcap |
| dump2 | False | 12810 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_49043-192-168-10-3_60009.pcap |
| dump2 | False | 25651 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_49067-192-168-10-3_60016.pcap |
| dump2 | False | 25624 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_51243-192-168-10-3_60004.pcap |
| dump2 | False | 25646 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_53404-192-168-10-3_60014.pcap |
| dump2 | False | 2564 | ok | ok | True | 0 | True | 2560 | True | 0 | 2560 | udp_192-168-10-2_53808-192-168-10-3_60003.pcap |
| dump2 | False | 5129 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_56382-192-168-10-3_60026.pcap |
| dump2 | False | 41203 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_56922-192-168-10-3_60000.pcap |
| dump2 | False | 12812 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_57746-192-168-10-3_60021.pcap |
| dump2 | False | 257 | ok | ok | True | 0 | True | 253 | True | 0 | 253 | udp_192-168-10-2_58743-192-168-10-3_60025.pcap |
| dump2 | False | 25651 | ok | ok | True | 0 | True | skipped (> 3000 packets) | True | 0 |  | udp_192-168-10-2_59213-192-168-10-3_60008.pcap |
| dump2 | False | 257 | ok | ok | True | 0 | True | 253 | True | 0 | 253 | udp_192-168-10-2_60479-192-168-10-3_60024.pcap |

## 5. flow 파일

| dump | flow | file | misc | packets |
|---|---|---|---|---|
| dump1 | 0 | tow_training-0001.pcap | True | 398209 |
| dump1 | 1 | tow_training-connection-udp_0-0-0-0_68-255-255-255-255_67.pcap | False | 68 |
| dump1 | 2 | tow_training-connection-udp_192-168-10-2_34691-192-168-10-3_60027.pcap | False | 3689 |
| dump1 | 3 | tow_training-connection-udp_192-168-10-2_36758-192-168-10-3_60020.pcap | False | 36874 |
| dump1 | 4 | tow_training-connection-udp_192-168-10-2_36980-192-168-10-3_60009.pcap | False | 18432 |
| dump1 | 5 | tow_training-connection-udp_192-168-10-2_38163-192-168-10-3_60024.pcap | False | 369 |
| dump1 | 6 | tow_training-connection-udp_192-168-10-2_40487-192-168-10-3_60025.pcap | False | 369 |
| dump1 | 7 | tow_training-connection-udp_192-168-10-2_41480-192-168-10-3_60000.pcap | False | 85466 |
| dump1 | 8 | tow_training-connection-udp_192-168-10-2_42238-192-168-10-3_60022.pcap | False | 18440 |
| dump1 | 9 | tow_training-connection-udp_192-168-10-2_42387-192-168-10-3_60023.pcap | False | 36907 |
| dump1 | 10 | tow_training-connection-udp_192-168-10-2_45633-192-168-10-3_60015.pcap | False | 36898 |
| dump1 | 11 | tow_training-connection-udp_192-168-10-2_46226-192-168-10-3_60010.pcap | False | 36900 |
| dump1 | 12 | tow_training-connection-udp_192-168-10-2_47443-192-168-10-3_60011.pcap | False | 36905 |
| dump1 | 13 | tow_training-connection-udp_192-168-10-2_47727-192-168-10-3_60026.pcap | False | 7376 |
| dump1 | 14 | tow_training-connection-udp_192-168-10-2_48944-192-168-10-3_60007.pcap | False | 36873 |
| dump1 | 15 | tow_training-connection-udp_192-168-10-2_49177-192-168-10-3_60001.pcap | False | 36875 |
| dump1 | 16 | tow_training-connection-udp_192-168-10-2_50044-192-168-10-3_60019.pcap | False | 36880 |
| dump1 | 17 | tow_training-connection-udp_192-168-10-2_50889-192-168-10-3_60004.pcap | False | 36875 |
| dump1 | 18 | tow_training-connection-udp_192-168-10-2_51000-192-168-10-3_60006.pcap | False | 36876 |
| dump1 | 19 | tow_training-connection-udp_192-168-10-2_51504-192-168-10-3_60014.pcap | False | 36903 |
| dump1 | 20 | tow_training-connection-udp_192-168-10-2_52314-192-168-10-3_60013.pcap | False | 36914 |
| dump1 | 21 | tow_training-connection-udp_192-168-10-2_52444-192-168-10-3_60002.pcap | False | 3691 |
| dump1 | 22 | tow_training-connection-udp_192-168-10-2_54871-192-168-10-3_60021.pcap | False | 18431 |
| dump1 | 23 | tow_training-connection-udp_192-168-10-2_57206-192-168-10-3_60017.pcap | False | 36881 |
| dump1 | 24 | tow_training-connection-udp_192-168-10-2_59889-192-168-10-3_60016.pcap | False | 36884 |
| dump1 | 25 | tow_training-connection-udp_192-168-10-2_59969-192-168-10-3_60012.pcap | False | 36854 |
| dump1 | 26 | tow_training-connection-udp_192-168-10-2_60774-192-168-10-3_60018.pcap | False | 18439 |
| dump1 | 27 | tow_training-connection-udp_192-168-10-2_60836-192-168-10-3_60003.pcap | False | 3691 |
| dump1 | 28 | tow_training-connection-udp_192-168-10-2_60836-192-168-10-3_60008.pcap | False | 36900 |
| dump1 | 29 | tow_training-connection-udp_192-168-10-2_60959-192-168-10-3_60005.pcap | False | 36866 |
| dump1 | 30 | tow_training-connection-udp_192-168-10-3_5353-224-0-0-251_5353.pcap | False | 1 |
| dump1 | 31 | tow_training-connection-udp_fe80--dea6-32ff-fe5e-4847_5353-ff02--fb_5353.pcap | False | 1 |
| dump2 | 0 | tow_test-0001.pcap | True | 249987 |
| dump2 | 1 | tow_test-connection-udp_0-0-0-0_68-255-255-255-255_67.pcap | False | 50 |
| dump2 | 2 | tow_test-connection-udp_192-168-10-2_33621-192-168-10-3_60013.pcap | False | 25657 |
| dump2 | 3 | tow_test-connection-udp_192-168-10-2_34707-192-168-10-3_60002.pcap | False | 2564 |
| dump2 | 4 | tow_test-connection-udp_192-168-10-2_34769-192-168-10-3_60006.pcap | False | 25617 |
| dump2 | 5 | tow_test-connection-udp_192-168-10-2_35078-192-168-10-3_60022.pcap | False | 12815 |
| dump2 | 6 | tow_test-connection-udp_192-168-10-2_36212-192-168-10-3_60007.pcap | False | 25623 |
| dump2 | 7 | tow_test-connection-udp_192-168-10-2_36609-192-168-10-3_60010.pcap | False | 25650 |
| dump2 | 8 | tow_test-connection-udp_192-168-10-2_37454-192-168-10-3_60001.pcap | False | 25629 |
| dump2 | 9 | tow_test-connection-udp_192-168-10-2_38533-192-168-10-3_60005.pcap | False | 25617 |
| dump2 | 10 | tow_test-connection-udp_192-168-10-2_38601-192-168-10-3_60027.pcap | False | 2565 |
| dump2 | 11 | tow_test-connection-udp_192-168-10-2_40477-192-168-10-3_60011.pcap | False | 25641 |
| dump2 | 12 | tow_test-connection-udp_192-168-10-2_40616-192-168-10-3_60017.pcap | False | 25623 |
| dump2 | 13 | tow_test-connection-udp_192-168-10-2_41081-192-168-10-3_60018.pcap | False | 12819 |
| dump2 | 14 | tow_test-connection-udp_192-168-10-2_42755-192-168-10-3_60012.pcap | False | 25612 |
| dump2 | 15 | tow_test-connection-udp_192-168-10-2_42999-192-168-10-3_60020.pcap | False | 25624 |
| dump2 | 16 | tow_test-connection-udp_192-168-10-2_44488-192-168-10-3_60019.pcap | False | 25616 |
| dump2 | 17 | tow_test-connection-udp_192-168-10-2_45851-192-168-10-3_60023.pcap | False | 25650 |
| dump2 | 18 | tow_test-connection-udp_192-168-10-2_46243-192-168-10-3_60015.pcap | False | 25648 |
| dump2 | 19 | tow_test-connection-udp_192-168-10-2_49043-192-168-10-3_60009.pcap | False | 12810 |
| dump2 | 20 | tow_test-connection-udp_192-168-10-2_49067-192-168-10-3_60016.pcap | False | 25651 |
| dump2 | 21 | tow_test-connection-udp_192-168-10-2_51243-192-168-10-3_60004.pcap | False | 25624 |
| dump2 | 22 | tow_test-connection-udp_192-168-10-2_53404-192-168-10-3_60014.pcap | False | 25646 |
| dump2 | 23 | tow_test-connection-udp_192-168-10-2_53808-192-168-10-3_60003.pcap | False | 2564 |
| dump2 | 24 | tow_test-connection-udp_192-168-10-2_56382-192-168-10-3_60026.pcap | False | 5129 |
| dump2 | 25 | tow_test-connection-udp_192-168-10-2_56922-192-168-10-3_60000.pcap | False | 41203 |
| dump2 | 26 | tow_test-connection-udp_192-168-10-2_57746-192-168-10-3_60021.pcap | False | 12812 |
| dump2 | 27 | tow_test-connection-udp_192-168-10-2_58743-192-168-10-3_60025.pcap | False | 257 |
| dump2 | 28 | tow_test-connection-udp_192-168-10-2_59213-192-168-10-3_60008.pcap | False | 25651 |
| dump2 | 29 | tow_test-connection-udp_192-168-10-2_60479-192-168-10-3_60024.pcap | False | 257 |
