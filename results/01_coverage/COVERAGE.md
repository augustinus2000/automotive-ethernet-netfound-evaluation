# COVERAGE — 전처리 방식별 공격 커버리지 (1단계)

이 파일은 `repro/01_coverage/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.

- **범위: netFound 1단계 필터(`pre_process_src/1_filter`)까지.** 이후 단계(`2_pcap_splitting`, `3_field_extraction`, `Tokenize`)는 1b단계에서 다룬다.
- 분할: `repro/00_dataset/splits.assign_split` (시간 기준 첫 패킷, Table II 구간, test 끝 = 마지막 패킷 − 5s). 모든 패킷에 split이 붙고, 방식은 패킷 단위 표시 열로만 적용.
- 방식: `none`(필터 없음) / `aero_length`(`keep_length`: wire length ∈ {60,68,82,90,434}, sallysooo/AERO original 규칙) / `header_protocol`(`keep_protocol`: VLAN/AVTP, gPTP, IPv4/UDP, IPv4/other) / `netfound_filter`(원본 pcap에 netFound `1_filter`를 실제 실행한 결과를 packet_idx로 매핑).
- 비율 = 남은 패킷 / 원래 패킷. dump1 = train pcap, dump2 = test pcap. 클래스 열의 `ALL`은 전체 패킷.

## 1. 요약 (test split)

| method | dump | attack_types_present | attack_types_lost | normal_keep | attack_keep | all_keep |
|---|---|---|---|---|---|---|
| none | dump1 | C_D, C_R, P_I, F_I, M_F | - | 1.0000 | 1.0000 | 1.0000 |
| none | dump2 | C_D, C_R, P_I, F_I, M_F | - | 1.0000 | 1.0000 | 1.0000 |
| aero_length | dump1 | C_D, C_R, P_I, F_I, M_F | - | 0.9996 | 1.0000 | 0.9997 |
| aero_length | dump2 | C_D, C_R, P_I, F_I, M_F | - | 0.9996 | 1.0000 | 0.9997 |
| header_protocol | dump1 | C_D, C_R, P_I, F_I, M_F | - | 0.9964 | 1.0000 | 0.9972 |
| header_protocol | dump2 | C_D, C_R, P_I, F_I, M_F | - | 0.9962 | 1.0000 | 0.9970 |
| netfound_filter | dump1 | C_D, C_R | P_I, F_I, M_F | 0.7218 | 0.4648 | 0.6621 |
| netfound_filter | dump2 | C_D, C_R | P_I, F_I, M_F | 0.7106 | 0.5498 | 0.6774 |

## 2. test split 패킷 수 (남은/원래)

| method | dump | Normal | C_D | C_R | P_I | F_I | M_F | ALL |
|---|---|---|---|---|---|---|---|---|
| none | dump1 | 819,936/819,936 | 85,466/85,466 | 29,847/29,847 | 63,890/63,890 | 35,112/35,112 | 33,765/33,765 | 1,068,016/1,068,016 |
| none | dump2 | 496,369/496,369 | 41,203/41,203 | 29,847/29,847 | 24,405/24,405 | 16,962/16,962 | 16,809/16,809 | 625,595/625,595 |
| aero_length | dump1 | 819,586/819,936 | 85,466/85,466 | 29,847/29,847 | 63,890/63,890 | 35,112/35,112 | 33,765/33,765 | 1,067,666/1,068,016 |
| aero_length | dump2 | 496,151/496,369 | 41,203/41,203 | 29,847/29,847 | 24,405/24,405 | 16,962/16,962 | 16,809/16,809 | 625,377/625,595 |
| header_protocol | dump1 | 816,978/819,936 | 85,466/85,466 | 29,847/29,847 | 63,890/63,890 | 35,112/35,112 | 33,765/33,765 | 1,065,058/1,068,016 |
| header_protocol | dump2 | 494,486/496,369 | 41,203/41,203 | 29,847/29,847 | 24,405/24,405 | 16,962/16,962 | 16,809/16,809 | 623,712/625,595 |
| netfound_filter | dump1 | 591,807/819,936 | 85,466/85,466 | 29,847/29,847 | 0/63,890 | 0/35,112 | 0/33,765 | 707,120/1,068,016 |
| netfound_filter | dump2 | 352,721/496,369 | 41,203/41,203 | 29,847/29,847 | 0/24,405 | 0/16,962 | 0/16,809 | 423,771/625,595 |

## 3. split별 남는 비율

### split = train

| method | dump | Normal | ALL |
|---|---|---|---|
| none | dump1 | 1.0000 | 1.0000 |
| none | dump2 | 1.0000 | 1.0000 |
| aero_length | dump1 | 0.9996 | 0.9996 |
| aero_length | dump2 | 0.9996 | 0.9996 |
| header_protocol | dump1 | 0.9966 | 0.9966 |
| header_protocol | dump2 | 0.9964 | 0.9964 |
| netfound_filter | dump1 | 0.7298 | 0.7298 |
| netfound_filter | dump2 | 0.7236 | 0.7236 |

### split = val

| method | dump | Normal | ALL |
|---|---|---|---|
| none | dump1 | 1.0000 | 1.0000 |
| none | dump2 | 1.0000 | 1.0000 |
| aero_length | dump1 | 0.9996 | 0.9996 |
| aero_length | dump2 | 0.9997 | 0.9997 |
| header_protocol | dump1 | 0.9967 | 0.9967 |
| header_protocol | dump2 | 0.9966 | 0.9966 |
| netfound_filter | dump1 | 0.7353 | 0.7353 |
| netfound_filter | dump2 | 0.7211 | 0.7211 |

### split = test

| method | dump | Normal | C_D | C_R | P_I | F_I | M_F | ALL |
|---|---|---|---|---|---|---|---|---|
| none | dump1 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| none | dump2 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| aero_length | dump1 | 0.9996 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9997 |
| aero_length | dump2 | 0.9996 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9997 |
| header_protocol | dump1 | 0.9964 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9972 |
| header_protocol | dump2 | 0.9962 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9970 |
| netfound_filter | dump1 | 0.7218 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6621 |
| netfound_filter | dump2 | 0.7106 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6774 |

### split = excluded

| method | dump | Normal | P_I | ALL |
|---|---|---|---|---|
| none | dump1 | 1.0000 | 1.0000 | 1.0000 |
| none | dump2 | 1.0000 | 1.0000 | 1.0000 |
| aero_length | dump1 | 0.9997 | 1.0000 | 0.9997 |
| aero_length | dump2 | 0.9994 | 1.0000 | 0.9995 |
| header_protocol | dump1 | 0.9966 | 1.0000 | 0.9967 |
| header_protocol | dump2 | 0.9968 | 1.0000 | 0.9972 |
| netfound_filter | dump1 | 0.7183 | 0.0000 | 0.6892 |
| netfound_filter | dump2 | 0.6468 | 0.0000 | 0.5797 |

### split = all

| method | dump | Normal | C_D | C_R | P_I | F_I | M_F | ALL |
|---|---|---|---|---|---|---|---|---|
| none | dump1 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| none | dump2 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| aero_length | dump1 | 0.9996 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9997 |
| aero_length | dump2 | 0.9996 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9996 |
| header_protocol | dump1 | 0.9964 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9972 |
| header_protocol | dump2 | 0.9963 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.9969 |
| netfound_filter | dump1 | 0.7228 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6692 |
| netfound_filter | dump2 | 0.7122 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.6842 |

## 4. 사라지는 패킷의 프로토콜 그룹

### 전체 (모든 split)

| method | dump | protocol_group | F_I | M_F | Normal | P_I |
|---|---|---|---|---|---|---|
| aero_length | dump1 | ARP | 0 | 0 | 331 | 0 |
| aero_length | dump1 | IPv4/UDP | 0 | 0 | 69 | 0 |
| aero_length | dump1 | IPv6 | 0 | 0 | 2 | 0 |
| aero_length | dump1 | VLAN/AVTP | 0 | 0 | 1 | 0 |
| aero_length | dump2 | ARP | 0 | 0 | 237 | 0 |
| aero_length | dump2 | IPv4/UDP | 0 | 0 | 50 | 0 |
| header_protocol | dump1 | 0x22ea | 0 | 0 | 778 | 0 |
| header_protocol | dump1 | 0x88f5 | 0 | 0 | 1214 | 0 |
| header_protocol | dump1 | ARP | 0 | 0 | 1350 | 0 |
| header_protocol | dump1 | AVTP(untagged) | 0 | 0 | 74 | 0 |
| header_protocol | dump1 | IPv6 | 0 | 0 | 2 | 0 |
| header_protocol | dump2 | 0x22ea | 0 | 0 | 546 | 0 |
| header_protocol | dump2 | 0x88f5 | 0 | 0 | 902 | 0 |
| header_protocol | dump2 | ARP | 0 | 0 | 967 | 0 |
| header_protocol | dump2 | AVTP(untagged) | 0 | 0 | 52 | 0 |
| netfound_filter | dump1 | 0x22ea | 0 | 0 | 778 | 0 |
| netfound_filter | dump1 | 0x88f5 | 0 | 0 | 1214 | 0 |
| netfound_filter | dump1 | ARP | 0 | 0 | 1350 | 0 |
| netfound_filter | dump1 | AVTP(untagged) | 0 | 0 | 74 | 0 |
| netfound_filter | dump1 | IPv4/other | 0 | 33765 | 0 | 0 |
| netfound_filter | dump1 | IPv6 | 0 | 0 | 1 | 0 |
| netfound_filter | dump1 | VLAN/AVTP | 35112 | 0 | 251901 | 0 |
| netfound_filter | dump1 | gPTP | 0 | 0 | 9379 | 64635 |
| netfound_filter | dump2 | 0x22ea | 0 | 0 | 546 | 0 |
| netfound_filter | dump2 | 0x88f5 | 0 | 0 | 902 | 0 |
| netfound_filter | dump2 | ARP | 0 | 0 | 967 | 0 |
| netfound_filter | dump2 | AVTP(untagged) | 0 | 0 | 52 | 0 |
| netfound_filter | dump2 | IPv4/other | 0 | 16809 | 0 | 0 |
| netfound_filter | dump2 | VLAN/AVTP | 16962 | 0 | 180999 | 0 |
| netfound_filter | dump2 | gPTP | 0 | 0 | 6737 | 26013 |

### test split

| method | dump | protocol_group | F_I | M_F | Normal | P_I |
|---|---|---|---|---|---|---|
| aero_length | dump1 | ARP | 0 | 0 | 286 | 0 |
| aero_length | dump1 | IPv4/UDP | 0 | 0 | 61 | 0 |
| aero_length | dump1 | IPv6 | 0 | 0 | 2 | 0 |
| aero_length | dump1 | VLAN/AVTP | 0 | 0 | 1 | 0 |
| aero_length | dump2 | ARP | 0 | 0 | 180 | 0 |
| aero_length | dump2 | IPv4/UDP | 0 | 0 | 38 | 0 |
| header_protocol | dump1 | 0x22ea | 0 | 0 | 679 | 0 |
| header_protocol | dump1 | 0x88f5 | 0 | 0 | 1048 | 0 |
| header_protocol | dump1 | ARP | 0 | 0 | 1165 | 0 |
| header_protocol | dump1 | AVTP(untagged) | 0 | 0 | 64 | 0 |
| header_protocol | dump1 | IPv6 | 0 | 0 | 2 | 0 |
| header_protocol | dump2 | 0x22ea | 0 | 0 | 420 | 0 |
| header_protocol | dump2 | 0x88f5 | 0 | 0 | 689 | 0 |
| header_protocol | dump2 | ARP | 0 | 0 | 734 | 0 |
| header_protocol | dump2 | AVTP(untagged) | 0 | 0 | 40 | 0 |
| netfound_filter | dump1 | 0x22ea | 0 | 0 | 679 | 0 |
| netfound_filter | dump1 | 0x88f5 | 0 | 0 | 1048 | 0 |
| netfound_filter | dump1 | ARP | 0 | 0 | 1165 | 0 |
| netfound_filter | dump1 | AVTP(untagged) | 0 | 0 | 64 | 0 |
| netfound_filter | dump1 | IPv4/other | 0 | 33765 | 0 | 0 |
| netfound_filter | dump1 | IPv6 | 0 | 0 | 1 | 0 |
| netfound_filter | dump1 | VLAN/AVTP | 35112 | 0 | 217088 | 0 |
| netfound_filter | dump1 | gPTP | 0 | 0 | 8084 | 63890 |
| netfound_filter | dump2 | 0x22ea | 0 | 0 | 420 | 0 |
| netfound_filter | dump2 | 0x88f5 | 0 | 0 | 689 | 0 |
| netfound_filter | dump2 | ARP | 0 | 0 | 734 | 0 |
| netfound_filter | dump2 | AVTP(untagged) | 0 | 0 | 40 | 0 |
| netfound_filter | dump2 | IPv4/other | 0 | 16809 | 0 | 0 |
| netfound_filter | dump2 | VLAN/AVTP | 16962 | 0 | 136673 | 0 |
| netfound_filter | dump2 | gPTP | 0 | 0 | 5092 | 24405 |

## 5. netFound 1_filter 실행·매핑·교차 확인

- 실행: `pre_process_src/1_filter <원본 pcap> <출력 pcap>` (`1_filter.sh`와 같은 인자, 시간 이동 없음). binary sha256 `dfac25de0d598144…`, 소스 `pre_process_src/packets_processing_src/1_filter/1_filter.cpp`.
- 매핑 키: (timestamp_ns, caplen, wirelen, blake2b-128(frame bytes)), sequential match in input order. 입력에서 키가 유일함, 출력 각 레코드가 입력 레코드 하나에만 대응, 입력 순서 유지, 바이트 동일을 확인하고 하나라도 어긋나면 중단.

| dump | input_packets | output_packets | mapped | unique_input_keys | one_to_one | order_preserved | byte_identical |
|---|---|---|---|---|---|---|---|
| dump1 | 1203737 | 805528 | 805528 | True | True | True | True |
| dump2 | 791611 | 541624 | 541624 | True | True | True | True |

소스 조건(`1_filter.cpp:67-84`)을 메타데이터에 적용한 결과와 실제 실행 결과의 패킷 단위 비교. 규칙: VLAN 안쪽까지 본 IPv4(비단편) 또는 IPv6이고, IP protocol이 TCP(6)/UDP(17)/ICMP(1) (IPv6는 next header 6/17; pcpp::ICMP는 ICMPv4).

| dump | rule_keep_actual_keep | rule_keep_actual_drop | rule_drop_actual_keep | rule_drop_actual_drop | mismatches |
|---|---|---|---|---|---|
| dump1 | 805528 | 0 | 0 | 398209 | 0 |
| dump2 | 541624 | 0 | 0 | 249987 | 0 |

dump별 IP 관련 패킷 수 (fragment, ICMP, IPv6, TCP 포함)

| dump | packets | ipv4 | ipv4_fragments | ipv4_tcp | ipv4_udp | ipv4_icmp | ipv4_other_proto | ipv4_other_proto_values | ipv6 | ipv6_next_header | vlan_tagged | ipv4_inside_vlan |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | 1203737 | 839292 | 0 | 0 | 805527 | 0 | 33765 | [0] | 2 | {17: 1, 58: 1} | 287013 | 0 |
| dump2 | 791611 | 558433 | 0 | 0 | 541624 | 0 | 16809 | [0] | 0 | {} | 197961 | 0 |

## 6. netfound_filter와 header_protocol이 다르게 남기는 패킷

`netfound_filter_only` = netFound 필터만 남김, `header_protocol_only` = 헤더 파싱 필터만 남김. 포트 -1은 UDP가 아님.

| dump | kept_by | protocol_group | ip_proto | dport | wirelen | attack_type | packets | packets_in_test |
|---|---|---|---|---|---|---|---|---|
| dump1 | header_protocol_only | IPv4/other | 0 | -1 | 60 | M_F | 33765 | 33765 |
| dump1 | header_protocol_only | VLAN/AVTP | -1 | -1 | 242 | Normal | 1 | 1 |
| dump1 | header_protocol_only | VLAN/AVTP | -1 | -1 | 434 | F_I | 35112 | 35112 |
| dump1 | header_protocol_only | VLAN/AVTP | -1 | -1 | 434 | Normal | 251900 | 217087 |
| dump1 | header_protocol_only | gPTP | -1 | -1 | 60 | Normal | 4413 | 3804 |
| dump1 | header_protocol_only | gPTP | -1 | -1 | 60 | P_I | 64635 | 63890 |
| dump1 | header_protocol_only | gPTP | -1 | -1 | 68 | Normal | 553 | 476 |
| dump1 | header_protocol_only | gPTP | -1 | -1 | 90 | Normal | 4413 | 3804 |
| dump1 | netfound_filter_only | IPv6 | 17 | -1 | 238 | Normal | 1 | 1 |
| dump2 | header_protocol_only | IPv4/other | 0 | -1 | 60 | M_F | 16809 | 16809 |
| dump2 | header_protocol_only | VLAN/AVTP | -1 | -1 | 434 | F_I | 16962 | 16962 |
| dump2 | header_protocol_only | VLAN/AVTP | -1 | -1 | 434 | Normal | 180999 | 136673 |
| dump2 | header_protocol_only | gPTP | -1 | -1 | 60 | Normal | 3170 | 2396 |
| dump2 | header_protocol_only | gPTP | -1 | -1 | 60 | P_I | 26013 | 24405 |
| dump2 | header_protocol_only | gPTP | -1 | -1 | 68 | Normal | 397 | 300 |
| dump2 | header_protocol_only | gPTP | -1 | -1 | 90 | Normal | 3170 | 2396 |

참고: IPv4/UDP 패킷(DHCP 67, mDNS 5353 포함)은 두 방식 모두 남기므로 이 표에 나오지 않는다. 이들이 갈리는 것은 `aero_length`와의 비교(4절, 0단계 `06_filter_set_difference.csv`).

## 7. PROJECT_AUDIT.md E4와 비교

E4 클래스별 값은 `outputs/tow_full_attack_analysis/*_attack_protocol_filter_summary.csv`(예전 결과, 읽기만 함), 전체 값은 `PROJECT_AUDIT.md` §2.2·§4.1 인용값. 정수가 같으면 match.

| source | dump | cls | e4_total | new_total | e4_kept | new_kept | e4_keep_ratio | new_keep_ratio | match |
|---|---|---|---|---|---|---|---|---|---|
| outputs/tow_full_attack_analysis/train_attack_protocol_filter_summary.csv | dump1 | C_D | 85466.0000 | 85466 | 85466.0000 | 85466 | 1.0000 | 1.0000 | True |
| outputs/tow_full_attack_analysis/train_attack_protocol_filter_summary.csv | dump1 | C_R | 29847.0000 | 29847 | 29847.0000 | 29847 | 1.0000 | 1.0000 | True |
| outputs/tow_full_attack_analysis/train_attack_protocol_filter_summary.csv | dump1 | F_I | 35112.0000 | 35112 | 0.0000 | 0 | 0.0000 | 0.0000 | True |
| outputs/tow_full_attack_analysis/train_attack_protocol_filter_summary.csv | dump1 | M_F | 33765.0000 | 33765 | 0.0000 | 0 | 0.0000 | 0.0000 | True |
| outputs/tow_full_attack_analysis/train_attack_protocol_filter_summary.csv | dump1 | Normal | 954912.0000 | 954912 | 690215.0000 | 690215 | 0.7228 | 0.7228 | True |
| outputs/tow_full_attack_analysis/train_attack_protocol_filter_summary.csv | dump1 | P_I | 64635.0000 | 64635 | 0.0000 | 0 | 0.0000 | 0.0000 | True |
| PROJECT_AUDIT.md §2.2 E4 / Table 1 (e4_reference.json) | dump1 | ALL | 1203737.0000 | 1203737 | 805528.0000 | 805528 |  | 0.6692 | True |
| PROJECT_AUDIT.md §2.2 E4 (e4_reference.json, 4 decimals) | dump1 | Normal |  | 954912 |  | 690215 | 0.7228 | 0.7228 | True |
| outputs/tow_full_attack_analysis/test_attack_protocol_filter_summary.csv | dump2 | C_D | 41203.0000 | 41203 | 41203.0000 | 41203 | 1.0000 | 1.0000 | True |
| outputs/tow_full_attack_analysis/test_attack_protocol_filter_summary.csv | dump2 | C_R | 29847.0000 | 29847 | 29847.0000 | 29847 | 1.0000 | 1.0000 | True |
| outputs/tow_full_attack_analysis/test_attack_protocol_filter_summary.csv | dump2 | F_I | 16962.0000 | 16962 | 0.0000 | 0 | 0.0000 | 0.0000 | True |
| outputs/tow_full_attack_analysis/test_attack_protocol_filter_summary.csv | dump2 | M_F | 16809.0000 | 16809 | 0.0000 | 0 | 0.0000 | 0.0000 | True |
| outputs/tow_full_attack_analysis/test_attack_protocol_filter_summary.csv | dump2 | Normal | 660777.0000 | 660777 | 470574.0000 | 470574 | 0.7122 | 0.7122 | True |
| outputs/tow_full_attack_analysis/test_attack_protocol_filter_summary.csv | dump2 | P_I | 26013.0000 | 26013 | 0.0000 | 0 | 0.0000 | 0.0000 | True |
| PROJECT_AUDIT.md §2.2 E4 / Table 1 (e4_reference.json) | dump2 | ALL | 791611.0000 | 791611 | 541624.0000 | 541624 |  | 0.6842 | True |
| PROJECT_AUDIT.md §2.2 E4 (e4_reference.json, 4 decimals) | dump2 | Normal |  | 660777 |  | 470574 | 0.7122 | 0.7122 | True |

E4 비교 결과: 16/16행 일치.

## 8. 실행 정보

`results/01_coverage/manifest.json` 참고 (입력·중간 파일 경로와 sha256).
