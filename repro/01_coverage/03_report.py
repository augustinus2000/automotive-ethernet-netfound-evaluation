"""Generate results/01_coverage/COVERAGE.md and manifest.json from the CSVs of 01/02."""
import json
import platform
import subprocess
import sys

import numpy as np
import pandas as pd

import cov_common as K

O = K.OUT_DIR


def md(df, fmt="{:.4f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(fmt.format(v) if isinstance(v, (float, np.floating)) and not pd.isna(v)
                                      else ("" if (isinstance(v, float) and pd.isna(v)) else str(v)) for v in r) + " |")
    return "\n".join(out)


def ratio_pivot(cov, split):
    c = cov[cov.split == split]
    p = c.pivot_table(index=["method", "dump"], columns="cls", values="keep_ratio", sort=False)
    p = p[[x for x in K.CLASSES + ("ALL",) if x in p.columns]].reset_index()
    p["method"] = pd.Categorical(p["method"], K.METHODS)
    return p.sort_values(["method", "dump"]).reset_index(drop=True)


def count_pivot(cov, split):
    c = cov[cov.split == split].copy()
    c["kept/total"] = c.apply(lambda r: f"{r.kept:,}/{r.total:,}", axis=1)
    p = c.pivot_table(index=["method", "dump"], columns="cls", values="kept/total", aggfunc="first", sort=False)
    p = p[[x for x in K.CLASSES + ("ALL",) if x in p.columns]].reset_index()
    p["method"] = pd.Categorical(p["method"], K.METHODS)
    return p.sort_values(["method", "dump"]).reset_index(drop=True)


def main():
    cov = pd.read_csv(O / "02_coverage.csv")
    cross = pd.read_csv(O / "02_netfound_rule_crosscheck.csv")
    pc = pd.read_csv(O / "02_protocol_counts.csv")
    lost = pd.read_csv(O / "02_dropped_by_protocol_group.csv")
    diff = pd.read_csv(O / "02_netfound_vs_header_protocol.csv")
    e4 = pd.read_csv(O / "02_e4_comparison.csv")
    mapping = json.loads((O / "01_netfound_mapping.json").read_text())

    # summary: which attack types survive in test
    t = cov[(cov.split == "test")]
    summ = []
    for (m, d), g in t.groupby(["method", "dump"], sort=False):
        a = g[g.cls.isin(K.CLASSES[1:])]
        summ.append(dict(method=m, dump=d,
                         attack_types_present=", ".join(a[a.kept > 0].cls) or "-",
                         attack_types_lost=", ".join(a[a.kept == 0].cls) or "-",
                         normal_keep=float(g[g.cls == "Normal"].keep_ratio.iloc[0]),
                         attack_keep=float(a.kept.sum() / a.total.sum()),
                         all_keep=float(g[g.cls == "ALL"].keep_ratio.iloc[0])))
    summ = pd.DataFrame(summ)
    summ["method"] = pd.Categorical(summ["method"], K.METHODS)
    summ = summ.sort_values(["method", "dump"]).reset_index(drop=True)

    lost_all = (lost[lost.scope == "all"].pivot_table(index=["method", "dump", "protocol_group"], columns="attack_type",
                                                      values="dropped", aggfunc="sum", fill_value=0).reset_index())
    lost_test = (lost[lost.scope == "test"].pivot_table(index=["method", "dump", "protocol_group"], columns="attack_type",
                                                        values="dropped", aggfunc="sum", fill_value=0).reset_index())
    for x in (lost_all, lost_test):
        x["method"] = pd.Categorical(x["method"], K.METHODS)
        x.sort_values(["method", "dump", "protocol_group"], inplace=True)
    diff_g = (diff.assign(in_test=np.where(diff.split == "test", diff.packets, 0))
              .groupby(["dump", "kept_by", "protocol_group", "ip_proto", "dport", "wirelen", "attack_type"])
              .agg(packets=("packets", "sum"), packets_in_test=("in_test", "sum")).reset_index())

    # DHCP/mDNS etc.: kept by both netfound_filter and header_protocol, dropped by aero_length
    lines = [
        "# COVERAGE — 전처리 방식별 공격 커버리지 (1단계)",
        "",
        "이 파일은 `repro/01_coverage/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.",
        "",
        "- **범위: netFound 1단계 필터(`pre_process_src/1_filter`)까지.** 이후 단계(`2_pcap_splitting`, `3_field_extraction`, `Tokenize`)는 1b단계에서 다룬다.",
        "- 분할: `repro/00_dataset/splits.assign_split` (시간 기준 첫 패킷, Table II 구간, test 끝 = 마지막 패킷 − 5s). 모든 패킷에 split이 붙고, 방식은 패킷 단위 표시 열로만 적용.",
        "- 방식: `none`(필터 없음) / `aero_length`(`keep_length`: wire length ∈ {60,68,82,90,434}, sallysooo/AERO original 규칙) / "
        "`header_protocol`(`keep_protocol`: VLAN/AVTP, gPTP, IPv4/UDP, IPv4/other) / `netfound_filter`(원본 pcap에 netFound `1_filter`를 실제 실행한 결과를 packet_idx로 매핑).",
        "- 비율 = 남은 패킷 / 원래 패킷. dump1 = train pcap, dump2 = test pcap. 클래스 열의 `ALL`은 전체 패킷.",
        "",
        "## 1. 요약 (test split)",
        "",
        md(summ),
        "",
        "## 2. test split 패킷 수 (남은/원래)",
        "",
        md(count_pivot(cov, "test")),
        "",
        "## 3. split별 남는 비율",
        "",
    ]
    for split in ("train", "val", "test", "excluded", "all"):
        lines += [f"### split = {split}", "", md(ratio_pivot(cov, split)), ""]
    lines += [
        "## 4. 사라지는 패킷의 프로토콜 그룹",
        "",
        "### 전체 (모든 split)",
        "",
        md(lost_all, "{:.0f}"),
        "",
        "### test split",
        "",
        md(lost_test, "{:.0f}"),
        "",
        "## 5. netFound 1_filter 실행·매핑·교차 확인",
        "",
        f"- 실행: `{mapping['filter_binary']['path']} <원본 pcap> <출력 pcap>` (`1_filter.sh`와 같은 인자, 시간 이동 없음). "
        f"binary sha256 `{mapping['filter_binary']['sha256'][:16]}…`, 소스 `{mapping['filter_source']['path']}`.",
        f"- 매핑 키: {mapping['mapping_key']}. 입력에서 키가 유일함, 출력 각 레코드가 입력 레코드 하나에만 대응, 입력 순서 유지, 바이트 동일을 확인하고 하나라도 어긋나면 중단.",
        "",
        md(pd.DataFrame(mapping["results"]).drop(columns=["filter_stderr"])),
        "",
        "소스 조건(`1_filter.cpp:67-84`)을 메타데이터에 적용한 결과와 실제 실행 결과의 패킷 단위 비교. "
        "규칙: VLAN 안쪽까지 본 IPv4(비단편) 또는 IPv6이고, IP protocol이 TCP(6)/UDP(17)/ICMP(1) (IPv6는 next header 6/17; pcpp::ICMP는 ICMPv4).",
        "",
        md(cross),
        "",
        "dump별 IP 관련 패킷 수 (fragment, ICMP, IPv6, TCP 포함)",
        "",
        md(pc),
        "",
        "## 6. netfound_filter와 header_protocol이 다르게 남기는 패킷",
        "",
        "`netfound_filter_only` = netFound 필터만 남김, `header_protocol_only` = 헤더 파싱 필터만 남김. 포트 -1은 UDP가 아님.",
        "",
        md(diff_g, "{:.0f}"),
        "",
        "참고: IPv4/UDP 패킷(DHCP 67, mDNS 5353 포함)은 두 방식 모두 남기므로 이 표에 나오지 않는다. 이들이 갈리는 것은 `aero_length`와의 비교(4절, 0단계 `06_filter_set_difference.csv`).",
        "",
        "## 7. PROJECT_AUDIT.md E4와 비교",
        "",
        "E4 클래스별 값은 `outputs/tow_full_attack_analysis/*_attack_protocol_filter_summary.csv`(예전 결과, 읽기만 함), 전체 값은 `PROJECT_AUDIT.md` §2.2·§4.1 인용값. 정수가 같으면 match.",
        "",
        md(e4),
        "",
        (f"E4 비교 결과: {int(e4.match.sum())}/{len(e4)}행 일치." if "match" in e4.columns else "E4 비교: skipped (legacy results not distributed)."),
        "",
        "## 8. 실행 정보",
        "",
        "`results/01_coverage/manifest.json` 참고 (입력·중간 파일 경로와 sha256).",
    ]
    (O / "COVERAGE.md").write_text("\n".join(lines) + "\n")

    files = {}
    for dump in K.DUMPS:
        for k in ("pcap", "labels"):
            p = K.C.RAW_DIR / K.C.REF["dump_files"][dump][k]
            files[str(p)] = dict(bytes=p.stat().st_size, sha256=K.sha256(p))
    git = subprocess.run(["git", "-C", str(K.PROJECT_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    K.write_json(O / "manifest.json", dict(
        generated_at=pd.Timestamp.now().isoformat(timespec="seconds"),
        scope="netFound stage 1 filter (1_filter) only",
        project_git_head_at_run=git,
        inputs=files,
        split_function=dict(path="repro/00_dataset/splits.py", sha256=K.sha256(K.PROJECT_ROOT / "repro/00_dataset/splits.py")),
        netfound_filter=dict(binary=mapping["filter_binary"], source=mapping["filter_source"], wrapper=mapping["filter_wrapper"],
                             pcapplusplus_version="24.09 (/usr/local/pcapplusplus, statically linked)"),
        intermediate_files=mapping["intermediate_files"],
        python=sys.version.split()[0], numpy=np.__version__, pandas=pd.__version__, platform=platform.platform()))
    print("[done]", O / "COVERAGE.md")


if __name__ == "__main__":
    main()
