"""Generate results/01b_netfound_funnel/FUNNEL.md and manifest.json."""
import json
import platform
import subprocess
import sys

import numpy as np
import pandas as pd

import fn_common as F

O = F.OUT_DIR
STAGES = ["0 raw", "1 filter", "2 split", "3 extract", "4 tokenize/default", "4 tokenize/larger"]


def md(df, fmt="{:.4f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for v in r:
            if isinstance(v, (float, np.floating)):
                cells.append("" if pd.isna(v) else fmt.format(v))
            else:
                cells.append(str(v))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out)


def stage_pivot(fun, split, value="kept"):
    f = fun[fun.split == split]
    p = f.pivot_table(index=["dump", "cls"], columns="stage", values=value, sort=False)[STAGES].reset_index()
    p["cls"] = pd.Categorical(p["cls"], list(F.CLASSES) + ["ALL"])
    return p.sort_values(["dump", "cls"]).reset_index(drop=True)


def main():
    fun = pd.read_csv(O / "02_funnel.csv")
    checks = pd.read_csv(O / "02_mapping_checks.csv")
    rows = pd.read_csv(O / "02_tokenize_rows.csv")
    flows = pd.read_csv(O / "02_flows.csv")
    att = pd.read_csv(O / "02_attack_flows.csv")
    old = pd.read_csv(O / "02_old_run_comparison.csv")

    # final summary: test split survival ratio by stage
    t = fun[fun.split == "test"].copy()
    t["kept (ratio)"] = t.apply(lambda r: f"{r.kept:,} ({r.keep_ratio:.4%})" if r.total else "-", axis=1)
    summ = t.pivot_table(index=["dump", "cls"], columns="stage", values="kept (ratio)", aggfunc="first", sort=False)[STAGES[1:]].reset_index()
    tot = t[t.stage == "0 raw"].set_index(["dump", "cls"])["total"]
    summ.insert(2, "test packets", [f"{tot[(d, c)]:,}" for d, c in zip(summ.dump, summ.cls)])
    summ["cls"] = pd.Categorical(summ["cls"], list(F.CLASSES) + ["ALL"])
    summ = summ.sort_values(["dump", "cls"]).reset_index(drop=True)

    reasons = (rows[rows.status == "ok"].groupby(["dump", "variant"])[
        ["extracted_packets", "dropped_beyond_flow_size_limit", "dropped_beyond_burst_size_limit", "packets"]].sum().reset_index()
        .rename(columns={"packets": "kept"}))
    fl_rows = rows[rows.status != "ok"]

    first = flows.groupby(["dump", "first_split"]).size().unstack(fill_value=0).reset_index()
    test_start = flows[flows.first_split == "test"][["dump", "flow_file", "proto", "src_ip", "sport", "dst_ip", "dport", "first_t", "packets", "classes", "kept_default", "kept_larger"]]
    flow_cols = ["dump", "proto", "src_ip", "sport", "dst_ip", "dport", "first_t", "last_t", "first_split", "packets", "packets_extracted",
                 "kept_default", "kept_default_by_split", "kept_larger", "kept_larger_by_split", "classes"]
    att_sum = (att.groupby(["dump", "attack", "flow_type"]).agg(flows=("flow_file", "size"), attack_packets=("attack_packets", "sum"),
                                                                 attack_kept_default=("attack_kept_default", "sum"),
                                                                 attack_kept_larger=("attack_kept_larger", "sum")).reset_index())

    old_compared = "match" in old.columns
    larger_ok = old_compared and old[(old.variant == "larger") & old.item.str.startswith("arrow")].match.all()
    if not old_compared:
        larger_check = "비교 생략 (skipped: legacy outputs not distributed)"
    elif larger_ok:
        larger_check = "재현됨 (기존 arrow와 행 단위로 동일)"
    else:
        larger_check = "재현되지 않음"
    lines = [
        "# FUNNEL — netFound 원본 전처리 단계별 패킷 생존 (1b단계)",
        "",
        "이 파일은 `repro/01b_netfound_funnel/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.",
        "",
        "- **범위: netFound 원본 전처리 ①`1_filter` → ②`2_pcap_splitting.sh`(PcapSplitter `-m connection`) → ③`3_extract_fields.sh` → ④`Tokenize.py`.** "
        "모델 입력 단계(학습·추론)는 포함하지 않음. 사용자 추가 파일 `Tokenize_subflow*.py`는 제외.",
        "- 입력: 1단계 산출물 `data/derived/01_coverage/<dump>_netfound_1_filter.pcap`(sha256을 1단계 manifest와 대조).",
        "- 분할: `repro/00_dataset/splits.assign_split`. 모든 패킷은 원본 `packet_idx`로 단계마다 매핑됨(5절).",
        "- ④ 설정",
        "  - `default`: `Tokenize.py` 기본값(`flow_size_limit=12`, `burst_size_limit=6`, `burst_split_border=1e7` ns = 10 ms), `configs/DefaultConfigNoTCPOptions.json`. `scripts/preprocess_data.py`와 같은 호출.",
        f"  - `larger`: `flow_size_limit=64`, `burst_size_limit=8` — **기존 출력(`data/tow_test_larger`)으로부터 추정한 설정, 실행 명령 기록 없음.** "
        f"검증: dump1에서 31행/2,254패킷이 {larger_check}. `burst_split_border`는 기본값으로 둠(출력으로 구분 불가).",
        "- ④는 행↔flow 대응을 위해 `--label RESERVED_FILENAME`(원본 지원 옵션, `Tokenize.py:499`)을 붙여 실행했고, 옵션 없는 실행과 `labels` 외 모든 열이 같음을 확인함(5절).",
        "",
        "## 1. 최종 요약: test split 클래스별 패킷 중 각 단계까지 남은 수(비율)",
        "",
        md(summ),
        "",
        "## 2. 단계별 남은 패킷 수",
        "",
    ]
    for s in F.SPLITS + ("all",):
        lines += [f"### split = {s}", "", md(stage_pivot(fun, s), "{:,.0f}"), ""]
    lines += [
        "## 3. 단계별로 패킷이 버려지거나 잘리는 조건 (원본 코드)",
        "",
        "| 단계 | 위치 | 조건 |",
        "|---|---|---|",
        "| ① | `1_filter.cpp:67-84` | IPv4/IPv6 + TCP/UDP/ICMPv4가 아니면 버림 (1단계 참고) |",
        "| ② | `2_pcap_splitting.sh`, PcapSplitter `-m connection` | 5-tuple 연결(양방향)별 파일. `-p` 없음 = 파일 수 제한 없음. 버리는 조건 없음 |",
        "| ③ | `3_field_extraction.cpp:76-119, 346-349, 351-360` | 네트워크 계층이 IPv4/IPv6가 아니거나 파일 안에서 IP protocol이 바뀌면 그 파일 처리를 중단(`return 1`, 반환값은 무시). payload는 앞 12바이트만 기록, IPv6 주소는 앞 32비트만 기록 |",
        "| ④ | `Tokenize.py:74-79, 142-269, 272-292, 327-354, 131-132` | 방향별(첫 패킷 SrcIP 또는 internalIPs 기준)로 나눈 뒤 10 ms 초과 간격에서 burst 분리 → **앞 `flow_size_limit`개 burst, burst마다 앞 `burst_size_limit`개 패킷만 유지**. IP가 3개 이상인 flow·빈 파일·예외가 난 파일은 행 전체를 버림. `MAX_CLASS_SIZE`는 선언만 되고 쓰이지 않음 |",
        "| (모델) | `src/modules/netFoundConfigBase.py:25-26` | `max_bursts=12`, burst당 6패킷 = ④ default와 같은 크기 |",
        "",
        "③→④에서 버려진 패킷의 사유(재현으로 계산)",
        "",
        md(reasons, "{:,.0f}"),
        "",
        "④에서 행이 만들어지지 않은 flow: " + ("없음" if fl_rows.empty else md(fl_rows)),
        "",
        "## 4. flow별 표",
        "",
        "5-tuple은 PcapSplitter 파일 이름에서 읽음. 시각은 pcap 첫 패킷 기준 초. `kept_*`는 ④에서 남은 패킷 수, `*_by_split`은 남은 패킷의 split 분포.",
        "",
        md(flows[flow_cols], "{:.3f}"),
        "",
        "### 각 flow의 첫 패킷이 있는 split",
        "",
        md(first),
        "",
        "test 구간에서 새로 시작하는 flow",
        "",
        md(test_start, "{:.3f}") if len(test_start) else "(없음)",
        "",
        "### C_D·C_R 패킷이 들어 있는 flow",
        "",
        md(att_sum),
        "",
        "flow별 상세",
        "",
        md(att, "{:.3f}"),
        "",
        "## 5. 매핑·재현 검증",
        "",
        "- ② flow pcap: (timestamp ns, blake2b-128(바이트)) → packet_idx. ① 패킷이 정확히 한 flow 파일에 들어 있는지.",
        "- ③ 추출 레코드: timestamp ns → packet_idx(① 패킷 안에서 timestamp 유일). IP·포트·UDP 길이가 원본과 같은지(IPv6는 원본 바이트와 비교).",
        "- ④ arrow 행: `labels`의 파일 경로로 flow를 찾고, 원본 `Tokenize.get_bursts_from_flow_file()`·`tokenize_file()` 호출 결과에 같은 제한을 적용해 남은 패킷을 구함. "
        "행마다 burst 수·burst별 패킷 수·바이트·방향·IAT·flow_duration이 arrow와 모두 같아야 통과.",
        "",
        md(checks),
        "",
        "### 예전 실행 결과와 비교 (읽기만 함)",
        "",
        md(old),
        "",
        "## 6. 실행 정보",
        "",
        "`results/01b_netfound_funnel/manifest.json` 참고 (입력·중간 파일 경로와 sha256, 실행 명령).",
    ]
    (O / "FUNNEL.md").write_text("\n".join(lines) + "\n")

    inter = {}
    for dump in F.DUMPS:
        for p in sorted(F.d(dump).rglob("*")):
            if p.is_file() and p.suffix in (".pcap", ".arrow") or (p.is_file() and p.parent.parent.name == "extracted"):
                inter[str(p.relative_to(F.PROJECT_ROOT))] = dict(bytes=p.stat().st_size, sha256=F.C.sha256(p))
    step1 = json.loads((F.PROJECT_ROOT / "results/01_coverage/manifest.json").read_text())
    git = subprocess.run(["git", "-C", str(F.PROJECT_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    F.write_json(O / "manifest.json", dict(
        generated_at=pd.Timestamp.now().isoformat(timespec="seconds"),
        scope="netFound original preprocessing stages 1-4 (filter, split, extract, tokenize)",
        project_git_head_at_run=git,
        inputs={k: v for k, v in step1["intermediate_files"].items() if k.endswith(".pcap") or k.endswith(".npy")},
        split_function=dict(path="repro/00_dataset/splits.py", sha256=F.C.sha256(F.PROJECT_ROOT / "repro/00_dataset/splits.py")),
        scripts={(str(p.relative_to(F.PROJECT_ROOT)) if p.is_relative_to(F.PROJECT_ROOT) else str(p)): F.C.sha256(p) for p in [
            F.PRE / "2_pcap_splitting.sh", F.PRE / "3_extract_fields.sh", F.PRE / "3_field_extraction", F.PRE / "Tokenize.py", F.CONF,
            F.PRE / "packets_processing_src/3_field_extraction/3_field_extraction.cpp", F.PCAPPP_BIN / "PcapSplitter"]},
        variants=F.VARIANTS,
        variant_note={"larger": "inferred from existing output data/tow_test_larger; no execution command recorded"},
        intermediate_files_count=len(inter), intermediate_files=inter,
        python=sys.version.split()[0], platform=platform.platform()))
    print("[done]", O / "FUNNEL.md")


if __name__ == "__main__":
    main()
