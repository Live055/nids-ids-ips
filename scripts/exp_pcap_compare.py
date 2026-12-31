"""实验：主工程实时链 vs 任务06已验收的六组小 PCAP 参考结果对照。

说明：参考数值来自任务 06 文档的六组 PCAP 对照表（固定版本 CICFlowMeter 参考输出）。
本脚本用主工程 src/nids/realtime/flow.py 重新处理同场景合成 PCAP，核对关键字段；
不是完整 CICIDS2017 PCAP 逐流对照，不声称与官方 CSV 完全等价。
输出 data/processed/exp_pcap_compare_report.json
"""

from __future__ import annotations

import json
import math
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.packet import Raw  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.realtime.flow import extract_from_pcap  # noqa: E402


def tcp(src, dst, sport, dport, flags, payload=b"", ts=0.0, window=29200):
    p = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, window=window)
    if payload:
        p = p / Raw(payload)
    p.time = ts
    return p


def udp(src, dst, sport, dport, payload=b"", ts=0.0):
    p = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(payload)
    p.time = ts
    return p


def build_scenarios(tmp: Path):
    src, dst = "10.0.0.1", "10.0.0.2"
    out = {}

    p = tmp / "01_single_syn.pcap"
    wrpcap(str(p), [tcp(src, dst, 40001, 80, "S", ts=0.0)])
    out["01_single_syn"] = p

    p = tmp / "02_tcp_fin.pcap"
    wrpcap(str(p), [
        tcp(src, dst, 40002, 80, "S", ts=0.0),
        tcp(dst, src, 80, 40002, "SA", ts=0.1),
        tcp(src, dst, 40002, 80, "A", ts=0.2),
        tcp(src, dst, 40002, 80, "PA", payload=b"12345678", ts=0.3),
        tcp(dst, src, 80, 40002, "PA", payload=b"abc", ts=0.4),
        tcp(src, dst, 40002, 80, "FA", ts=0.5),
        tcp(dst, src, 80, 40002, "FA", ts=0.6),
    ])
    out["02_tcp_fin"] = p

    p = tmp / "03_rst.pcap"
    wrpcap(str(p), [
        tcp(src, dst, 40003, 80, "S", ts=0.0),
        tcp(dst, src, 80, 40003, "SA", ts=0.1),
        tcp(src, dst, 40003, 80, "A", ts=0.2),
        tcp(src, dst, 40003, 80, "R", ts=0.3),
    ])
    out["03_rst"] = p

    p = tmp / "04_udp_bidir.pcap"
    wrpcap(str(p), [
        udp(src, dst, 5000, 53, b"abc", ts=0.0),
        udp(dst, src, 53, 5000, b"abcd", ts=0.25),
        udp(src, dst, 5000, 53, b"def", ts=0.5),
        udp(dst, src, 53, 5000, b"efgh", ts=0.75),
    ])
    out["04_udp_bidir"] = p

    p = tmp / "05_retrans_reorder.pcap"
    wrpcap(str(p), [
        tcp(src, dst, 40005, 80, "PA", payload=b"12345678", ts=0.2),
        tcp(src, dst, 40005, 80, "PA", payload=b"ABCDEFGH", ts=0.1),  # 时间戳回退
        tcp(src, dst, 40005, 80, "FA", ts=0.3),
        tcp(dst, src, 80, 40005, "FA", ts=0.4),
    ])
    out["05_retrans_reorder"] = p

    p = tmp / "06_tuple_reuse.pcap"
    wrpcap(str(p), [
        tcp(src, dst, 40006, 80, "S", ts=0.0),
        tcp(dst, src, 80, 40006, "SA", ts=0.1),
        tcp(src, dst, 40006, 80, "R", ts=0.2),
        tcp(src, dst, 40006, 80, "S", ts=1.0),
        tcp(dst, src, 80, 40006, "SA", ts=1.1),
        tcp(src, dst, 40006, 80, "R", ts=1.2),
    ])
    out["06_tuple_reuse"] = p
    return out


def main() -> int:
    cfg = load_config()
    processed = resolve_path(cfg["paths"]["processed_data"])
    results = {}
    with tempfile.TemporaryDirectory() as td:
        paths = build_scenarios(Path(td))
        for name, path in paths.items():
            flows, report = extract_from_pcap(str(path))
            results[name] = {"flows": flows, "report": report}

    checks = []

    def check(scenario: str, field: str, actual, expected, note=""):
        if isinstance(actual, float) and isinstance(expected, float):
            ok = math.isclose(actual, expected, rel_tol=1e-6, abs_tol=1e-6)
        else:
            ok = actual == expected
        checks.append({"scenario": scenario, "field": field, "expected": expected,
                       "actual": actual, "pass": ok, "note": note})

    # 01 单 SYN：参考 0 行，本项目保留 1 条单包流（记录为项目差异）
    check("01_single_syn", "flows_total_project_keeps_single", results["01_single_syn"]["report"]["flows_total"], 1,
          "参考工具 EOF 输出 0 行；本项目按规则保留单包流，属于已声明差异")
    # 02 TCP+FIN
    f2 = results["02_tcp_fin"]["flows"][0]["features"]
    check("02_tcp_fin", "Total Fwd Packets", f2["Total Fwd Packets"], 4)
    check("02_tcp_fin", "Total Backward Packets", f2["Total Backward Packets"], 3)
    check("02_tcp_fin", "Total Length of Fwd Packets", f2["Total Length of Fwd Packets"], 8)
    check("02_tcp_fin", "Total Length of Bwd Packets", f2["Total Length of Bwd Packets"], 3)
    check("02_tcp_fin", "Fwd Header Length", f2["Fwd Header Length"], 80)
    check("02_tcp_fin", "Flow Duration", f2["Flow Duration"], 600000.0)
    check("02_tcp_fin", "Fwd Packet Length Std(ddof=1)", f2["Fwd Packet Length Std"], 4.0)
    check("02_tcp_fin", "Bwd Packet Length Std(ddof=1)", f2["Bwd Packet Length Std"], math.sqrt(3.0))
    # 03 RST
    f3 = results["03_rst"]["flows"][0]["features"]
    check("03_rst", "Total Fwd Packets", f3["Total Fwd Packets"], 3)
    check("03_rst", "Total Backward Packets", f3["Total Backward Packets"], 1)
    check("03_rst", "Fwd Header Length", f3["Fwd Header Length"], 60)
    check("03_rst", "Flow Duration", f3["Flow Duration"], 300000.0)
    # 04 UDP 双向
    f4 = results["04_udp_bidir"]["flows"][0]["features"]
    check("04_udp_bidir", "Total Fwd Packets", f4["Total Fwd Packets"], 2)
    check("04_udp_bidir", "Total Backward Packets", f4["Total Backward Packets"], 2)
    check("04_udp_bidir", "Total Length of Fwd Packets", f4["Total Length of Fwd Packets"], 6)
    check("04_udp_bidir", "Total Length of Bwd Packets", f4["Total Length of Bwd Packets"], 8)
    check("04_udp_bidir", "Fwd Header Length", f4["Fwd Header Length"], 16)
    check("04_udp_bidir", "Flow Duration", f4["Flow Duration"], 750000.0)
    # 05 重传乱序
    f5 = results["05_retrans_reorder"]["flows"][0]["features"]
    check("05_retrans_reorder", "Total Length of Fwd Packets", f5["Total Length of Fwd Packets"], 16)
    check("05_retrans_reorder", "timestamp_order_error_flag",
          results["05_retrans_reorder"]["flows"][0]["diagnostics"]["timestamp_order_error"], True)
    # 06 五元组复用
    flows6 = results["06_tuple_reuse"]["flows"]
    check("06_tuple_reuse", "flows_total", len(flows6), 2)
    check("06_tuple_reuse", "flow1_fwd_packets", flows6[0]["features"]["Total Fwd Packets"], 2)
    check("06_tuple_reuse", "flow1_bwd_packets", flows6[0]["features"]["Total Backward Packets"], 1)
    check("06_tuple_reuse", "flow2_fwd_packets", flows6[1]["features"]["Total Fwd Packets"], 2)
    check("06_tuple_reuse", "flow2_bwd_packets", flows6[1]["features"]["Total Backward Packets"], 1)

    report = {
        "passed": sum(1 for c in checks if c["pass"]),
        "total": len(checks),
        "all_passed": all(c["pass"] for c in checks),
        "checks": checks,
        "note": "对照对象为任务 06 已验收六组小 PCAP 参考输出；完整 CICIDS2017 PCAP 逐流一致性未验证。",
    }
    out = processed / "exp_pcap_compare_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"passed": report["passed"], "total": report["total"], "all_passed": report["all_passed"]}))
    for c in checks:
        if not c["pass"]:
            print("FAIL", c)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
