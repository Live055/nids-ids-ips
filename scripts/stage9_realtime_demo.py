"""阶段 9 入口：Scapy 实时链最小演示（PCAP → 双向组流 → 24 特征 → 检测流水线）。

用法（工程根目录下）：
    python scripts/stage9_realtime_demo.py                 # 用内置合成演示 PCAP（明确标注非真实流量）
    python scripts/stage9_realtime_demo.py --pcap xxx.pcap # 用自己抓的 PCAP

说明：
- 特征提取严格按任务 06 冻结规则（载荷长度、L4 头长、ddof=1、零时长保留 nan 等）；
- 提取层不得自行填 0 或 epsilon；含非有限值的流（如零时长流）按契约拒绝进入模型，
  单独记为 conversion_error，不构造“近似特征”继续预测；
- 完整 CICIDS2017 PCAP 逐流一致性尚未验证，本演示不声称与官方 CSV 完全等价。
"""

from __future__ import annotations

import argparse
import math
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nids.config import load_config, resolve_path  # noqa: E402
from nids.contracts import FEATURE_SCHEMA  # noqa: E402
from nids.db.database import connect, init_db  # noqa: E402
from nids.db.seed import seed_fusion_rules, seed_whitelist  # noqa: E402
from nids.models.iforest import load_bundle as load_if_bundle  # noqa: E402
from nids.models.xgb import load_bundle as load_xgb_bundle  # noqa: E402
from nids.realtime.flow import extract_from_pcap  # noqa: E402
from nids.service import NIDSPipeline  # noqa: E402


def make_demo_pcap(path: Path) -> None:
    """生成合成演示 PCAP：1 个正常形态 HTTP 流 + 1 个扫描形态单 SYN 流（非真实流量）。"""
    from scapy.layers.inet import IP, TCP
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    pkts = []
    # 正常形态：TCP 握手 + 请求响应 + 挥手（时间戳 0~0.6s，window 29200）
    def tcp(src, dst, sport, dport, flags, payload=b"", ts=0.0):
        pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, window=29200)
        if payload:
            pkt = pkt / Raw(payload)
        pkt.time = ts
        return pkt

    pkts += [
        tcp("198.51.100.10", "203.0.113.10", 42000, 80, "S", ts=1.000),
        tcp("203.0.113.10", "198.51.100.10", 80, 42000, "SA", ts=1.010),
        tcp("198.51.100.10", "203.0.113.10", 42000, 80, "A", ts=1.020),
        tcp("198.51.100.10", "203.0.113.10", 42000, 80, "PA", payload=b"GET / HTTP/1.1\r\nHost: demo\r\n\r\n", ts=1.030),
        tcp("203.0.113.10", "198.51.100.10", 80, 42000, "PA", payload=b"HTTP/1.1 200 OK\r\n\r\nhello", ts=1.040),
        tcp("198.51.100.10", "203.0.113.10", 42000, 80, "FA", ts=1.050),
        tcp("203.0.113.10", "198.51.100.10", 80, 42000, "FA", ts=1.060),
    ]
    # 扫描形态：单 SYN（零时长、单包）
    pkts.append(tcp("198.51.100.20", "203.0.113.10", 45000, 22, "S", ts=2.000))
    wrpcap(str(path), pkts)


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="阶段 9：Scapy 实时链最小演示")
    parser.add_argument("--pcap", default=None, help="离线 PCAP 路径；不传则用内置合成演示 PCAP")
    parser.add_argument("--idle-timeout", type=float, default=120.0)
    args = parser.parse_args()

    tmpdir = None
    if args.pcap:
        pcap_path = Path(args.pcap)
    else:
        tmpdir = tempfile.TemporaryDirectory()
        pcap_path = Path(tmpdir.name) / "demo_synthetic.pcap"
        make_demo_pcap(pcap_path)
        print(f"[信息] 未指定 --pcap，使用内置合成演示 PCAP（非真实流量）：{pcap_path}")

    print("[1/3] Scapy 读取 PCAP → 双向组流 → 24 特征提取 ...", flush=True)
    flows, report = extract_from_pcap(str(pcap_path), idle_timeout=args.idle_timeout)
    print(f"      包总数={report['packets_total']} 跳过={report['packets_skipped']} 流数={report['flows_total']}")
    print(f"      保留单包流={report['single_packet_flows_kept']}")

    print("[2/3] 特征转换校验 + 双模型检测（模拟模式）...", flush=True)
    with tempfile.TemporaryDirectory() as db_tmp:
        db_path = Path(db_tmp) / "realtime_demo.db"
        init_db(db_path)
        conn = connect(db_path)
        try:
            seed_whitelist(conn, cfg["defense"].get("whitelist", []))
            seed_fusion_rules(conn)
            models = resolve_path(cfg["paths"]["models"])
            pipeline = NIDSPipeline(
                conn, load_xgb_bundle(models / "xgb_bundle.joblib"),
                load_if_bundle(models / "if_bundle.joblib"),
                defense_config=cfg["defense"], mode="simulated",
            )
            accepted, rejected = 0, 0
            for i, flow in enumerate(flows):
                feats = flow["features"]
                if not all(math.isfinite(feats[c]) for c in FEATURE_SCHEMA):
                    rejected += 1
                    print(f"      流#{i}: 含非有限特征（零时长等），按契约拒绝，不构造近似特征继续预测")
                    continue
                res = pipeline.detect_single(feats, meta=flow["meta"], auto_defend=True)
                accepted += 1
                print(
                    f"      流#{i}: {flow['meta']['src_ip']}:{flow['meta']['src_port']}→{flow['meta']['dst_ip']}:{flow['meta']['dst_port']}"
                    f" {flow['meta']['protocol']} | xgb={res['xgb_label']}({res['xgb_confidence']:.3f})"
                    f" if_anom={res['if_anomaly_score']:.3f} risk={res['risk_level']} hit={res['hit_rule']}"
                )
            print(f"      接受={accepted} 拒绝（非有限特征）={rejected}")
        finally:
            conn.close()

    print("[3/3] 完成。注意：最小演示，结果不代表 CICIDS2017 官方口径复现。")
    if tmpdir is not None:
        tmpdir.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
