"""阶段 11 入口：在线抓包/持续组流 + 模型检测最小演示。

用法：
    python scripts/stage11_live_capture.py --pcap xx.pcap                 # 回放 PCAP（离线，无需权限）
    sudo python scripts/stage11_live_capture.py --iface eth0 --duration 20 # 监听网卡（需要 root/Npcap）

检测结果默认写入临时数据库（不污染 data/nids.db）；可用 --db 指定正式库。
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
from nids.realtime.live import capture_from_pcap, capture_live  # noqa: E402
from nids.service import NIDSPipeline  # noqa: E402


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="在线抓包/回放 + 实时链检测")
    parser.add_argument("--pcap", default=None, help="回放打开此 PCAP")
    parser.add_argument("--iface", default=None, help="实时监听的网卡名（与 --pcap 二选一）")
    parser.add_argument("--duration", type=float, default=10.0, help="实时监听秒数")
    parser.add_argument("--idle-timeout", type=float, default=120.0)
    parser.add_argument("--db", default=None, help="检测写入的数据库路径（默认临时库）")
    args = parser.parse_args()
    if not args.pcap and not args.iface:
        parser.error("需要 --pcap 或 --iface 之一")

    if args.pcap:
        flows, report = capture_from_pcap(args.pcap, idle_timeout=args.idle_timeout)
    else:
        flows, report = capture_live(args.iface, args.duration, idle_timeout=args.idle_timeout)
    print(f"[1/2] 采集完成：{report}")

    tmpdir = None
    if args.db:
        db_path = Path(args.db)
    else:
        tmpdir = tempfile.TemporaryDirectory()
        db_path = Path(tmpdir.name) / "live_demo.db"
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
        accepted = rejected = 0
        for i, flow in enumerate(flows):
            feats = flow["features"]
            if not all(math.isfinite(feats[c]) for c in FEATURE_SCHEMA):
                rejected += 1
                print(f"  流#{i}: 非有限特征，按契约拒绝")
                continue
            res = pipeline.detect_single(feats, meta=flow["meta"], auto_defend=True)
            accepted += 1
            print(
                f"  流#{i}: {flow['meta']['src_ip']}:{flow['meta']['src_port']}→"
                f"{flow['meta']['dst_ip']}:{flow['meta']['dst_port']} {flow['meta']['protocol']}"
                f" | xgb={res['xgb_label']}({res['xgb_confidence']:.3f})"
                f" if={res['if_anomaly_score']:.3f} risk={res['risk_level']} hit={res['hit_rule']}"
            )
        print(f"[2/2] 检测完成：接受={accepted}，拒绝（非有限特征）={rejected}")
    finally:
        conn.close()
        if tmpdir is not None:
            tmpdir.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
