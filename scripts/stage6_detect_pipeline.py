"""阶段 6 入口：端到端检测演示（测试集抽样 → 融合 → 写库 → 高风险自动封禁）。

用法（工程根目录下）：
    python scripts/stage6_detect_pipeline.py --limit 2000 --db data/nids_demo.db --demo-ips

说明：
- 从阶段 1 的测试集切分里取前 N 行真实流量做批量检测；
- CSV 本身不含 IP，加 --demo-ips 时给每行分配 RFC 5737 文档专用段 198.51.100.x 的
  演示源 IP，仅用于演示“检测→自动封禁”闭环，不是真实流量 IP；
- 不加 --demo-ips 时 src_ip 为空，高风险记录不会触发封禁（返回 missing_src_ip）。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.contracts import FEATURE_SCHEMA  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.db.database import connect, init_db  # noqa: E402
from nids.db.seed import seed_fusion_rules, seed_whitelist  # noqa: E402
from nids.models.iforest import load_bundle as load_if_bundle  # noqa: E402
from nids.models.xgb import load_bundle as load_xgb_bundle  # noqa: E402
from nids.service import NIDSPipeline  # noqa: E402


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="阶段 6：端到端检测 + 自动封禁演示")
    parser.add_argument("--raw", default=cfg["paths"]["raw_data"])
    parser.add_argument("--db", default=str(resolve_path(cfg["paths"]["data_demo_db"]))
                        if "data_demo_db" in cfg["paths"] else str(ROOT / "data" / "nids_demo.db"))
    parser.add_argument("--limit", type=int, default=2000)
    parser.add_argument("--demo-ips", action="store_true", help="给每行分配 198.51.100.x 演示 IP")
    args = parser.parse_args()

    db_path = Path(args.db)
    init_db(db_path)
    conn = connect(db_path)
    try:
        seed_whitelist(conn, cfg["defense"].get("whitelist", []))
        seed_fusion_rules(conn)
        models = resolve_path(cfg["paths"]["models"])
        xgb_bundle = load_xgb_bundle(models / "xgb_bundle.joblib")
        if_bundle = load_if_bundle(models / "if_bundle.joblib")
        pipeline = NIDSPipeline(conn, xgb_bundle, if_bundle, defense_config=cfg["defense"], mode="simulated")

        print("[1/3] 读取测试集抽样 ...", flush=True)
        raw_df, _ = load_raw_dataset(resolve_path(args.raw))
        df = labels_and_ids(raw_df)
        del raw_df
        splits = np.load(resolve_path(cfg["paths"]["processed_data"]) / "split_indices.npz")
        test_df = df.iloc[splits["test"]].head(args.limit)
        features = test_df[FEATURE_SCHEMA].reset_index(drop=True)

        meta_df = None
        if args.demo_ips:
            n = len(features)
            meta_df = pd.DataFrame({
                "src_ip": [f"198.51.100.{(i % 200) + 1}" for i in range(n)],
                "dst_ip": ["203.0.113.10"] * n,
                "src_port": [None] * n,
                "dst_port": pd.to_numeric(
                    features["Destination Port"], errors="coerce"
                ).round().astype("Int64").astype(object).where(lambda s: s.notna(), None),
                "protocol": [None] * n,
            })
            # 原始数据没有 protocol，这里不伪造协议字段

        print(f"[2/3] 批量检测 {len(features)} 行（真实测试集流量）...", flush=True)
        summary = pipeline.detect_batch(features, meta_df=meta_df, auto_defend=True)
        print(f"      batch_id={summary['batch_id']} status={summary['batch_status']}")
        print(f"      风险分布: {summary['risk_counts']}")
        if args.demo_ips:
            print(f"      自动防御动作: {summary['defense_action_counts']}")
        else:
            print("      （未启用 --demo-ips，src_ip 为空，高风险不会触发封禁）")

        print("[3/3] 数据库落库核对 ...", flush=True)
        counts = {
            "detection": conn.execute("SELECT COUNT(*) AS c FROM detection").fetchone()["c"],
            "defense_rule_active": conn.execute(
                "SELECT COUNT(*) AS c FROM defense_rule WHERE status='active'"
            ).fetchone()["c"],
            "audit_add_rule": conn.execute(
                "SELECT COUNT(*) AS c FROM audit_log WHERE action='add_rule' AND result='success'"
            ).fetchone()["c"],
        }
        print(f"      计数: {counts}")
    finally:
        conn.close()
    print("完成。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
