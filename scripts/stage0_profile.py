"""阶段 0 入口：对 data/raw/ 下所有 CICIDS2017 CSV 做数据画像。

用法（在工程根目录 E:\\Desktop\\job01\\000\\nids 下执行）：
    python scripts/stage0_profile.py
    python scripts/stage0_profile.py --raw data/raw --out data/processed/profile_report.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# 把 src 加入导入路径，便于直接脚本运行
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nids.config import load_config, resolve_path  # noqa: E402
from nids.data.profile import profile_directory, save_report  # noqa: E402


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="阶段 0：CICIDS2017 数据画像（只读）")
    parser.add_argument("--raw", default=cfg["paths"]["raw_data"], help="原始 CSV 目录")
    parser.add_argument(
        "--out",
        default=str(resolve_path(cfg["paths"]["processed_data"]) / "profile_report.json"),
        help="画像报告输出路径",
    )
    args = parser.parse_args()

    raw_dir = resolve_path(args.raw)
    out_path = Path(args.out)
    try:
        report = profile_directory(raw_dir, chunksize=int(cfg["data"]["profile_chunksize"]))
    except FileNotFoundError as exc:
        print(f"[错误] {exc}")
        return 1
    save_report(report, out_path)

    # 终端摘要
    print(f"扫描文件: {report['file_count']} 个，总行数: {report['total_rows']}")
    print(f"标签统计: {report['label_counts_total']}")
    if report["missing_registered_labels"]:
        print(f"未出现的登记标签: {report['missing_registered_labels']}")
    if report["unknown_labels_total"]:
        print(f"[警告] 未登记的原始标签: {report['unknown_labels_total']}")
    print(f"画像报告已写入: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
