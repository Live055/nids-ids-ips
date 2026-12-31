"""阶段 5 入口：初始化 SQLite 数据库并写入默认白名单与默认融合规则。

用法（工程根目录下）：
    python scripts/stage5_init_db.py

产物：data/nids.db
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nids.config import load_config, resolve_path  # noqa: E402
from nids.db.database import connect, init_db  # noqa: E402
from nids.db.seed import seed_fusion_rules, seed_whitelist  # noqa: E402


def main() -> int:
    cfg = load_config()
    db_path = resolve_path(cfg["paths"]["db"])
    init_db(db_path)
    conn = connect(db_path)
    try:
        added_wl = seed_whitelist(conn, cfg["defense"].get("whitelist", []))
        added_rules = seed_fusion_rules(conn)
        tables = [r["name"] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()]
        counts = {
            t: conn.execute(f"SELECT COUNT(*) AS c FROM {t}").fetchone()["c"] for t in tables
        }
    finally:
        conn.close()
    print(f"数据库: {db_path}")
    print(f"表: {tables}")
    print(f"本次新增白名单: {added_wl}，本次新增融合规则: {added_rules}")
    print(f"计数: {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
