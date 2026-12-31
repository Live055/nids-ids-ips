"""数据库初始化种子：默认白名单 + 默认融合规则（幂等，不覆盖已有数据）。"""

from __future__ import annotations

import json
import sqlite3
from typing import Iterable

from nids.contracts import CANONICAL_LABELS
from nids.db.database import utc_now
from nids.defense.whitelist import add_whitelist
from nids.fusion.rules import default_rules, validate_rules


def seed_whitelist(conn: sqlite3.Connection, values: Iterable[str]) -> int:
    added = 0
    for value in values:
        entry_type = "cidr" if "/" in value else "ip"
        try:
            add_whitelist(conn, entry_type, value, remark="默认配置初始化")
            added += 1
        except ValueError as exc:
            if "已存在" in str(exc):
                continue
            raise
    return added


def seed_fusion_rules(conn: sqlite3.Connection) -> int:
    count = conn.execute("SELECT COUNT(*) AS c FROM fusion_rule").fetchone()["c"]
    if count > 0:
        return 0
    rules = default_rules()
    errors = validate_rules(rules, CANONICAL_LABELS)
    if errors:
        raise ValueError(f"默认融合规则非法：{errors}")
    now = utc_now()
    for r in rules:
        conn.execute(
            "INSERT INTO fusion_rule "
            "(name, xgb_decision, if_decision, min_xgb_confidence, min_if_anomaly_score, "
            " attack_classes, risk_level, priority, enabled, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                r.name, r.xgb_decision, r.if_decision, r.min_xgb_confidence,
                r.min_if_anomaly_score, json.dumps(r.attack_classes, ensure_ascii=False),
                r.risk_level, r.priority, 1 if r.enabled else 0, now,
            ),
        )
    conn.commit()
    return len(rules)


def load_rules_from_db(conn: sqlite3.Connection):
    """把数据库 fusion_rule 表转成 FusionRule 列表（按 priority 排序）。"""
    from nids.fusion.rules import FusionRule

    rows = conn.execute(
        "SELECT * FROM fusion_rule ORDER BY priority, id"
    ).fetchall()
    rules = []
    for r in rows:
        rules.append(
            FusionRule(
                rule_id=int(r["id"]),
                name=r["name"],
                xgb_decision=r["xgb_decision"],
                if_decision=r["if_decision"],
                risk_level=r["risk_level"],
                priority=int(r["priority"]),
                enabled=bool(r["enabled"]),
                min_xgb_confidence=r["min_xgb_confidence"],
                min_if_anomaly_score=r["min_if_anomaly_score"],
                attack_classes=json.loads(r["attack_classes"]),
            )
        )
    return rules
