"""阶段 5 测试：DB 初始化 / 白名单 / 模拟防御全流程 / 回滚 / nftables 命令安全。"""

import sqlite3

import pytest

from nids.db.database import connect, init_db
from nids.defense.backends import NftablesBackend, SimulatedBackend
from nids.defense.engine import DefenseService
from nids.defense.whitelist import (
    add_whitelist,
    delete_whitelist,
    is_whitelisted,
    list_whitelist,
    update_whitelist,
)


@pytest.fixture()
def env(tmp_path):
    db_path = tmp_path / "test.db"
    init_db(db_path)
    conn = connect(db_path)
    cfg = {
        "mode": "simulated",
        "ban_seconds": 600,
        "max_ban_seconds": 3600,
        "auto_ban_risk_levels": ["high"],
    }
    backend = SimulatedBackend()
    svc = DefenseService(conn, backend, cfg)
    yield conn, backend, svc
    conn.close()


def _insert_detection(conn, risk="high", src_ip="1.2.3.4"):
    cur = conn.execute(
        "INSERT INTO detection (detect_time, xgb_label, xgb_confidence, if_raw_score, "
        "if_anomaly_score, if_is_anomaly, risk_level, hit_rule, run_mode, src_ip) "
        "VALUES ('2026-12-31T00:00:00Z', 'DoS Hulk', 0.95, 0.1, 0.99, 1, ?, '[3]', 'simulated', ?)",
        (risk, src_ip),
    )
    conn.commit()
    return int(cur.lastrowid)


def test_whitelist_ip_cidr_crud(env):
    conn, _, svc = env
    item = add_whitelist(conn, "ip", "10.0.0.5", remark="admin")
    add_whitelist(conn, "cidr", "192.168.1.0/24")
    assert is_whitelisted(conn, "10.0.0.5") is True
    assert is_whitelisted(conn, "192.168.1.99") is True
    assert is_whitelisted(conn, "8.8.8.8") is False
    with pytest.raises(ValueError):
        add_whitelist(conn, "domain", "example.com")
    with pytest.raises(ValueError):
        add_whitelist(conn, "ip", "not-an-ip")
    with pytest.raises(ValueError):
        add_whitelist(conn, "ip", "10.0.0.5")

    upd = update_whitelist(conn, item["item_id"], enabled=False)
    assert upd["enabled"] is False
    assert is_whitelisted(conn, "10.0.0.5") is False
    assert len(list_whitelist(conn)) == 2
    assert delete_whitelist(conn, item["item_id"]) is True
    assert delete_whitelist(conn, 99999) is False


def test_auto_ban_flow_duplicate_whitelist_resolve(env):
    conn, backend, svc = env
    det_id = _insert_detection(conn)
    res = svc.handle_detection(det_id, "high", "1.2.3.4", now="2026-12-31T00:00:00Z")
    assert res["action"] == "banned"
    assert res["absolute_expire_at"] == "2026-12-31T00:10:00Z"
    assert backend.is_banned("1.2.3.4")
    # 重复 active 封禁被拒
    dup = svc.handle_detection(det_id, "high", "1.2.3.4", now="2026-12-31T00:00:05Z")
    assert dup["action"] == "skipped" and dup["reason"] == "duplicate_active"
    # 中风险不触发自动封禁
    med = svc.handle_detection(det_id, "medium", "1.2.3.5")
    assert med["action"] == "none"
    assert not backend.is_banned("1.2.3.5")
    # 白名单豁免
    add_whitelist(conn, "ip", "10.1.1.1")
    wl = svc.handle_detection(det_id, "high", "10.1.1.1")
    assert wl["action"] == "skipped" and wl["reason"] == "whitelisted"
    assert not backend.is_banned("10.1.1.1")

    audits = conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    assert len(audits) == 1
    assert audits[0]["action"] == "add_rule" and audits[0]["result"] == "success"
    assert audits[0]["operator"] == "auto" and audits[0]["defense_rule_id"] == res["ban_id"]

    # 手动解封后允许再次封禁
    out = svc.unban(res["ban_id"], reason="误封", now="2026-12-31T00:02:00Z")
    assert out["status"] == "released"
    assert not backend.is_banned("1.2.3.4")
    again = svc.handle_detection(det_id, "high", "1.2.3.4", now="2026-12-31T00:03:00Z")
    assert again["action"] == "banned"


def test_max_duration_and_invalid_ip(env):
    conn, backend, svc = env
    with pytest.raises(ValueError, match="超过最大允许时长"):
        svc.ban("1.2.3.4", "high", "too long", "manual", 7200)
    with pytest.raises(ValueError, match="非法 IPv4"):
        svc.ban("1.2.3.4; rm -rf /", "high", "inject", "manual", 60)
    with pytest.raises(ValueError, match="自动封禁必须设置有限时长"):
        svc.ban("1.2.3.4", "high", "perm", "auto", None)
    # 手动永久封禁允许（duration=None），absolute_expire_at 为空
    res = svc.ban("5.6.7.8", "medium", "manual permanent", "manual", None)
    assert res["action"] == "banned" and res["absolute_expire_at"] is None


def test_release_expired_records_actual_time(env):
    conn, backend, svc = env
    res = svc.ban("2.2.2.2", "high", "expire test", "manual", 60, now="2026-12-31T00:00:00Z")
    assert backend.is_banned("2.2.2.2")
    # 未到期不动
    assert svc.release_expired(now="2026-12-31T00:00:30Z") == []
    # 到期自动解封，released_at 写实际处理时间
    out = svc.release_expired(now="2026-12-31T00:05:00Z")
    assert len(out) == 1 and out[0]["ban_id"] == res["ban_id"]
    row = conn.execute("SELECT * FROM defense_rule WHERE id = ?", (res["ban_id"],)).fetchone()
    assert row["status"] == "released"
    assert row["released_at"] == "2026-12-31T00:05:00Z"
    assert row["absolute_expire_at"] == "2026-12-31T00:01:00Z"
    assert not backend.is_banned("2.2.2.2")
    audit = conn.execute("SELECT * FROM audit_log WHERE action='unban'").fetchone()
    assert audit["operator"] == "auto" and audit["result"] == "success"


def test_rollback_dry_run_and_per_item_audit(env):
    conn, backend, svc = env
    a = svc.ban("3.3.3.1", "high", "r1", "manual", 600, now="2026-12-31T01:00:00Z")
    b = svc.ban("3.3.3.2", "high", "r2", "manual", 600, now="2026-12-31T01:05:00Z")
    c = svc.ban("3.3.3.3", "high", "r3", "manual", 600, now="2026-12-31T02:00:00Z")

    dry = svc.rollback("2026-12-31T00:55:00Z", "2026-12-31T01:10:00Z", "撤销误封", dry_run=True)
    assert dry["dry_run"] is True and dry["reverted_count"] == 2
    assert dry["reverted_ban_ids"] == [a["ban_id"], b["ban_id"]]
    assert backend.is_banned("3.3.3.1") and backend.is_banned("3.3.3.2")

    out = svc.rollback(
        "2026-12-31T00:55:00Z", "2026-12-31T01:10:00Z", "撤销误封",
        dry_run=False, now="2026-12-31T03:00:00Z",
    )
    assert out["reverted_count"] == 2 and out["dry_run"] is False
    assert not backend.is_banned("3.3.3.1") and not backend.is_banned("3.3.3.2")
    assert backend.is_banned("3.3.3.3")
    row_c = conn.execute("SELECT status FROM defense_rule WHERE id = ?", (c["ban_id"],)).fetchone()
    assert row_c["status"] == "active"
    rb = conn.execute("SELECT * FROM audit_log WHERE action='rollback'").fetchall()
    assert len(rb) == 2 and all(r["result"] == "success" for r in rb)
    released = conn.execute(
        "SELECT COUNT(*) AS n FROM defense_rule WHERE status='released' AND released_at='2026-12-31T03:00:00Z'"
    ).fetchone()["n"]
    assert released == 2


def test_simulated_mode_cannot_use_real_backend_and_vice_versa(env):
    conn, _, _ = env
    with pytest.raises(ValueError):
        DefenseService(conn, NftablesBackend(allow_exec=False), {"mode": "simulated"})
    with pytest.raises(ValueError):
        DefenseService(conn, SimulatedBackend(), {"mode": "real"})


def test_nftables_command_builder_is_injection_safe():
    cmd = NftablesBackend.build_add_command("1.2.3.4", 3600)
    assert cmd[:7] == ["nft", "add", "element", "inet", "blocklist", "blocked_ips", "{"]
    assert "1.2.3.4" in cmd and "timeout" in cmd and "3600s" in cmd
    assert NftablesBackend.build_delete_command("1.2.3.4")[-1] == "}"
    with pytest.raises(ValueError):
        NftablesBackend.build_add_command("1.2.3.4; rm -rf /", 60)
    with pytest.raises(ValueError):
        NftablesBackend.build_add_command("2001:db8::1", 60)  # 仅 IPv4 set
    with pytest.raises(ValueError):
        NftablesBackend.build_add_command("1.2.3.4", 0)
    backend = NftablesBackend(allow_exec=False)
    with pytest.raises(RuntimeError, match="未启用真实执行"):
        backend.add_ban("1.2.3.4", 60)


def test_duplicate_active_db_index_blocks_second_insert(env):
    conn, _, svc = env
    svc.ban("4.4.4.4", "high", "first", "manual", 60)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO defense_rule (blocked_ip, risk_level, reason, ban_time, status, operator, run_mode) "
            "VALUES ('4.4.4.4', 'high', 'second', '2026-12-31T00:00:00Z', 'active', 'manual', 'simulated')"
        )
    conn.rollback()
