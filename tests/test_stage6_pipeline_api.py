"""阶段 6 测试：端到端检测流水线 + FastAPI 接口（真实模型，临时数据库）。"""

from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from nids.api.app import create_app
from nids.config import load_config, resolve_path
from nids.contracts import FEATURE_SCHEMA
from nids.db.database import connect, init_db
from nids.db.seed import seed_fusion_rules, seed_whitelist
from nids.models.iforest import load_bundle as load_if_bundle
from nids.models.xgb import load_bundle as load_xgb_bundle
from nids.service import NIDSPipeline, validate_features_dict

AUTH = {"Authorization": "Bearer test-token"}


def _features(value=1.0):
    return {c: value for c in FEATURE_SCHEMA}


@pytest.fixture(scope="module")
def app_client(tmp_path_factory):
    cfg = load_config()
    models = resolve_path(cfg["paths"]["models"])
    tmp = tmp_path_factory.mktemp("api")
    app = create_app(
        db_path=tmp / "test.db",
        models_dir=models,
        config=cfg,
        api_token="test-token",
        runtime_config_path=tmp / "runtime.json",
    )
    client = TestClient(app)
    yield client, tmp / "test.db", cfg
    client.close()


def test_health_and_auth(app_client):
    client, _, _ = app_client
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["code"] == 0
    ra = client.get("/api/auth/status")
    assert ra.status_code == 200 and ra.json()["data"]["required"] is True
    r2 = client.get("/api/whitelist")
    assert r2.status_code == 401
    r3 = client.get("/api/whitelist", headers=AUTH)
    assert r3.status_code == 200 and r3.json()["code"] == 0


def test_single_detection_contract_and_persistence(app_client):
    client, db_path, _ = app_client
    body = {
        "features": _features(100.0),
        "src_ip": "198.51.100.77",
        "dst_port": 80,
        "protocol": "TCP",
        "run_mode": "simulated",
    }
    r = client.post("/api/detect/single", json=body, headers=AUTH)
    assert r.status_code == 200, r.text
    data = r.json()["data"]
    for k in (
        "record_id", "xgb_label", "xgb_confidence", "if_raw_score", "if_anomaly_score",
        "if_is_anomaly", "risk_level", "hit_rule", "detect_time", "run_mode",
    ):
        assert k in data
    assert isinstance(data["hit_rule"], list) and all(isinstance(x, int) for x in data["hit_rule"])
    assert data["risk_level"] in ("low", "medium", "high")
    assert data["run_mode"] == "simulated"

    conn = connect(db_path)
    try:
        row = conn.execute("SELECT * FROM detection WHERE id = ?", (data["record_id"],)).fetchone()
        assert row is not None
        assert row["src_ip"] == "198.51.100.77"
        # 若为 high 则自动封禁已落库（演示 IP 非白名单）
        if data["risk_level"] == "high":
            ban = conn.execute(
                "SELECT * FROM defense_rule WHERE detection_id = ?", (data["record_id"],)
            ).fetchone()
            assert ban is not None and ban["status"] == "active"
            assert ban["operator"] == "auto"
    finally:
        conn.close()

    # 非法特征被拒（缺少列 / 非数值）
    bad = dict(body); bad["features"] = {"Flow Duration": 1.0}
    assert client.post("/api/detect/single", json=bad, headers=AUTH).status_code == 400
    bad2 = dict(body); bad2["features"] = {**_features(), "Flow Duration": "abc"}
    assert client.post("/api/detect/single", json=bad2, headers=AUTH).status_code == 400


def test_results_query_and_defense_manual_flow(app_client):
    client, db_path, _ = app_client
    # 手动封禁
    body = {"ip": "198.51.100.200", "risk_level": "high", "duration_minutes": 10, "reason": "测试封禁"}
    r = client.post("/api/defense/bans", json=body, headers=AUTH)
    assert r.status_code == 200, r.text
    ban = r.json()["data"]
    assert ban["status"] == "active" and ban["absolute_expire_at"] is not None
    # 重复封禁冲突
    r2 = client.post("/api/defense/bans", json=body, headers=AUTH)
    assert r2.status_code == 409
    # 缺少 risk_level 被拒
    r3 = client.post("/api/defense/bans", json={"ip": "198.51.100.201", "duration_minutes": 10, "reason": "x"}, headers=AUTH)
    assert r3.status_code == 422

    # 封禁列表
    rl = client.get("/api/defense/bans", params={"ip": "198.51.100.200"}, headers=AUTH)
    assert rl.status_code == 200 and rl.json()["data"]["total"] == 1
    # 手动解封
    rd = client.delete(f"/api/defense/bans/{ban['ban_id']}", params={"reason": "误封"}, headers=AUTH)
    assert rd.status_code == 200 and rd.json()["data"]["status"] == "released"
    # 解封后可再次封禁
    r4 = client.post("/api/defense/bans", json=body, headers=AUTH)
    assert r4.status_code == 200
    # 回滚：先试运行再执行
    start = "2000-01-01T00:00:00Z"
    end = "2100-01-01T00:00:00Z"
    dry = client.post("/api/defense/rollback", json={"start_time": start, "end_time": end, "reason": "回滚", "dry_run": True}, headers=AUTH)
    assert dry.status_code == 200 and dry.json()["data"]["dry_run"] is True
    assert dry.json()["data"]["reverted_count"] >= 1
    real = client.post("/api/defense/rollback", json={"start_time": start, "end_time": end, "reason": "回滚", "dry_run": False}, headers=AUTH)
    assert real.status_code == 200 and real.json()["data"]["reverted_count"] >= 1
    # 审计日志可查
    logs = client.get("/api/log/defense", params={"action": "rollback"}, headers=AUTH)
    assert logs.status_code == 200 and logs.json()["data"]["total"] >= 1


def test_whitelist_api(app_client):
    client, _, _ = app_client
    r = client.post("/api/whitelist", json={"type": "cidr", "value": "10.20.0.0/16", "remark": "内网"}, headers=AUTH)
    assert r.status_code == 200, r.text
    item = r.json()["data"]
    assert item["type"] == "cidr"
    # 命中网段的 IP 不会被自动封禁（手动封禁被拒）
    rban = client.post(
        "/api/defense/bans",
        json={"ip": "10.20.1.5", "risk_level": "high", "duration_minutes": 5, "reason": "wl test"},
        headers=AUTH,
    )
    assert rban.status_code == 400
    ru = client.put(f"/api/whitelist/{item['item_id']}", json={"enabled": False}, headers=AUTH)
    assert ru.status_code == 200 and ru.json()["data"]["enabled"] is False
    rd = client.delete(f"/api/whitelist/{item['item_id']}", headers=AUTH)
    assert rd.status_code == 200 and rd.json()["data"]["deleted"] is True


def test_fusion_rules_get_and_put_validation(app_client):
    client, _, _ = app_client
    rg = client.get("/api/fusion/rules", headers=AUTH)
    assert rg.status_code == 200
    items = rg.json()["data"]["items"]
    assert len(items) == 7
    # 原样 PUT（去掉只读字段）
    payload = [
        {k: v for k, v in it.items() if k not in ("rule_id", "updated_at")} for it in items
    ]
    rp = client.put("/api/fusion/rules", json={"items": payload}, headers=AUTH)
    assert rp.status_code == 200, rp.text
    assert len(rp.json()["data"]["items"]) == 7

    # 缺兜底规则被拒
    no_fallback = [p for p in payload if p["name"] != "fallback"]
    rb = client.put("/api/fusion/rules", json=no_fallback, headers=AUTH)
    assert rb.status_code == 400
    # 不允许字符串 condition
    bad = [dict(p) for p in payload]
    bad[0]["condition"] = "x > 1"
    rc = client.put("/api/fusion/rules", json=bad, headers=AUTH)
    assert rc.status_code == 400


def test_batch_upload_and_status(app_client):
    client, _, _ = app_client
    rows = []
    for i in range(3):
        rec = {c: float(i + 1) for c in FEATURE_SCHEMA}
        rec["src_ip"] = f"198.51.100.{50 + i}"
        rec["dst_port"] = 80
        rows.append(rec)
    csv_text = pd.DataFrame(rows).to_csv(index=False)
    r = client.post(
        "/api/detect/batch",
        files={"file": ("batch.csv", csv_text.encode("utf-8"), "text/csv")},
        data={"run_mode": "simulated"},
        headers=AUTH,
    )
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert d["total_rows"] == 3 and d["batch_status"] == "succeeded"
    rs = client.get(f"/api/detect/batches/{d['batch_id']}", headers=AUTH)
    assert rs.status_code == 200 and rs.json()["data"]["progress"] == 1.0
    rr = client.get("/api/detect/results", params={"batch_id": d["batch_id"]}, headers=AUTH)
    assert rr.status_code == 200 and rr.json()["data"]["total"] == 3


def test_config_run_mode_and_ban_duration(app_client):
    client, _, _ = app_client
    assert client.get("/api/config/run-mode", headers=AUTH).json()["data"]["mode"] == "simulated"
    r = client.put("/api/config/run-mode", json={"mode": "real"}, headers=AUTH)
    assert r.status_code == 200
    # 切回 simulated
    client.put("/api/config/run-mode", json={"mode": "simulated"}, headers=AUTH)
    # real 模式下请求 simulated 会被拒（先切 real 再测）
    client.put("/api/config/run-mode", json={"mode": "real"}, headers=AUTH)
    rbad = client.post(
        "/api/detect/single",
        json={"features": _features(), "run_mode": "simulated"},
        headers=AUTH,
    )
    assert rbad.status_code == 400
    client.put("/api/config/run-mode", json={"mode": "simulated"}, headers=AUTH)

    rd = client.get("/api/config/ban-duration", headers=AUTH)
    assert rd.status_code == 200
    data = rd.json()["data"]
    # 超过最大时长被拒
    rbad2 = client.put(
        "/api/config/ban-duration",
        json={"default_minutes": 999999, "by_risk_level": {"low": 1, "medium": 1, "high": 1}},
        headers=AUTH,
    )
    assert rbad2.status_code == 400
    rok = client.put(
        "/api/config/ban-duration",
        json={"default_minutes": 30, "by_risk_level": {"low": 10, "medium": 30, "high": 60}},
        headers=AUTH,
    )
    assert rok.status_code == 200
