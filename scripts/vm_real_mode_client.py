"""在 VM 上调用本地 FastAPI（real 模式）完成 检测→真实封禁→解封 全链路验证。"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.request
from pathlib import Path

runtime = Path(os.environ.get("NIDS_RUNTIME", str(Path.home() / "nids_runtime")))
BASE = "http://127.0.0.1:8000"
TEST_IP = "198.51.100.89"


def call(method: str, path: str, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def nft_present(ip: str) -> bool:
    r = subprocess.run(["nft", "get", "element", "inet", "blocklist", "blocked_ips", "{ " + ip + " }"],
                       capture_output=True, text=True)
    return r.returncode == 0


sample = json.loads((runtime / "sample_high.json").read_text(encoding="utf-8"))
report = {"sample": {"true_label": sample["true_label"], "pred_label": sample["pred_label"],
                     "confidence": sample["confidence"]}}
report["health"] = call("GET", "/api/health")[1]
report["set_real"] = call("PUT", "/api/config/run-mode", {"mode": "real"})
report["get_mode"] = call("GET", "/api/config/run-mode")[1]

# 清理可能残留的测试 IP
subprocess.run(["nft", "delete", "element", "inet", "blocklist", "blocked_ips", "{ " + TEST_IP + " }"],
               capture_output=True)
report["nft_present_before"] = nft_present(TEST_IP)

status, body = call("POST", "/api/detect/single", {
    "features": sample["features"],
    "src_ip": TEST_IP,
    "dst_port": 80,
    "protocol": "TCP",
    "run_mode": "real",
})
report["detect_http_status"] = status
report["detect_response"] = body
data = body.get("data") or {}
report["nft_present_after_detect"] = nft_present(TEST_IP)

# 数据库状态
import sqlite3
conn = sqlite3.connect(str(runtime / "data/nids.db"))
conn.row_factory = sqlite3.Row
ban = conn.execute("SELECT * FROM defense_rule WHERE blocked_ip=? ORDER BY id DESC LIMIT 1", (TEST_IP,)).fetchone()
audit_add = conn.execute("SELECT * FROM audit_log WHERE target_ip=? AND action='add_rule' ORDER BY id DESC LIMIT 1", (TEST_IP,)).fetchone()
report["db_ban"] = dict(ban) if ban else None
report["db_audit_add"] = dict(audit_add) if audit_add else None
conn.close()

# 通过 API 解封
if ban:
    st, ub = call("DELETE", f"/api/defense/bans/{ban['id']}?reason=vm_real_mode_test_cleanup")
    report["unban_http_status"] = st
    report["unban_response"] = ub
report["nft_present_after_unban"] = nft_present(TEST_IP)

conn = sqlite3.connect(str(runtime / "data/nids.db"))
conn.row_factory = sqlite3.Row
audit_unban = conn.execute("SELECT * FROM audit_log WHERE target_ip=? AND action='unban' ORDER BY id DESC LIMIT 1", (TEST_IP,)).fetchone()
ban2 = conn.execute("SELECT * FROM defense_rule WHERE blocked_ip=? ORDER BY id DESC LIMIT 1", (TEST_IP,)).fetchone()
report["db_ban_after_unban"] = dict(ban2) if ban2 else None
report["db_audit_unban"] = dict(audit_unban) if audit_unban else None
conn.close()
# 恢复 simulated 模式，避免后续误操作
report["restore_simulated"] = call("PUT", "/api/config/run-mode", {"mode": "simulated"})

runtime / "real_mode_report.json".write_text(
    json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
)
print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
