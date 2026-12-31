# 真实 nftables 隔离 VM 实测记录（2026-12-31）

环境：隔离测试虚拟机（主机名 ips-defender），Ubuntu 24.04.5 LTS，内核 6.8.0-163-generic，nftables v1.0.9 (Old Doc Yak #3)。
网卡：enp0s17 192.168.17.50/24（NAT/网关 192.168.17.2），enp0s18 192.168.123.50/24（Host-Only）。
测试方式：通过 SSH 在 VM 上用 root 运行 `scripts/vm_nft_test.py`（使用项目真实 `NftablesBackend` 代码），
原始输出 `data/processed/vm_nft_test_report.json`。

## 1. 初始化（按任务 05 最小顺序，先白名单后 drop）

```text
table inet blocklist {
  set allowlist   { type ipv4_addr; flags interval; elements = { 127.0.0.0/8, 192.168.17.0/24, 192.168.123.0/24 } }
  set blocked_ips { type ipv4_addr; flags timeout; }
  chain input { type filter hook input priority filter; policy accept;
    ip saddr @allowlist accept
    ip saddr @blocked_ips counter drop
  }
}
```

原有 `table inet filter`（空规则集）保留不动；未执行任何 `flush ruleset`（除持久化重载）。

## 2. 实测结果（真实内核执行）

| 测试 | 结果 |
|---|---|
| `add_ban(198.51.100.99, 60)` | 成功，约 1.76 ms，`nft get element` 存在；set 显示 `timeout 1m expires 59s994ms` |
| 重复 `add element`（对已存在元素，改成 timeout 120s） | 命令成功，但 **timeout 未刷新**（仍为 `timeout 1m`，expires 继续倒数：58s490ms → 58s484ms）；说明任务 05 中「重复 add 是否刷新 timeout」在本版本为 **不刷新** |
| `remove_ban` | 第一次返回 True，元素消失；第二次返回 False（后端把 “No such file or directory” 当作已不在内核 set） |
| timeout 自动过期（3 秒） | 立即查询存在；4.5 秒后 `nft get element` 不存在，内核自动清理 |
| 注入字符串 `198.51.100.1; id` | 在 `validate_ipv4` 阶段被拒（ValueError），不会构造 nft 命令 |
| 真实丢包测试（VM 回环发送伪造源 IP 的 ICMP，看 drop 计数器） | 未封禁源 198.51.200.1：计数器 +0；封禁源 198.51.200.2：计数器 +1；该 IP 同时加入 allowlist 后：计数器 +0（白名单规则在 drop 之前生效） |

## 3. 持久化与重载

- 备份原配置：`/etc/nftables.conf.bak.nids`；
- 将 `nft list ruleset` 输出（含 table inet filter 与 table inet blocklist）写入 `/etc/nftables.conf`，先 `nft -c -f` 语法检查通过；
- `systemctl restart nftables` 后：`table inet filter` 与 `table inet blocklist` 均在、白名单与规则完整恢复、SSH 双地址登录正常；
- 重载后再次用 `NftablesBackend` 执行 add/remove 测试：`POST_RELOAD_OK nft:blocklist:blocked_ips:198.51.100.55 True True True`。

## 4. 注意事项

- VM 中白名单为隔离测试环境管理网段：`127.0.0.0/8, 192.168.17.0/24, 192.168.123.0/24`。
  生产环境必须替换为实际管理地址（例如你的云服务器公网 IP 与运维来源），不得照搬此宽网段。
- NftablesBackend 仍只在显式 `allow_exec=True` 时执行命令；API 默认模拟模式；real 模式需在受控环境配置后端。
- 本次只封禁 RFC 5737 文档地址（198.51.100.x / 198.51.200.x），未封禁真实业务 IP。

## 5. 系统 API real 模式全链路联调（2026-12-31，同一台隔离 VM）

启动方式（VM 上）：
```bash
export NIDS_ALLOW_REAL_FIREWALL=1          # 安全开关，不设置则 real 模式请求被拒绝
export PYTHONPATH=$HOME/nids_runtime/src
venv/bin/python -m uvicorn nids.api.app:create_app --factory --host 127.0.0.1 --port 8000
```
（VM venv 依赖与训练环境对齐：scikit-learn 1.9.1、xgboost 3.2.0；避免模型反序列化版本警告。）

真实样本：来自 CICIDS2017 测试集的 DDoS 样本（预测 DDoS，置信度 0.9999998）。
经 HTTP 接口执行（报告：`data/processed/vm_real_mode_e2e_report.json`）：

1. `PUT /api/config/run-mode` → real 成功；
2. `POST /api/detect/single`（src_ip=198.51.100.89，run_mode=real）
   → HTTP 200，risk_level=high，hit_rule=[3]，detection record_id=1；
3. 自动防御：`defense_rule` id=1 status=active operator=auto run_mode=real backend_ref=`nft:blocklist:blocked_ips:198.51.100.89`；
   `audit_log` add_rule success；内核 `nft get element inet blocklist blocked_ips { 198.51.100.89 }` 存在；
4. `DELETE /api/defense/bans/1?reason=vm_real_mode_test_cleanup`
   → 200 released；内核元素消失；审计 unban success（operator=manual）；
5. 恢复 `simulated` 模式；测试 IP 已清理。

结论：检测 → 融合 → 落库 → 真实 nftables 封禁 → 解封 → 审计 的闭环在隔离 VM 跑通。
API 安全规则：只有设置环境变量 `NIDS_ALLOW_REAL_FIREWALL=1` 且在 Linux 上有 nft 权限时才允许 real 模式；
默认 simulated 模式不触碰防火墙。
