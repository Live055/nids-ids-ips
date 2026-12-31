"""在隔离 Ubuntu VM上实测真实 nftables 封禁后端。

安全约束：
- 只新增独立表 `inet blocklist`，不 flush/修改其他表；
- 先写入管理网段白名单与 accept 规则，再加 drop 规则；
- 测试封禁只使用 RFC 5737 文档保留地址（198.51.100.x / 198.51.200.x / 203.0.113.x）；
- 不封禁 192.168.123.1 / 192.168.17.1 等管理地址；
- 结果写入 JSON 供留痕。
"""

from __future__ import annotations

import json
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/tmp/nids_test")
from backends import NftablesBackend  # type: ignore  # noqa: E402

REPORT: dict = {}


def sh(cmd: list[str] | str, check: bool = False) -> subprocess.CompletedProcess:
    if isinstance(cmd, str):
        cmd = ["bash", "-c", cmd]
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def nft_ok(cmd: str) -> bool:
    return sh(cmd).returncode == 0


def get_element(ip: str) -> tuple[bool, str]:
    r = sh(f"nft get element inet blocklist blocked_ips '{{ {ip} }}'")
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def drop_counter() -> int:
    r = sh("nft -a list chain inet blocklist input")
    m = re.search(r"counter packets (\d+) bytes (\d+) drop", r.stdout)
    if not m:
        raise RuntimeError(f"未找到 drop 计数器：{r.stdout}")
    return int(m.group(1))


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def send_spoof_icmp(src_ip: str, dst_ip: str = "127.0.0.1") -> None:
    """发送伪造源 IP 的 ICMP Echo（仅用于隔离 VM 内验证 nftables input 钩子）。"""
    ident, seq = 0x1234, 1
    payload = b"nids-nft-test"
    icmp_header = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + payload
    icmp_cksum = ip_checksum(icmp_header)
    icmp = struct.pack("!BBHHH", 8, 0, icmp_cksum, ident, seq) + payload
    total_len = 20 + len(icmp)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1234, 0, 64, 1, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    ip_cksum = ip_checksum(ip_header)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1234, 0, 64, 1, ip_cksum,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    try:
        s.sendto(ip_header + icmp, (dst_ip, 0))
    finally:
        s.close()


def main() -> int:
    REPORT["nft_version"] = sh("nft --version").stdout.strip()
    REPORT["kernel"] = sh("uname -r").stdout.strip()

    # 幂等保护：不覆盖已存在的 blocklist 表
    if nft_ok("nft list table inet blocklist"):
        raise SystemExit("已存在 inet blocklist 表，中止以免覆盖现有配置")

    # 1) 初始化（先白名单，后 drop 规则）
    steps = [
        "nft add table inet blocklist",
        "nft add chain inet blocklist input '{ type filter hook input priority 0; policy accept; }'",
        "nft add set inet blocklist allowlist '{ type ipv4_addr; flags interval; }'",
        "nft add set inet blocklist blocked_ips '{ type ipv4_addr; flags timeout; }'",
    ]
    for s in steps:
        r = sh(s)
        if r.returncode != 0:
            raise SystemExit(f"初始化失败 {s}: {r.stderr}")
    # 管理网段白名单（本 VM 隔离测试环境的宿主机访问来源）
    wl_out = sh(
        "nft add element inet blocklist allowlist '{ 192.168.123.0/24, 192.168.17.0/24, 127.0.0.0/8 }'"
    )
    if wl_out.returncode != 0:
        raise SystemExit(f"白名单添加失败：{wl_out.stderr}")
    for rule in (
        "nft add rule inet blocklist input ip saddr @allowlist accept",
        "nft add rule inet blocklist input ip saddr @blocked_ips counter drop",
    ):
        r = sh(rule)
        if r.returncode != 0:
            raise SystemExit(f"规则添加失败 {rule}: {r.stderr}")
    REPORT["init_ruleset"] = sh("nft list table inet blocklist").stdout

    backend = NftablesBackend(allow_exec=True)

    # 2) 基本封禁 + 查询
    t0 = time.perf_counter()
    ref = backend.add_ban("198.51.100.99", 60)
    REPORT["add_ban"] = {
        "ref": ref,
        "ms": (time.perf_counter() - t0) * 1000,
        "element_present": get_element("198.51.100.99")[0],
        "set_dump": sh("nft list set inet blocklist blocked_ips").stdout,
    }

    # 3) 重复 add 行为与是否刷新 timeout（任务 05 要求实测）
    time.sleep(1.5)
    before = sh("nft list set inet blocklist blocked_ips").stdout
    try:
        ref2 = backend.add_ban("198.51.100.99", 120)
        dup_error = None
    except Exception as exc:  # noqa: BLE001
        ref2, dup_error = None, str(exc)
    after = sh("nft list set inet blocklist blocked_ips").stdout
    REPORT["duplicate_add"] = {
        "second_add_ok": dup_error is None,
        "error": dup_error,
        "before": before.strip(),
        "after": after.strip(),
    }

    # 4) 删除 + 重复删除行为
    removed = backend.remove_ban("198.51.100.99")
    present_after = get_element("198.51.100.99")[0]
    try:
        removed2 = backend.remove_ban("198.51.100.99")
        second_remove = {"returned": removed2, "error": None}
    except Exception as exc:  # noqa: BLE001
        second_remove = {"returned": None, "error": str(exc)}
    REPORT["remove_ban"] = {
        "first_remove_returned": removed,
        "element_present_after": present_after,
        "second_remove": second_remove,
    }

    # 5) 超时自动过期（3 秒）
    backend.add_ban("198.51.100.77", 3)
    present_immediately = get_element("198.51.100.77")[0]
    time.sleep(4.5)
    present_after_expire = get_element("198.51.100.77")[0]
    REPORT["timeout_expire"] = {
        "present_immediately": present_immediately,
        "present_after_4_5s": present_after_expire,
    }

    # 6) 注入字符串拒绝
    try:
        backend.add_ban("198.51.100.1; id", 60)
        inj_rejected = False
    except ValueError:
        inj_rejected = True
    REPORT["injection_rejected"] = inj_rejected

    # 7) 真实丢包验证（回环发送伪造源 IP 的 ICMP，看 drop 计数器）
    c0 = drop_counter()
    send_spoof_icmp("198.51.200.1")
    time.sleep(0.3)
    c1 = drop_counter()
    REPORT["spoof_baseline_delta"] = c1 - c0  # 未封禁来源，应不命中 drop

    backend.add_ban("198.51.200.2", 30)
    c2 = drop_counter()
    send_spoof_icmp("198.51.200.2")
    time.sleep(0.3)
    c3 = drop_counter()
    REPORT["spoof_blocked_delta"] = c3 - c2  # 封禁来源，应命中 drop 计数 +1

    sh("nft add element inet blocklist allowlist '{ 198.51.200.2 }'")
    c4 = drop_counter()
    send_spoof_icmp("198.51.200.2")
    time.sleep(0.3)
    c5 = drop_counter()
    REPORT["spoof_whitelisted_delta"] = c5 - c4  # 同时在白名单与封禁集合，accept 在前 → 不 drop
    sh("nft delete element inet blocklist allowlist '{ 198.51.200.2 }'")
    backend.remove_ban("198.51.200.2")

    REPORT["final_ruleset"] = sh("nft list table inet blocklist").stdout
    REPORT["final_blocked_set"] = sh("nft list set inet blocklist blocked_ips").stdout

    Path("/tmp/nids_test/report.json").write_text(
        json.dumps(REPORT, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(REPORT, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
