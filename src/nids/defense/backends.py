"""防火墙后端接口：默认 SimulatedBackend（不动真实防火墙）；NftablesBackend 仅限隔离环境。

安全要求：
- 禁止把模型输出直接拼进 shell 命令：IP 必须先通过严格 IPv4 校验，命令用 argv 列表调用
  （subprocess.run(..., shell=False)），不使用字符串拼接 shell；
- NftablesBackend 默认 allow_exec=False，必须显式允许才可能真正执行 nft；
- 时长必须是正整数秒，且由上层保证不超过 max_ban_seconds。
"""

from __future__ import annotations

import ipaddress
import subprocess
from abc import ABC, abstractmethod
from typing import Dict, List, Optional

NFT_TABLE = "blocklist"
NFT_CHAIN = "input"
NFT_BLOCK_SET = "blocked_ips"
NFT_ALLOW_SET = "allowlist"


def validate_ipv4(ip: object) -> str:
    """严格校验 IPv4 字符串，返回规范化字符串；非法输入直接拒绝。"""
    if not isinstance(ip, str):
        raise ValueError("IP 必须是字符串")
    try:
        addr = ipaddress.IPv4Address(ip.strip())
    except ValueError as exc:
        raise ValueError(f"非法 IPv4 地址：{ip!r}") from exc
    return str(addr)


def validate_duration(duration_seconds: Optional[int]) -> Optional[int]:
    """时长：None（永久）或 1..31536000 的整数秒。"""
    if duration_seconds is None:
        return None
    if isinstance(duration_seconds, bool) or not isinstance(duration_seconds, int):
        raise ValueError("封禁时长必须是整数秒或 None")
    if not 1 <= duration_seconds <= 365 * 24 * 3600:
        raise ValueError("封禁时长超出合理范围（1 秒 ~ 1 年）")
    return duration_seconds


class FirewallBackend(ABC):
    """防火墙后端抽象接口。"""

    @abstractmethod
    def add_ban(self, ip: str, duration_seconds: Optional[int] = None) -> str:
        """封禁 IP，返回后端引用标识（写入 defense_rule.backend_ref）。"""

    @abstractmethod
    def remove_ban(self, ip: str) -> bool:
        """解封 IP；返回该 IP 此前是否存在于后端。"""

    @abstractmethod
    def is_banned(self, ip: str) -> bool:
        """查询 IP 当前是否在后端封禁集合中。"""


class SimulatedBackend(FirewallBackend):
    """模拟后端：只维护内存中的封禁表，不执行任何系统命令。"""

    def __init__(self) -> None:
        self._bans: Dict[str, Dict[str, object]] = {}

    def add_ban(self, ip: str, duration_seconds: Optional[int] = None) -> str:
        ip = validate_ipv4(ip)
        duration = validate_duration(duration_seconds)
        self._bans[ip] = {"duration_seconds": duration}
        return f"simulated:{ip}"

    def remove_ban(self, ip: str) -> bool:
        ip = validate_ipv4(ip)
        return self._bans.pop(ip, None) is not None

    def is_banned(self, ip: str) -> bool:
        ip = validate_ipv4(ip)
        return ip in self._bans

    def list_bans(self) -> List[str]:
        return sorted(self._bans)


class NftablesBackend(FirewallBackend):
    """真实 nftables 后端（仅允许在隔离 Linux VM 显式启用）。

    - 封禁写入 set `inet blocklist blocked_ips`（元素带 timeout）；
    - 解封删除元素；
    - 必须在已初始化的 nftables 表上运行（初始化命令见 docs / 任务 05）。
    """

    def __init__(self, nft_bin: str = "nft", allow_exec: bool = False) -> None:
        self.nft_bin = nft_bin
        self.allow_exec = allow_exec
        self._refs: Dict[str, str] = {}

    @staticmethod
    def build_add_command(ip: str, duration_seconds: Optional[int] = None) -> List[str]:
        ip = validate_ipv4(ip)
        duration = validate_duration(duration_seconds)
        cmd = [
            "nft", "add", "element", "inet", NFT_TABLE, NFT_BLOCK_SET,
            "{", ip,
        ]
        if duration is not None:
            cmd += ["timeout", f"{duration}s"]
        cmd += ["}"]
        return cmd

    @staticmethod
    def build_delete_command(ip: str) -> List[str]:
        ip = validate_ipv4(ip)
        return ["nft", "delete", "element", "inet", NFT_TABLE, NFT_BLOCK_SET, "{", ip, "}"]

    def _run(self, argv: List[str]) -> subprocess.CompletedProcess:
        if not self.allow_exec:
            raise RuntimeError("NftablesBackend 未启用真实执行（allow_exec=False）；请在隔离环境显式启用")
        result = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"nft 命令失败 rc={result.returncode}: {result.stderr.strip()}")
        return result

    def add_ban(self, ip: str, duration_seconds: Optional[int] = None) -> str:
        ip = validate_ipv4(ip)
        cmd = self.build_add_command(ip, duration_seconds)
        cmd[0] = self.nft_bin
        self._run(cmd)
        ref = f"nft:{NFT_TABLE}:{NFT_BLOCK_SET}:{ip}"
        self._refs[ip] = ref
        return ref

    def remove_ban(self, ip: str) -> bool:
        ip = validate_ipv4(ip)
        cmd = self.build_delete_command(ip)
        cmd[0] = self.nft_bin
        try:
            self._run(cmd)
        except RuntimeError as exc:
            # 元素不存在时按“已不在内核 set”处理，由上层核对数据库状态
            if "No such file or directory" in str(exc) or "Element does not exist" in str(exc):
                self._refs.pop(ip, None)
                return False
            raise
        self._refs.pop(ip, None)
        return True

    def is_banned(self, ip: str) -> bool:
        ip = validate_ipv4(ip)
        return ip in self._refs
