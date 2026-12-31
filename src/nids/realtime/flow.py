"""Scapy 双向流组流与 24 特征提取（按任务 06 已验收规则实现）。

规则摘要：
- 仅接 TCP/UDP；ICMP、IP 分片、缺 L4 头的包跳过（记录 skip 原因）；
- 无向 flow key：两端点二元组排序 + 协议号；首个包方向固定为 fwd；
- 载荷长度 = IP 总长 - IP 头长 - L4 头长（TCP 用 dataofs*4，UDP 固定 8）；
- Fwd Header Length 累加 L4 头长（不含 IP 头）；
- 标准差用样本标准差 ddof=1（Welford 在线算法），样本 ≤1 时输出 0；
- 时间戳来自 Scapy 归一化后的秒值，duration 单位微秒；
- 零时长流保留原始非有限值（nan），不填 0、不删除；
- TCP RST 当前包计入后立即结算；双向 FIN 齐备后（第二个 FIN 包计入后）结算；
- 全局空闲超时按包时间戳检查（默认 idle_timeout=120 秒，属于项目配置，不声称与参考工具完全一致）；
- EOF 时结算全部剩余流（按 first_ts、key 稳定排序）。

边界声明（不得夸大）：
- 这是按任务 06 规则实现的最小实时链；6 组小 PCAP 曾与固定版本 CICFlowMeter 对照，
  完整 CICIDS2017 PCAP 的逐流一致性尚未验证；单包流本项目保留（参考工具 EOF 可能不输出）。
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

import numpy as np

from nids.contracts import FEATURE_SCHEMA


class Welford:
    """在线均值与样本标准差（ddof=1）。"""

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min = float("inf")
        self.max = float("-inf")

    def add(self, x: float) -> None:
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)
        self.min = min(self.min, x)
        self.max = max(self.max, x)

    def sample_std(self) -> float:
        return (self.m2 / (self.n - 1)) ** 0.5 if self.n > 1 else 0.0

    def mean_or_zero(self) -> float:
        return self.mean if self.n else 0.0


@dataclass
class Flow:
    key: Tuple[Tuple[str, int], Tuple[str, int], int]
    fwd_endpoint: Tuple[str, int]
    fwd_dst: Tuple[str, int]
    protocol: str
    first_ts: float
    last_ts: float
    deadline: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_payload_sum: int = 0
    bwd_payload_sum: int = 0
    fwd_payload_len: Welford = field(default_factory=Welford)
    bwd_payload_len: Welford = field(default_factory=Welford)
    all_iat: Welford = field(default_factory=Welford)
    fwd_iat: Welford = field(default_factory=Welford)
    fwd_header_length: int = 0
    bwd_header_length: int = 0
    syn: int = 0
    ack: int = 0
    fin: int = 0
    rst: int = 0
    fwd_fin_seen: bool = False
    bwd_fin_seen: bool = False
    init_win_bytes_forward: int = 0
    _first_fwd_win_seen: bool = False
    _last_fwd_ts: Optional[float] = None
    _last_pkt_ts: Optional[float] = None
    timestamp_order_error: bool = False

    def add_packet(
        self,
        ts: float,
        is_forward: bool,
        payload_len: int,
        header_len: int,
        flags: int,
        tcp_window: Optional[int],
    ) -> None:
        if self._last_pkt_ts is not None:
            iat_us = (ts - self._last_pkt_ts) * 1e6
            if iat_us < 0:
                self.timestamp_order_error = True
            self.all_iat.add(iat_us)
        self._last_pkt_ts = ts

        if is_forward:
            self.fwd_packets += 1
            self.fwd_payload_sum += payload_len
            self.fwd_payload_len.add(payload_len)
            self.fwd_header_length += header_len
            if self._last_fwd_ts is not None:
                fiat_us = (ts - self._last_fwd_ts) * 1e6
                if fiat_us < 0:
                    self.timestamp_order_error = True
                self.fwd_iat.add(fiat_us)
            self._last_fwd_ts = ts
            if not self._first_fwd_win_seen:
                self._first_fwd_win_seen = True
                self.init_win_bytes_forward = int(tcp_window) if tcp_window is not None else 0
        else:
            self.bwd_packets += 1
            self.bwd_payload_sum += payload_len
            self.bwd_payload_len.add(payload_len)
            self.bwd_header_length += header_len

        # 标志位（SYN+ACK 同时计数）
        if flags:
            self.syn += int(bool(flags & 0x02))
            self.ack += int(bool(flags & 0x10))
            self.fin += int(bool(flags & 0x01))
            self.rst += int(bool(flags & 0x04))

        if ts > self.last_ts:
            self.last_ts = ts

    def features(self) -> Dict[str, float]:
        duration_s = self.last_ts - self.first_ts
        duration_us = duration_s * 1e6
        total_pkts = self.fwd_packets + self.bwd_packets
        total_payload = self.fwd_payload_sum + self.bwd_payload_sum
        if duration_s > 0:
            flow_bytes_s = total_payload / duration_s
            flow_packets_s = total_pkts / duration_s
        else:
            # 零时长保留原始非有限值，不填 0
            flow_bytes_s = float("nan")
            flow_packets_s = float("nan")
        values = {
            "Flow Duration": duration_us,
            "Total Fwd Packets": self.fwd_packets,
            "Total Backward Packets": self.bwd_packets,
            "Total Length of Fwd Packets": self.fwd_payload_sum,
            "Total Length of Bwd Packets": self.bwd_payload_sum,
            "Fwd Packet Length Mean": self.fwd_payload_len.mean_or_zero(),
            "Bwd Packet Length Mean": self.bwd_payload_len.mean_or_zero(),
            "Fwd Packet Length Std": self.fwd_payload_len.sample_std(),
            "Bwd Packet Length Std": self.bwd_payload_len.sample_std(),
            "Flow Bytes/s": flow_bytes_s,
            "Flow Packets/s": flow_packets_s,
            "Flow IAT Mean": self.all_iat.mean_or_zero(),
            "Flow IAT Std": self.all_iat.sample_std(),
            "Fwd IAT Mean": self.fwd_iat.mean_or_zero(),
            "Fwd IAT Std": self.fwd_iat.sample_std(),
            "SYN Flag Count": self.syn,
            "ACK Flag Count": self.ack,
            "FIN Flag Count": self.fin,
            "RST Flag Count": self.rst,
            "Destination Port": self.fwd_dst[1],
            "Fwd Header Length": self.fwd_header_length,
            "Bwd Packet Length Max": self.bwd_payload_len.max if self.bwd_payload_len.n else 0,
            "Flow IAT Max": self.all_iat.max if self.all_iat.n else 0,
            "Init_Win_bytes_forward": self.init_win_bytes_forward,
        }
        return {c: float(values[c]) for c in FEATURE_SCHEMA}

    def meta(self) -> Dict[str, Any]:
        return {
            "src_ip": self.fwd_endpoint[0],
            "dst_ip": self.fwd_dst[0],
            "src_port": int(self.fwd_endpoint[1]),
            "dst_port": int(self.fwd_dst[1]),
            "protocol": self.protocol,
        }


def _endpoints(pkt: Any) -> Optional[Tuple[Tuple[str, int], Tuple[str, int], int, str]]:
    """返回 ((srcip,sport),(dstip,dport),proto_num,proto_name)；非 TCP/UDP 或分片返回 None。"""
    from scapy.layers.inet import IP, TCP, UDP

    if IP not in pkt:
        return None
    ip = pkt[IP]
    # 跳过 IP 分片（有 MF 标志或片偏移非 0）
    try:
        if int(ip.frag) != 0 or (int(ip.flags) & 0x1):
            return None
    except Exception:
        pass
    if TCP in pkt:
        l4 = pkt[TCP]
        return (str(ip.src), int(l4.sport)), (str(ip.dst), int(l4.dport)), 6, "TCP"
    if UDP in pkt:
        l4 = pkt[UDP]
        return (str(ip.src), int(l4.sport)), (str(ip.dst), int(l4.dport)), 17, "UDP"
    return None


def _payload_and_header(pkt: Any, proto_num: int) -> Tuple[int, int]:
    """载荷长度 = IP 总长 - IP 头长 - L4 头长；L4 头长单独返回（不含 IP 头）。"""
    from scapy.layers.inet import IP, TCP

    ip = pkt[IP]
    ip_header = (int(ip.ihl) if ip.ihl is not None else 5) * 4
    if proto_num == 6:
        tcp = pkt[TCP]
        l4_header = (int(tcp.dataofs) if tcp.dataofs is not None else 5) * 4
    else:
        l4_header = 8
    ip_total = int(ip.len) if ip.len is not None else len(bytes(ip))
    payload = ip_total - ip_header - l4_header
    return max(payload, 0), l4_header


def _tcp_flags(pkt: Any, proto_num: int) -> int:
    if proto_num != 6:
        return 0
    from scapy.layers.inet import TCP

    return int(pkt[TCP].flags)


def _tcp_window(pkt: Any, proto_num: int) -> Optional[int]:
    if proto_num != 6:
        return None
    from scapy.layers.inet import TCP

    return int(pkt[TCP].window)


def extract_flows(
    packets: Iterable[Any], idle_timeout: float = 120.0
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """把包序列按规则组成双向流并提取特征。

    返回 (flows, report)：
      flows: [{"features": {24 特征}, "meta": {...}, "diagnostics": {...}}, ...]
      report: {"packets_total", "packets_skipped", "skip_reasons", "flows_total", ...}
    """
    if idle_timeout <= 0:
        raise ValueError("idle_timeout 必须为正数（秒）")
    active: Dict[Tuple, Flow] = {}
    heap: List[Tuple[float, int, Tuple]] = []
    seq = 0
    finished: List[Tuple[float, Tuple, Flow]] = []
    packets_total = 0
    packets_skipped = 0
    skip_reasons: Dict[str, int] = {}
    flow_seq = 0

    def skip(reason: str, n: int = 1) -> None:
        nonlocal packets_skipped
        packets_skipped += n
        skip_reasons[reason] = skip_reasons.get(reason, 0) + n

    def finalize(flow: Flow) -> None:
        finished.append((flow.first_ts, flow.key, flow))

    def expire_until(now: float) -> None:
        while heap and heap[0][0] <= now:
            deadline, _seq, key = heapq.heappop(heap)
            flow = active.get(key)
            if flow is not None and flow.deadline == deadline:
                del active[key]
                finalize(flow)

    for pkt in packets:
        packets_total += 1
        try:
            ts = float(pkt.time)
        except Exception:
            skip("bad_timestamp")
            continue
        expire_until(ts)

        ep = _endpoints(pkt)
        if ep is None:
            skip("non_tcp_udp_or_fragment")
            continue
        src_ep, dst_ep, proto_num, proto_name = ep
        key = (src_ep, dst_ep, proto_num) if src_ep <= dst_ep else (dst_ep, src_ep, proto_num)

        flow = active.get(key)
        if flow is None:
            flow_seq += 1
            flow = Flow(
                key=key,
                fwd_endpoint=src_ep,
                fwd_dst=dst_ep,
                protocol=proto_name,
                first_ts=ts,
                last_ts=ts,
                deadline=ts + idle_timeout,
            )
            active[key] = flow
            is_forward = True
        else:
            is_forward = src_ep == flow.fwd_endpoint

        payload_len, header_len = _payload_and_header(pkt, proto_num)
        flags = _tcp_flags(pkt, proto_num)
        win = _tcp_window(pkt, proto_num)
        flow.add_packet(ts, is_forward, payload_len, header_len, flags, win)

        if proto_num == 6:
            if is_forward and (flags & 0x01):
                flow.fwd_fin_seen = True
            if (not is_forward) and (flags & 0x01):
                flow.bwd_fin_seen = True
            if flags & 0x04:  # RST：当前包计入后立即结算
                del active[key]
                finalize(flow)
                continue
            if flow.fwd_fin_seen and flow.bwd_fin_seen:
                del active[key]
                finalize(flow)
                continue

        # 更新超时堆
        flow.deadline = max(flow.last_ts, ts) + idle_timeout
        seq += 1
        heapq.heappush(heap, (flow.deadline, seq, key))

    # EOF：结算所有剩余流
    for key in list(active):
        finalize(active.pop(key))

    finished.sort(key=lambda item: (item[0], repr(item[1])))
    flows: List[Dict[str, Any]] = []
    for _first_ts, _key, flow in finished:
        feats = flow.features()
        flows.append({
            "features": feats,
            "meta": flow.meta(),
            "diagnostics": {
                "zero_duration": (flow.last_ts - flow.first_ts) == 0,
                "single_packet": (flow.fwd_packets + flow.bwd_packets) == 1,
                "timestamp_order_error": flow.timestamp_order_error,
            },
        })
    report = {
        "packets_total": packets_total,
        "packets_skipped": packets_skipped,
        "skip_reasons": skip_reasons,
        "flows_total": len(flows),
        "idle_timeout_seconds": idle_timeout,
        "single_packet_flows_kept": sum(1 for f in flows if f["diagnostics"]["single_packet"]),
        "note": "项目规则实时链最小实现；完整 CICIDS2017 PCAP 逐流一致性尚未验证。",
    }
    return flows, report


def extract_from_pcap(path: str, idle_timeout: float = 120.0) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """流式读取离线 PCAP 并提取流特征（Scapy PcapReader）。"""
    from scapy.all import rdpcap

    # 用 rdpcap 兼容 raw-IP linktype（228）等离线 PCAP；大文件可改用流式解析
    packets = rdpcap(str(path))
    return extract_flows(packets, idle_timeout=idle_timeout)
