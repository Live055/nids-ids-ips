"""在线抓包/持续组流最小实现：复用 flow.py 的包解析与 Flow 统计。

- FlowTracker：逐包增量送包 → 返回已结算流（RST / 双向 FIN / 空闲超时 / flush）；
- capture_live：Scapy sniff 抓网卡（需要操作系统抓包权限）；
- capture_from_pcap：离线 PCAP 回放（无需网卡权限，便于演示/测试）。
"""

from __future__ import annotations

import heapq
from typing import Any, Callable, Dict, List, Optional, Tuple

from nids.realtime.flow import (
    Flow,
    _endpoints,
    _payload_and_header,
    _tcp_flags,
    _tcp_window,
)


class FlowTracker:
    """增量双向流跟踪器，规则与 flow.extract_flows 一致。"""

    def __init__(self, idle_timeout: float = 120.0) -> None:
        if idle_timeout <= 0:
            raise ValueError("idle_timeout 必须为正数（秒）")
        self.idle_timeout = float(idle_timeout)
        self.active: Dict[Tuple, Flow] = {}
        self.heap: List[Tuple[float, int, Tuple]] = []
        self._seq = 0
        self.packets_total = 0
        self.packets_skipped = 0
        self.skip_reasons: Dict[str, int] = {}
        self._last_packet_ts: Optional[float] = None

    def _skip(self, reason: str) -> None:
        self.packets_skipped += 1
        self.skip_reasons[reason] = self.skip_reasons.get(reason, 0) + 1

    @staticmethod
    def _emit(flow: Flow) -> Dict[str, Any]:
        return {
            "features": flow.features(),
            "meta": flow.meta(),
            "diagnostics": {
                "zero_duration": (flow.last_ts - flow.first_ts) == 0,
                "single_packet": (flow.fwd_packets + flow.bwd_packets) == 1,
                "timestamp_order_error": flow.timestamp_order_error,
            },
        }

    def expire(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """回收 deadline <= now 的超时流；now 为 None 时用最后看到的包时间。"""
        if now is None:
            now = self._last_packet_ts
        if now is None:
            return []
        out: List[Dict[str, Any]] = []
        while self.heap and self.heap[0][0] <= now:
            deadline, _seq, key = heapq.heappop(self.heap)
            flow = self.active.get(key)
            if flow is not None and flow.deadline == deadline:
                del self.active[key]
                out.append(self._emit(flow))
        return out

    def add_packet(self, pkt: Any) -> List[Dict[str, Any]]:
        """送入一个包，返回本次触发的已结算流列表（可能为空或多条）。"""
        self.packets_total += 1
        finalized: List[Dict[str, Any]] = []
        try:
            ts = float(pkt.time)
        except Exception:
            self._skip("bad_timestamp")
            return finalized
        if self._last_packet_ts is not None and ts < self._last_packet_ts:
            # 全局时间回退只记录，不排序（与 extract_flows 一致）
            pass
        self._last_packet_ts = ts
        finalized.extend(self.expire(ts))

        ep = _endpoints(pkt)
        if ep is None:
            self._skip("non_tcp_udp_or_fragment")
            return finalized
        src_ep, dst_ep, proto_num, proto_name = ep
        key = (src_ep, dst_ep, proto_num) if src_ep <= dst_ep else (dst_ep, src_ep, proto_num)
        flow = self.active.get(key)
        if flow is None:
            flow = Flow(
                key=key, fwd_endpoint=src_ep, fwd_dst=dst_ep, protocol=proto_name,
                first_ts=ts, last_ts=ts, deadline=ts + self.idle_timeout,
            )
            self.active[key] = flow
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
            if flags & 0x04:
                del self.active[key]
                finalized.append(self._emit(flow))
                return finalized
            if flow.fwd_fin_seen and flow.bwd_fin_seen:
                del self.active[key]
                finalized.append(self._emit(flow))
                return finalized

        flow.deadline = max(flow.last_ts, ts) + self.idle_timeout
        self._seq += 1
        heapq.heappush(self.heap, (flow.deadline, self._seq, key))
        return finalized

    def flush(self) -> List[Dict[str, Any]]:
        """结束采集：结算全部剩余流（按 first_ts、key 稳定排序）。"""
        flows = list(self.active.values())
        self.active.clear()
        self.heap.clear()
        flows.sort(key=lambda f: (f.first_ts, repr(f.key)))
        return [self._emit(f) for f in flows]


def capture_from_pcap(
    path: str, idle_timeout: float = 120.0, on_flow: Optional[Callable[[Dict[str, Any]], None]] = None
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """离线回放：用 FlowTracker 增量处理 PCAP（与在线同一套代码路径）。"""
    from scapy.all import rdpcap

    tracker = FlowTracker(idle_timeout)
    flows: List[Dict[str, Any]] = []
    for pkt in rdpcap(str(path)):
        for flow in tracker.add_packet(pkt):
            flows.append(flow)
            if on_flow:
                on_flow(flow)
    for flow in tracker.flush():
        flows.append(flow)
        if on_flow:
            on_flow(flow)
    report = {
        "packets_total": tracker.packets_total,
        "packets_skipped": tracker.packets_skipped,
        "skip_reasons": tracker.skip_reasons,
        "flows_total": len(flows),
        "mode": "offline_pcap_replay",
    }
    return flows, report


def capture_live(
    iface: Optional[str],
    duration: float,
    idle_timeout: float = 120.0,
    bpf_filter: str = "tcp or udp",
    on_flow: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """实时抓网卡并在采集期间持续输出已结算流（需要本机抓包权限/root/Npcap）。

    说明：这是最小在线演示；生产常驻服务还需接入异步任务队列、落库与告警。
    """
    from scapy.all import sniff

    tracker = FlowTracker(idle_timeout)
    flows: List[Dict[str, Any]] = []

    def handle(pkt: Any) -> None:
        for flow in tracker.add_packet(pkt):
            flows.append(flow)
            if on_flow:
                on_flow(flow)

    sniff(iface=iface, filter=bpf_filter, prn=handle, store=False, timeout=duration)
    for flow in tracker.flush():
        flows.append(flow)
        if on_flow:
            on_flow(flow)
    report = {
        "packets_total": tracker.packets_total,
        "packets_skipped": tracker.packets_skipped,
        "skip_reasons": tracker.skip_reasons,
        "flows_total": len(flows),
        "mode": "live_capture",
        "interface": iface,
        "duration_seconds": duration,
    }
    return flows, report
