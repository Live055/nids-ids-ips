"""阶段 9 测试：Scapy 双向组流 + 24 特征提取（合成数据包，非真实流量）。"""

import math

import pytest
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Raw
from scapy.utils import wrpcap

from nids.contracts import FEATURE_SCHEMA
from nids.realtime.flow import extract_flows, extract_from_pcap


def _tcp(src, dst, sport, dport, flags, payload=b"", ts=0.0, window=29200):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, window=window)
    if payload:
        pkt = pkt / Raw(payload)
    pkt.time = ts
    return pkt


def _udp(src, dst, sport, dport, payload=b"", ts=0.0):
    pkt = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(payload)
    pkt.time = ts
    return pkt


def test_tcp_fin_flow_features_and_ddof1():
    src, dst = "10.0.0.1", "10.0.0.2"
    pkts = [
        _tcp(src, dst, 40000, 80, "S", ts=0.0),
        _tcp(dst, src, 80, 40000, "SA", ts=0.1),
        _tcp(src, dst, 40000, 80, "A", ts=0.2),
        _tcp(src, dst, 40000, 80, "PA", payload=b"12345678", ts=0.3),
        _tcp(dst, src, 80, 40000, "PA", payload=b"abc", ts=0.4),
        _tcp(src, dst, 40000, 80, "FA", ts=0.5),
        _tcp(dst, src, 80, 40000, "FA", ts=0.6),
    ]
    flows, report = extract_flows(pkts)
    assert report["packets_total"] == 7 and report["packets_skipped"] == 0
    assert len(flows) == 1
    f = flows[0]["features"]
    assert list(f.keys()) == FEATURE_SCHEMA
    assert f["Flow Duration"] == pytest.approx(600000.0)
    assert f["Total Fwd Packets"] == 4
    assert f["Total Backward Packets"] == 3
    assert f["Total Length of Fwd Packets"] == 8
    assert f["Total Length of Bwd Packets"] == 3
    assert f["Fwd Packet Length Std"] == pytest.approx(4.0)  # ddof=1
    assert f["Bwd Packet Length Std"] == pytest.approx(math.sqrt(3.0), rel=1e-6)
    assert f["Fwd Header Length"] == 80  # 4 * 20，不含 IP 头
    assert f["Bwd Packet Length Max"] == 3
    assert f["SYN Flag Count"] == 2  # SYN 与 SYN+ACK 都计入
    assert f["FIN Flag Count"] == 2
    assert f["Destination Port"] == 80
    assert f["Init_Win_bytes_forward"] == 29200
    assert flows[0]["meta"]["src_ip"] == src and flows[0]["meta"]["protocol"] == "TCP"
    assert flows[0]["diagnostics"]["zero_duration"] is False


def test_rst_finalizes_then_tuple_reuse_creates_new_flow():
    src, dst = "10.0.0.3", "10.0.0.4"
    pkts = [
        _tcp(src, dst, 50000, 443, "S", ts=0.0),
        _tcp(dst, src, 443, 50000, "SA", ts=0.1),
        _tcp(src, dst, 50000, 443, "R", ts=0.2),  # RST 当前包计入后立即结算
        _tcp(dst, src, 443, 50000, "R", ts=0.3),  # 五元组复用 → 新流
    ]
    flows, _ = extract_flows(pkts)
    assert len(flows) == 2
    assert flows[0]["features"]["RST Flag Count"] == 1
    assert flows[0]["features"]["Total Fwd Packets"] == 2


def test_udp_bidirectional_and_timeout_split():
    src, dst = "10.0.0.5", "10.0.0.6"
    pkts = [
        _udp(src, dst, 5353, 53, b"abcd", ts=0.0),
        _udp(dst, src, 53, 5353, b"efghij", ts=0.5),
        _udp(src, dst, 5353, 53, b"x", ts=500.0),  # 超过 120s 超时 → 新流
    ]
    flows, _ = extract_flows(pkts, idle_timeout=120.0)
    assert len(flows) == 2
    first = flows[0]["features"]
    assert first["Total Fwd Packets"] == 1 and first["Total Backward Packets"] == 1
    assert first["Total Length of Fwd Packets"] == 4
    assert first["Total Length of Bwd Packets"] == 6
    assert first["Flow Duration"] == pytest.approx(500000.0)
    assert first["Fwd Header Length"] == 8  # UDP 头长 8
    assert first["Destination Port"] == 53


def test_zero_duration_single_syn_keeps_non_finite_and_non_tcp_skipped():
    pkts = [
        _tcp("10.0.0.7", "10.0.0.8", 41000, 22, "S", ts=1.0),
        IP(src="10.0.0.7", dst="10.0.0.8") / ICMP(),
    ]
    pkts[1].time = 1.1
    flows, report = extract_flows(pkts)
    assert len(flows) == 1
    f = flows[0]["features"]
    assert f["Flow Duration"] == 0
    assert math.isnan(f["Flow Bytes/s"]) and math.isnan(f["Flow Packets/s"])
    assert flows[0]["diagnostics"]["single_packet"] is True
    assert flows[0]["diagnostics"]["zero_duration"] is True
    assert report["packets_skipped"] == 1
    assert report["skip_reasons"]["non_tcp_udp_or_fragment"] == 1
    assert report["single_packet_flows_kept"] == 1


def test_pcap_roundtrip(tmp_path):
    p = tmp_path / "demo.pcap"
    pkts = [
        _tcp("10.0.0.9", "10.0.0.10", 42000, 80, "S", ts=0.0),
        _tcp("10.0.0.10", "10.0.0.9", 80, 42000, "SA", ts=0.1),
        _tcp("10.0.0.9", "10.0.0.10", 42000, 80, "R", ts=0.2),
    ]
    wrpcap(str(p), pkts)
    flows, report = extract_from_pcap(str(p))
    assert report["packets_total"] == 3
    assert len(flows) == 1
    assert flows[0]["features"]["Total Fwd Packets"] == 2


def test_live_tracker_matches_batch_extractor(tmp_path):
    from nids.realtime.live import FlowTracker, capture_from_pcap

    src, dst = "10.0.0.11", "10.0.0.12"
    pkts = [
        _tcp(src, dst, 43000, 80, "S", ts=0.0),
        _tcp(dst, src, 80, 43000, "SA", ts=0.1),
        _tcp(src, dst, 43000, 80, "PA", payload=b"hello", ts=0.2),
        _tcp(src, dst, 43000, 80, "R", ts=0.3),
    ]
    tracker = FlowTracker(idle_timeout=60.0)
    emitted = []
    for pkt in pkts:
        emitted.extend(tracker.add_packet(pkt))
    emitted.extend(tracker.flush())
    assert len(emitted) == 1
    assert emitted[0]["features"]["Total Fwd Packets"] == 3
    assert emitted[0]["features"]["Total Length of Fwd Packets"] == 5
    assert emitted[0]["features"]["RST Flag Count"] == 1

    p = tmp_path / "live_replay.pcap"
    wrpcap(str(p), pkts)
    flows, report = capture_from_pcap(str(p), idle_timeout=60.0)
    assert report["mode"] == "offline_pcap_replay"
    assert len(flows) == 1
    assert flows[0]["features"] == emitted[0]["features"]
