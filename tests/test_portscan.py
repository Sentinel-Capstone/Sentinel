"""Tests for the port scan rule.

The three scenarios mirror the captures used for the detection report: a fast
scan, a slow scan, and normal traffic.
"""

from __future__ import annotations

from scapy.all import IP, TCP, Ether, wrpcap

from rules.portscan import detect, load_syn_events, max_distinct_ports

SOURCE = "192.168.0.2"
TARGET = "192.168.0.10"


def events_for(ports: list[int], spacing: float) -> dict[tuple[str, str], list]:
    return {
        (SOURCE, TARGET): [(index * spacing, port) for index, port in enumerate(ports)]
    }


def test_fast_scan_trips_both_windows() -> None:
    alerts = detect(events_for(list(range(1, 26)), spacing=0.1))

    assert len(alerts) == 2
    assert "within 10s" in alerts[0]
    assert "within 300s" in alerts[1]
    assert all("T1046" in alert for alert in alerts)


def test_slow_scan_only_trips_long_window() -> None:
    alerts = detect(events_for([21, 22, 23, 25, 53, 80], spacing=15.0))

    assert len(alerts) == 1
    assert "within 300s" in alerts[0]
    assert "6 distinct ports" in alerts[0]


def test_normal_traffic_is_quiet() -> None:
    alerts = detect(events_for([22, 443, 53], spacing=30.0))

    assert alerts == []


def test_max_distinct_ports_ignores_events_outside_window() -> None:
    events = [(0.0, 22), (1.0, 80), (2.0, 443), (100.0, 8080)]

    assert max_distinct_ports(events, window_seconds=10) == 3
    assert max_distinct_ports(events, window_seconds=300) == 4


def test_load_syn_events_keeps_syn_and_drops_syn_ack(tmp_path) -> None:
    capture = tmp_path / "mixed.pcap"
    syn = Ether() / IP(src=SOURCE, dst=TARGET) / TCP(dport=80, flags="S")
    syn_ack = Ether() / IP(src=TARGET, dst=SOURCE) / TCP(dport=80, flags="SA")
    syn.time = 1000.0
    syn_ack.time = 1001.0
    wrpcap(str(capture), [syn, syn_ack])

    events = load_syn_events(capture)

    assert events == {(SOURCE, TARGET): [(1000.0, 80)]}
