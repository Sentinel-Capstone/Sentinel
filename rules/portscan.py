"""Port scan detection rule.

Reads a packet capture and flags hosts that probe many distinct ports within a
time window. Maps to MITRE ATT&CK T1046 (Network Service Discovery).

Usage:
    python rules/portscan.py capture.pcap
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

from scapy.all import IP, TCP, rdpcap

TECHNIQUE_ID = "T1046"

# (window in seconds, distinct-port limit). The short window catches fast
# scans; the long window catches scans spread over several minutes.
RULES: list[tuple[int, int]] = [(10, 20), (300, 5)]

# (timestamp, destination port)
Event = tuple[float, int]
EventIndex = dict[tuple[str, str], list[Event]]


def load_syn_events(path: Path) -> EventIndex:
    """Index SYN-only packets by (source IP, destination IP)."""
    events: EventIndex = defaultdict(list)
    for packet in rdpcap(str(path)):
        if IP not in packet or TCP not in packet:
            continue
        if packet[TCP].flags & 0x12 != 0x02:  # SYN without ACK
            continue
        events[(packet[IP].src, packet[IP].dst)].append(
            (float(packet.time), packet[TCP].dport)
        )
    return events


def max_distinct_ports(events: list[Event], window_seconds: int) -> int:
    """Largest number of distinct ports seen within any window."""
    events.sort()
    start = 0
    best = 0
    for end, (end_time, _) in enumerate(events):
        while end_time - events[start][0] > window_seconds:
            start += 1
        best = max(best, len({port for _, port in events[start : end + 1]}))
    return best


def detect(events: EventIndex) -> list[str]:
    """Return one alert per source/destination pair that trips a rule."""
    alerts: list[str] = []
    for (src, dst), pair_events in events.items():
        for window, limit in RULES:
            ports = max_distinct_ports(pair_events, window)
            if ports > limit:
                alerts.append(
                    f"ALERT [{TECHNIQUE_ID}]: {src} probed {ports} distinct ports "
                    f"on {dst} within {window}s (limit {limit})"
                )
    return alerts


def scan(path: Path) -> list[str]:
    """Run the rules against a packet capture."""
    return detect(load_syn_events(path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect port scans in a capture.")
    parser.add_argument("capture", type=Path, help="packet capture file (.pcap)")
    args = parser.parse_args(argv)

    alerts = scan(args.capture)
    if not alerts:
        print("ok: no port scan activity detected")
        return 0

    print("\n".join(alerts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
