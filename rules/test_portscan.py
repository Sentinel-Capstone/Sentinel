"""
Port scan detection test script (Sentinel)

Reads a .pcap capture and flags hosts that probe many distinct ports.
Maps to MITRE ATT&CK T1046 (Network Service Discovery).

Usage:
    python test_portscan.py path/to/capture.pcap
"""
import sys
from collections import defaultdict
from scapy.all import rdpcap, TCP, IP

# (window in seconds, distinct-port limit)
# The short window catches fast scans; the long window catches slow ones.
RULES = [
    (10, 20),
    (300, 5),
]


def load_syns(path):
    """Return {(src, dst): [(time, dst_port), ...]} for SYN-only packets."""
    packets = rdpcap(path)
    syns = defaultdict(list)
    for p in packets:
        if IP in p and TCP in p and (p[TCP].flags & 0x12) == 0x02:  # SYN, no ACK
            syns[(p[IP].src, p[IP].dst)].append((float(p.time), p[TCP].dport))
    return syns


def max_ports_in_window(events, window):
    """Largest number of distinct ports seen within any `window` seconds."""
    events.sort()
    start, best = 0, 0
    for end in range(len(events)):
        while events[end][0] - events[start][0] > window:
            start += 1
        ports = {port for _, port in events[start:end + 1]}
        best = max(best, len(ports))
    return best


def main():
    if len(sys.argv) != 2:
        print("Usage: python test_portscan.py <capture.pcap>")
        sys.exit(1)

    syns = load_syns(sys.argv[1])
    alerts = 0

    for (src, dst), events in syns.items():
        for window, limit in RULES:
            n = max_ports_in_window(events, window)
            if n > limit:
                alerts += 1
                print(f"ALERT [T1046]: {src} probed {n} distinct ports on {dst} "
                      f"within {window}s (limit {limit})")

    if alerts == 0:
        print("ok: no port scan activity detected")


if __name__ == "__main__":
    main()
