#!/usr/bin/env python3
"""Offline synthetic ARP event generator for testing and demonstration.

NON-NEGOTIABLE SAFETY GUARANTEE:
This script generates purely in-memory synthetic event objects or writes to a local PCAP file.
It NEVER transmits or injects packets into the physical or virtual network.
"""

import argparse
import os
import sys
import time
from typing import List

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.models import ARPEvent


def create_normal_baseline_events(count: int = 10, start_time: float = None) -> List[ARPEvent]:
    """Generate normal baseline ARP requests and replies from legitimate hosts."""
    if start_time is None:
        start_time = time.time()
    events = []
    for i in range(1, count + 1):
        ip = f"192.168.1.{10 + i}"
        mac = f"00:50:56:c0:00:{i:02x}"
        # ARP request to gateway
        events.append(
            ARPEvent(
                src_ip=ip,
                src_mac=mac,
                dst_ip="192.168.1.1",
                dst_mac="00:00:00:00:00:00",
                opcode=1,
                is_gratuitous=False,
                timestamp=start_time + (i * 0.1),
                packet_size=42,
            )
        )
        # Gateway ARP reply
        events.append(
            ARPEvent(
                src_ip="192.168.1.1",
                src_mac="00:11:22:33:44:55",
                dst_ip=ip,
                dst_mac=mac,
                opcode=2,
                is_gratuitous=False,
                timestamp=start_time + (i * 0.1) + 0.01,
                packet_size=42,
            )
        )
    return events


def create_binding_conflict_events(start_time: float = None) -> List[ARPEvent]:
    """Generate normal binding followed by a conflicting claim from an attacker MAC."""
    if start_time is None:
        start_time = time.time()
    victim_ip = "192.168.1.55"
    legit_mac = "08:00:27:12:34:56"
    attacker_mac = "de:ad:be:ef:13:37"

    return [
        # Normal host establishes binding
        ARPEvent(
            src_ip=victim_ip,
            src_mac=legit_mac,
            dst_ip="192.168.1.1",
            dst_mac="00:11:22:33:44:55",
            opcode=1,
            is_gratuitous=False,
            timestamp=start_time,
            packet_size=42,
        ),
        # Attacker claims same victim IP with different MAC
        ARPEvent(
            src_ip=victim_ip,
            src_mac=attacker_mac,
            dst_ip="192.168.1.1",
            dst_mac="00:11:22:33:44:55",
            opcode=2,
            is_gratuitous=False,
            timestamp=start_time + 1.0,
            packet_size=42,
        ),
    ]


def create_gratuitous_flood_events(count: int = 20, start_time: float = None) -> List[ARPEvent]:
    """Generate a rapid burst of Gratuitous ARP packets from a single MAC."""
    if start_time is None:
        start_time = time.time()
    attacker_mac = "fa:16:3e:99:88:77"
    claimed_ip = "192.168.1.1"
    events = []
    for i in range(count):
        events.append(
            ARPEvent(
                src_ip=claimed_ip,
                src_mac=attacker_mac,
                dst_ip=claimed_ip,  # psrc == pdst indicates gratuitous ARP announcement
                dst_mac="ff:ff:ff:ff:ff:ff",
                opcode=2,
                is_gratuitous=True,
                timestamp=start_time + (i * 0.05),  # 20 packets within 1.0 second
                packet_size=42,
            )
        )
    return events


def create_gateway_impersonation_events(start_time: float = None) -> List[ARPEvent]:
    """Generate an unauthorized claim for the configured Gateway IP."""
    if start_time is None:
        start_time = time.time()
    gateway_ip = "192.168.1.1"
    rogue_mac = "b8:27:eb:aa:bb:cc"

    return [
        ARPEvent(
            src_ip=gateway_ip,
            src_mac=rogue_mac,
            dst_ip="192.168.1.100",
            dst_mac="00:50:56:c0:00:01",
            opcode=2,
            is_gratuitous=False,
            timestamp=start_time,
            packet_size=42,
        )
    ]


def write_events_to_pcap(events: List[ARPEvent], pcap_file: str) -> None:
    """Export synthetic events to a local PCAP file using Scapy (Offline only)."""
    try:
        from scapy.all import ARP, Ether, wrpcap

        packets = []
        for e in events:
            eth = Ether(src=e.src_mac, dst=e.dst_mac or "ff:ff:ff:ff:ff:ff")
            arp = ARP(
                op=e.opcode,
                hwsrc=e.src_mac,
                psrc=e.src_ip,
                hwdst=e.dst_mac or "00:00:00:00:00:00",
                pdst=e.dst_ip,
            )
            pkt = eth / arp
            pkt.time = e.timestamp
            packets.append(pkt)

        wrpcap(pcap_file, packets)
        print(f"[*] Successfully wrote {len(packets)} synthetic packets to {pcap_file}")
    except ImportError:
        print("[!] Scapy is required to write PCAP files.", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Argus Synthetic Event Generator")
    parser.add_argument(
        "--scenario",
        choices=["all", "normal", "conflict", "flood", "gateway"],
        default="all",
        help="Attack or traffic scenario to simulate",
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default="arp_monitor.db",
        help="SQLite database path to inject events into (default: arp_monitor.db)",
    )
    parser.add_argument(
        "--no-db",
        action="store_true",
        help="Do not inject into database (only generate PCAP or preview)",
    )
    parser.add_argument(
        "--pcap-out",
        type=str,
        default=None,
        help="Optional PCAP file to save synthetic frames",
    )
    args = parser.parse_args()

    events = []
    t0 = time.time()
    if args.scenario in ("all", "normal"):
        events.extend(create_normal_baseline_events(count=10, start_time=t0))
    if args.scenario in ("all", "conflict"):
        events.extend(create_binding_conflict_events(start_time=t0 + 2.0))
    if args.scenario in ("all", "flood"):
        events.extend(create_gratuitous_flood_events(count=20, start_time=t0 + 4.0))
    if args.scenario in ("all", "gateway"):
        events.extend(create_gateway_impersonation_events(start_time=t0 + 6.0))

    print(f"[*] Generated {len(events)} synthetic ARP events for scenario '{args.scenario}'")

    if args.pcap_out:
        write_events_to_pcap(events, args.pcap_out)

    if not args.no_db:
        from core.config import Config
        from core.database import Database
        from core.rules import RuleEngine

        config = Config(
            gateway_ip="192.168.1.1",
            gateway_macs={"00:11:22:33:44:55"},
            db_path=args.db_path,
            flood_threshold=10,
            flood_window_seconds=10.0,
            alert_cooldown_seconds=1.0,
        )
        db = Database(args.db_path)
        rule_engine = RuleEngine(database=db, config=config)

        total_alerts_raised = 0
        print(f"[*] Injecting {len(events)} events into database '{args.db_path}'...")
        for event in events:
            alerts = rule_engine.process_event(event)
            total_alerts_raised += len(alerts)

        stats = db.get_stats()
        print(f"[✓] Injection complete!")
        print(f"    - Total Bindings in DB : {stats['total_bindings']}")
        print(f"    - Total History Events : {stats['total_history_events']}")
        print(f"    - Total Alerts in DB   : {stats['total_alerts']}")
        print(f"    - New Alerts Generated : {total_alerts_raised}")
        print("\n[👉] Check your web dashboard at http://127.0.0.1:5000/ to see the live updates!")


if __name__ == "__main__":
    main()
