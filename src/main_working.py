#!/usr/bin/env python3
"""
Working DPI Engine - Single-threaded reference implementation.
Equivalent to src/main_working.cpp
"""

import sys
import struct
from typing import Dict, List, Set, Optional
from dataclasses import dataclass

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

from .pcap_reader import PcapReader, RawPacket, PcapPacketHeader
from .packet_parser import PacketParser, ParsedPacket
from .sni_extractor import SNIExtractor, HTTPHostExtractor
from .types import FiveTuple, FiveTupleHash, AppType, app_type_to_string, sni_to_app_type


@dataclass
class Flow:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False


class BlockingRules:
    def __init__(self):
        self.blocked_ips: Set[int] = set()
        self.blocked_apps: Set[AppType] = set()
        self.blocked_domains: List[str] = []

    def block_ip(self, ip_str: str):
        addr = self.parse_ip(ip_str)
        if addr is not None:
            self.blocked_ips.add(addr)
            print(f"[Rules] Blocked IP: {ip_str}")
        else:
            print(f"[Rules] Error: Invalid IP address format '{ip_str}'")

    def block_app(self, app_str: str):
        for a in AppType:
            if app_type_to_string(a).lower() == app_str.lower() or a.name.lower() == app_str.lower():
                self.blocked_apps.add(a)
                print(f"[Rules] Blocked app: {app_type_to_string(a)}")
                return
        print(f"[Rules] Unknown app: {app_str}")

    def block_domain(self, domain_str: str):
        self.blocked_domains.append(domain_str.lower())
        print(f"[Rules] Blocked domain: {domain_str}")

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        if src_ip in self.blocked_ips:
            return True
        if app in self.blocked_apps:
            return True
        if sni:
            sni_lower = sni.lower()
            for dom in self.blocked_domains:
                if dom in sni_lower:
                    return True
        return False

    @staticmethod
    def parse_ip(ip_str: str) -> Optional[int]:
        try:
            parts = [int(x) for x in ip_str.split('.')]
            if len(parts) != 4:
                return None
            return parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24)
        except Exception:
            return None


def print_usage(prog_name: str):
    print(f"""
DPI Engine - Deep Packet Inspection System
==========================================

Usage: {prog_name} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block traffic from source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)

Example:
  {prog_name} capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
""")


def main():
    argv = sys.argv
    if len(argv) < 3:
        print_usage(argv[0])
        sys.exit(1)

    input_file = argv[1]
    output_file = argv[2]

    rules = BlockingRules()

    # Parse options
    i = 3
    while i < len(argv):
        arg = argv[i]
        if arg == "--block-ip" and i + 1 < len(argv):
            i += 1
            rules.block_ip(argv[i])
        elif arg == "--block-app" and i + 1 < len(argv):
            i += 1
            rules.block_app(argv[i])
        elif arg == "--block-domain" and i + 1 < len(argv):
            i += 1
            rules.block_domain(argv[i])
        i += 1

    print("\n╔══════════════════════════════════════════════════════════════╗")
    print(f"║{'DPI ENGINE v1.0':^62}║")
    print("╚══════════════════════════════════════════════════════════════╝\n")

    reader = PcapReader()
    if not reader.open(input_file):
        sys.exit(1)

    try:
        output = open(output_file, 'wb')
    except IOError as e:
        print(f"Error: Cannot open output file: {e}")
        sys.exit(1)

    # Write PCAP header
    global_hdr = reader.get_global_header()
    output.write(struct.pack(
        '<IHHIIII',
        global_hdr.magic_number,
        global_hdr.version_major,
        global_hdr.version_minor,
        global_hdr.thiszone,
        global_hdr.sigfigs,
        global_hdr.snaplen,
        global_hdr.network
    ))

    flows: Dict[FiveTuple, Flow] = {}

    total_packets = 0
    forwarded = 0
    dropped = 0
    app_stats: Dict[AppType, int] = {}

    raw = RawPacket()
    parsed = ParsedPacket()

    print("[DPI] Processing packets...")

    def parse_ip_val(ip_str: str) -> int:
        parts = [int(x) for x in ip_str.split('.')]
        return parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24)

    while reader.read_next_packet(raw):
        total_packets += 1

        if not PacketParser.parse(raw, parsed):
            continue
        if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
            continue

        tuple_obj = FiveTuple(
            src_ip=parse_ip_val(parsed.src_ip),
            dst_ip=parse_ip_val(parsed.dest_ip),
            src_port=parsed.src_port,
            dst_port=parsed.dest_port,
            protocol=parsed.protocol
        )

        if tuple_obj not in flows:
            flows[tuple_obj] = Flow(tuple=tuple_obj)

        flow = flows[tuple_obj]
        flow.packets += 1
        flow.bytes += len(raw.data)

        # Try SNI extraction
        if (flow.app_type in (AppType.UNKNOWN, AppType.HTTPS)) and not flow.sni and parsed.has_tcp and parsed.dest_port == 443:
            payload_offset = 14
            ip_ihl = raw.data[14] & 0x0F
            payload_offset += ip_ihl * 4

            if payload_offset + 12 < len(raw.data):
                tcp_offset = (raw.data[payload_offset + 12] >> 4) & 0x0F
                payload_offset += tcp_offset * 4

                if payload_offset < len(raw.data):
                    payload_len = len(raw.data) - payload_offset
                    if payload_len > 5:
                        sni = SNIExtractor.extract(raw.data[payload_offset:], payload_len)
                        if sni:
                            flow.sni = sni
                            flow.app_type = sni_to_app_type(sni)

        # HTTP Host extraction
        if (flow.app_type in (AppType.UNKNOWN, AppType.HTTP)) and not flow.sni and parsed.has_tcp and parsed.dest_port == 80:
            payload_offset = 14
            ip_ihl = raw.data[14] & 0x0F
            payload_offset += ip_ihl * 4

            if payload_offset + 12 < len(raw.data):
                tcp_offset = (raw.data[payload_offset + 12] >> 4) & 0x0F
                payload_offset += tcp_offset * 4

                if payload_offset < len(raw.data):
                    payload_len = len(raw.data) - payload_offset
                    host = HTTPHostExtractor.extract(raw.data[payload_offset:], payload_len)
                    if host:
                        flow.sni = host
                        flow.app_type = sni_to_app_type(host)

        # DNS
        if flow.app_type == AppType.UNKNOWN and (parsed.dest_port == 53 or parsed.src_port == 53):
            flow.app_type = AppType.DNS

        # Fallback
        if flow.app_type == AppType.UNKNOWN:
            if parsed.dest_port == 443:
                flow.app_type = AppType.HTTPS
            elif parsed.dest_port == 80:
                flow.app_type = AppType.HTTP

        # Check rules
        if not flow.blocked:
            flow.blocked = rules.is_blocked(tuple_obj.src_ip, flow.app_type, flow.sni)
            if flow.blocked:
                print(f"[BLOCKED] {parsed.src_ip} -> {parsed.dest_ip} ({app_type_to_string(flow.app_type)}" +
                      (f": {flow.sni}" if flow.sni else "") + ")")

        app_stats[flow.app_type] = app_stats.get(flow.app_type, 0) + 1

        if flow.blocked:
            dropped += 1
        else:
            forwarded += 1
            pkt_hdr = struct.pack(
                '<IIII',
                raw.header.ts_sec,
                raw.header.ts_usec,
                len(raw.data),
                len(raw.data)
            )
            output.write(pkt_hdr)
            output.write(raw.data)

    reader.close()
    output.close()

    print("\n╔══════════════════════════════════════════════════════════════╗")
    print(f"║{'PROCESSING REPORT':^62}║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║{' Total Packets:      ' + f'{total_packets:>12}':<62}║")
    print(f"║{' Forwarded:          ' + f'{forwarded:>12}':<62}║")
    print(f"║{' Dropped:            ' + f'{dropped:>12}':<62}║")
    print(f"║{' Active Flows:       ' + f'{len(flows):>12}':<62}║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║{'APPLICATION BREAKDOWN':^62}║")
    print("╠══════════════════════════════════════════════════════════════╣")

    sorted_apps = sorted(app_stats.items(), key=lambda x: x[1], reverse=True)
    for app, count in sorted_apps:
        pct = 100.0 * count / total_packets if total_packets > 0 else 0
        bar_len = int(pct / 5)
        bar = "#" * bar_len
        row = f" {app_type_to_string(app):<15} {count:>8}  {pct:>5.1f}% {bar:<20}"
        print(f"║{row:<62}║")

    print("╚══════════════════════════════════════════════════════════════╝")

    print("\n[Detected Applications/Domains]")
    unique_snis = {}
    for tuple_obj, flow in flows.items():
        if flow.sni:
            unique_snis[flow.sni] = flow.app_type
    for sni, app in unique_snis.items():
        print(f"  - {sni} -> {app_type_to_string(app)}")

    print(f"\nOutput written to: {output_file}\n")


if __name__ == '__main__':
    main()
