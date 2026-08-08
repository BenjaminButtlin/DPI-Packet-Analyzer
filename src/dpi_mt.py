#!/usr/bin/env python3
"""
Multi-threaded DPI Engine - Executable CLI Script
Equivalent to src/dpi_mt.cpp
"""

import sys
import time
import struct
import threading
from typing import List, Dict, Set, Optional
from dataclasses import dataclass, field

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

from .pcap_reader import PcapReader, RawPacket, PcapPacketHeader
from .packet_parser import PacketParser, ParsedPacket
from .sni_extractor import SNIExtractor, HTTPHostExtractor
from .types import FiveTuple, FiveTupleHash, AppType, app_type_to_string, sni_to_app_type
from .thread_safe_queue import TSQueue


@dataclass
class Packet:
    id: int = 0
    ts_sec: int = 0
    ts_usec: int = 0
    tuple: FiveTuple = field(default_factory=FiveTuple)
    data: bytes = b""
    tcp_flags: int = 0
    payload_offset: int = 0
    payload_length: int = 0


@dataclass
class FlowEntry:
    tuple: FiveTuple = field(default_factory=FiveTuple)
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False
    classified: bool = False


class Rules:
    def __init__(self):
        self._lock = threading.Lock()
        self._blocked_ips: Set[int] = set()
        self._blocked_apps: Set[AppType] = set()
        self._blocked_domains: List[str] = []

    def block_ip(self, ip_str: str):
        with self._lock:
            addr = self.parse_ip(ip_str)
            if addr is not None:
                self._blocked_ips.add(addr)
                print(f"[Rules] Blocked IP: {ip_str}")
            else:
                print(f"[Rules] Error: Invalid IP address format '{ip_str}'")

    def block_app(self, app_str: str):
        with self._lock:
            for a in AppType:
                if app_type_to_string(a).lower() == app_str.lower() or a.name.lower() == app_str.lower():
                    self._blocked_apps.add(a)
                    print(f"[Rules] Blocked app: {app_type_to_string(a)}")
                    return
            print(f"[Rules] Unknown app: {app_str}")

    def block_domain(self, domain_str: str):
        with self._lock:
            self._blocked_domains.append(domain_str.lower())
            print(f"[Rules] Blocked domain: {domain_str}")

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        with self._lock:
            if src_ip in self._blocked_ips:
                return True
            if app in self._blocked_apps:
                return True
            if sni:
                sni_lower = sni.lower()
                for dom in self._blocked_domains:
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


class Stats:
    def __init__(self):
        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.forwarded = 0
        self.dropped = 0
        self.tcp_packets = 0
        self.udp_packets = 0

        self.app_counts: Dict[AppType, int] = {}
        self.detected_snis: Dict[str, AppType] = {}

    def record_app(self, app: AppType, sni: str):
        with self._lock:
            self.app_counts[app] = self.app_counts.get(app, 0) + 1
            if sni:
                self.detected_snis[sni] = app


class FastPath:
    def __init__(self, fp_id: int, rules: Rules, stats: Stats, output_queue: TSQueue[Packet]):
        self.id = fp_id
        self.rules = rules
        self.stats = stats
        self.output_queue = output_queue
        self.input_queue = TSQueue[Packet](max_size=10000)
        self.flows: Dict[FiveTuple, FlowEntry] = {}

        self.running = False
        self.thread: Optional[threading.Thread] = None
        self.processed = 0

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        self.input_queue.shutdown()
        if self.thread and self.thread.is_alive():
            self.thread.join()

    def run(self):
        while self.running or not self.input_queue.empty():
            pkt_opt = self.input_queue.pop(timeout_ms=100)
            if pkt_opt is None:
                continue

            self.processed += 1
            pkt = pkt_opt

            if pkt.tuple not in self.flows:
                self.flows[pkt.tuple] = FlowEntry(tuple=pkt.tuple)

            flow = self.flows[pkt.tuple]
            flow.packets += 1
            flow.bytes += len(pkt.data)

            if not flow.classified:
                self.classify_flow(pkt, flow)

            if not flow.blocked:
                flow.blocked = self.rules.is_blocked(pkt.tuple.src_ip, flow.app_type, flow.sni)

            self.stats.record_app(flow.app_type, flow.sni)

            if flow.blocked:
                self.stats.dropped += 1
            else:
                self.stats.forwarded += 1
                self.output_queue.push(pkt)

    def classify_flow(self, pkt: Packet, flow: FlowEntry):
        if pkt.tuple.dst_port == 443 and pkt.payload_length > 5:
            payload = pkt.data[pkt.payload_offset : pkt.payload_offset + pkt.payload_length]
            sni = SNIExtractor.extract(payload, pkt.payload_length)
            if sni:
                flow.sni = sni
                flow.app_type = sni_to_app_type(sni)
                flow.classified = True
                return

        if pkt.tuple.dst_port == 80 and pkt.payload_length > 10:
            payload = pkt.data[pkt.payload_offset : pkt.payload_offset + pkt.payload_length]
            host = HTTPHostExtractor.extract(payload, pkt.payload_length)
            if host:
                flow.sni = host
                flow.app_type = sni_to_app_type(host)
                flow.classified = True
                return

        if pkt.tuple.dst_port == 53 or pkt.tuple.src_port == 53:
            flow.app_type = AppType.DNS
            flow.classified = True
            return

        if pkt.tuple.dst_port == 443:
            flow.app_type = AppType.HTTPS
        elif pkt.tuple.dst_port == 80:
            flow.app_type = AppType.HTTP


class LoadBalancer:
    def __init__(self, lb_id: int, fps: List[FastPath]):
        self.id = lb_id
        self.fps = fps
        self.num_fps = len(fps)
        self.input_queue = TSQueue[Packet](max_size=10000)

        self.running = False
        self.thread: Optional[threading.Thread] = None
        self.dispatched = 0
        self._hasher = FiveTupleHash()

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        self.input_queue.shutdown()
        if self.thread and self.thread.is_alive():
            self.thread.join()

    def run(self):
        while self.running or not self.input_queue.empty():
            pkt_opt = self.input_queue.pop(timeout_ms=100)
            if pkt_opt is None:
                continue

            fp_idx = self._hasher(pkt_opt.tuple) % self.num_fps
            self.fps[fp_idx].input_queue.push(pkt_opt)
            self.dispatched += 1


class EngineConfig:
    def __init__(self, num_lbs: int = 2, fps_per_lb: int = 2):
        self.num_lbs = num_lbs
        self.fps_per_lb = fps_per_lb


class DPIEngineMT:
    def __init__(self, cfg: EngineConfig):
        self.config = cfg
        self.rules = Rules()
        self.stats = Stats()
        self.output_queue = TSQueue[Packet](max_size=10000)
        self.fps: List[FastPath] = []
        self.lbs: List[LoadBalancer] = []
        self._hasher = FiveTupleHash()

        total_fps = cfg.num_lbs * cfg.fps_per_lb

        print("\n╔══════════════════════════════════════════════════════════════╗")
        print(f"║{'DPI ENGINE v2.0 (Multi-threaded)':^62}║")
        print("╠══════════════════════════════════════════════════════════════╣")
        row = f" Load Balancers: {cfg.num_lbs:>2}    FPs per LB: {cfg.fps_per_lb:>2}    Total FPs: {total_fps:>2}"
        print(f"║{row:<62}║")
        print("╚══════════════════════════════════════════════════════════════╝\n")

        for i in range(total_fps):
            self.fps.append(FastPath(i, self.rules, self.stats, self.output_queue))

        for lb in range(cfg.num_lbs):
            start_idx = lb * cfg.fps_per_lb
            lb_fps = self.fps[start_idx : start_idx + cfg.fps_per_lb]
            self.lbs.append(LoadBalancer(lb, lb_fps))

    def block_ip(self, ip: str):
        self.rules.block_ip(ip)

    def block_app(self, app: str):
        self.rules.block_app(app)

    def block_domain(self, dom: str):
        self.rules.block_domain(dom)

    def process(self, input_file: str, output_file: str) -> bool:
        reader = PcapReader()
        if not reader.open(input_file):
            return False

        try:
            output = open(output_file, 'wb')
        except IOError as e:
            print(f"Cannot open output file: {e}")
            return False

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

        for fp in self.fps:
            fp.start()
        for lb in self.lbs:
            lb.start()

        output_running = True

        def output_thread_func():
            while output_running or not self.output_queue.empty():
                pkt_opt = self.output_queue.pop(timeout_ms=50)
                if pkt_opt is None:
                    continue

                phdr = struct.pack(
                    '<IIII',
                    pkt_opt.ts_sec,
                    pkt_opt.ts_usec,
                    len(pkt_opt.data),
                    len(pkt_opt.data)
                )
                output.write(phdr)
                output.write(pkt_opt.data)

        out_thread = threading.Thread(target=output_thread_func, daemon=True)
        out_thread.start()

        print("[Reader] Processing packets...")
        raw = RawPacket()
        parsed = ParsedPacket()
        pkt_id = 0

        def parse_ip_val(ip_str: str) -> int:
            parts = [int(x) for x in ip_str.split('.')]
            return parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24)

        while reader.read_next_packet(raw):
            if not PacketParser.parse(raw, parsed):
                continue
            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            pkt = Packet()
            pkt.id = pkt_id
            pkt_id += 1
            pkt.ts_sec = raw.header.ts_sec
            pkt.ts_usec = raw.header.ts_usec
            pkt.tcp_flags = parsed.tcp_flags
            pkt.data = raw.data

            pkt.tuple.src_ip = parse_ip_val(parsed.src_ip)
            pkt.tuple.dst_ip = parse_ip_val(parsed.dest_ip)
            pkt.tuple.src_port = parsed.src_port
            pkt.tuple.dst_port = parsed.dest_port
            pkt.tuple.protocol = parsed.protocol

            pkt.payload_offset = 14
            if len(pkt.data) > 14:
                ip_ihl = pkt.data[14] & 0x0F
                pkt.payload_offset += ip_ihl * 4

                if parsed.has_tcp and pkt.payload_offset + 12 < len(pkt.data):
                    tcp_off = (pkt.data[pkt.payload_offset + 12] >> 4) & 0x0F
                    pkt.payload_offset += tcp_off * 4
                elif parsed.has_udp:
                    pkt.payload_offset += 8

                if pkt.payload_offset < len(pkt.data):
                    pkt.payload_length = len(pkt.data) - pkt.payload_offset
                else:
                    pkt.payload_length = 0

            self.stats.total_packets += 1
            self.stats.total_bytes += len(pkt.data)
            if parsed.has_tcp:
                self.stats.tcp_packets += 1
            elif parsed.has_udp:
                self.stats.udp_packets += 1

            lb_idx = self._hasher(pkt.tuple) % len(self.lbs)
            self.lbs[lb_idx].input_queue.push(pkt)

        print(f"[Reader] Done reading {pkt_id} packets")
        reader.close()

        time.sleep(0.5)

        for lb in self.lbs:
            lb.stop()
        for fp in self.fps:
            fp.stop()

        output_running = False
        self.output_queue.shutdown()
        out_thread.join()

        output.close()

        self.print_report()
        return True

    def print_report(self):
        print("\n╔══════════════════════════════════════════════════════════════╗")
        print(f"║{'PROCESSING REPORT':^62}║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║{' Total Packets:      ' + f'{self.stats.total_packets:>12}':<62}║")
        print(f"║{' Total Bytes:        ' + f'{self.stats.total_bytes:>12}':<62}║")
        print(f"║{' TCP Packets:        ' + f'{self.stats.tcp_packets:>12}':<62}║")
        print(f"║{' UDP Packets:        ' + f'{self.stats.udp_packets:>12}':<62}║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║{' Forwarded:          ' + f'{self.stats.forwarded:>12}':<62}║")
        print(f"║{' Dropped:            ' + f'{self.stats.dropped:>12}':<62}║")

        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║{' THREAD STATISTICS':<62}║")
        for i, lb in enumerate(self.lbs):
            print(f"║{f'   LB{i} dispatched:   ' + f'{lb.dispatched:>12}':<62}║")
        for i, fp in enumerate(self.fps):
            print(f"║{f'   FP{i} processed:    ' + f'{fp.processed:>12}':<62}║")

        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║{'APPLICATION BREAKDOWN':^62}║")
        print("╠══════════════════════════════════════════════════════════════╣")

        with self.stats._lock:
            sorted_apps = sorted(self.stats.app_counts.items(), key=lambda x: x[1], reverse=True)
            total = self.stats.total_packets

            for app, count in sorted_apps:
                pct = (100.0 * count / total) if total > 0 else 0
                bar = int(pct / 5)
                bar_str = "#" * bar
                row = f" {app_type_to_string(app):<15} {count:>8}  {pct:>5.1f}% {bar_str:<20}"
                print(f"║{row:<62}║")

        print("╚══════════════════════════════════════════════════════════════╝")

        if self.stats.detected_snis:
            print("\n[Detected Domains/SNIs]")
            for sni, app in self.stats.detected_snis.items():
                print(f"  - {sni} -> {app_type_to_string(app)}")


def print_usage(prog: str):
    print(f"""
DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
========================================================

Usage: {prog} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)

Example:
  {prog} capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
""")


def main():
    argv = sys.argv
    if len(argv) < 3:
        print_usage(argv[0])
        sys.exit(1)

    input_file = argv[1]
    output_file = argv[2]

    cfg = EngineConfig()
    block_ips = []
    block_apps = []
    block_domains = []

    i = 3
    while i < len(argv):
        arg = argv[i]
        if arg == "--block-ip" and i + 1 < len(argv):
            i += 1
            block_ips.append(argv[i])
        elif arg == "--block-app" and i + 1 < len(argv):
            i += 1
            block_apps.append(argv[i])
        elif arg == "--block-domain" and i + 1 < len(argv):
            i += 1
            block_domains.append(argv[i])
        elif arg == "--lbs" and i + 1 < len(argv):
            i += 1
            cfg.num_lbs = int(argv[i])
        elif arg == "--fps" and i + 1 < len(argv):
            i += 1
            cfg.fps_per_lb = int(argv[i])
        i += 1

    engine = DPIEngineMT(cfg)

    for ip in block_ips:
        engine.block_ip(ip)
    for app in block_apps:
        engine.block_app(app)
    for dom in block_domains:
        engine.block_domain(dom)

    if not engine.process(input_file, output_file):
        sys.exit(1)

    print(f"\nOutput written to: {output_file}\n")


if __name__ == '__main__':
    main()
