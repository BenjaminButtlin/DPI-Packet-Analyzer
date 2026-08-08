import time
import struct
import sys
import threading
from dataclasses import dataclass
from typing import Optional, BinaryIO

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
from .types import PacketJob, PacketAction, AppType, DPIStats, FiveTuple, app_type_to_string
from .pcap_reader import PcapReader, RawPacket, PcapGlobalHeader, PcapPacketHeader
from .packet_parser import PacketParser, ParsedPacket
from .rule_manager import RuleManager
from .connection_tracker import GlobalConnectionTable
from .fast_path import FPManager
from .load_balancer import LBManager
from .thread_safe_queue import TSQueue


@dataclass
class Config:
    num_load_balancers: int = 2
    fps_per_lb: int = 2
    rules_file: str = ""
    verbose: bool = False


class DPIEngine:
    def __init__(self, config: Optional[Config] = None):
        self.config = config if config else Config()
        self.rule_manager: Optional[RuleManager] = None
        self.fp_manager: Optional[FPManager] = None
        self.lb_manager: Optional[LBManager] = None
        self.global_conn_table: Optional[GlobalConnectionTable] = None

        self._output_queue = TSQueue[PacketJob](max_size=10000)
        self._output_thread: Optional[threading.Thread] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._output_file: Optional[BinaryIO] = None
        self._output_lock = threading.Lock()

        self.running = False
        self.processing_complete = False
        self.stats = DPIStats()

        print("\n╔══════════════════════════════════════════════════════════════╗")
        print(f"║{'DPI ENGINE v1.0':^62}║")
        print(f"║{'Deep Packet Inspection System':^62}║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║{' Configuration:':<62}║")
        print(f"║{'   Load Balancers:    ' + f'{self.config.num_load_balancers:>3}':<62}║")
        print(f"║{'   FPs per LB:        ' + f'{self.config.fps_per_lb:>3}':<62}║")
        print(f"║{'   Total FP threads:  ' + f'{self.config.num_load_balancers * self.config.fps_per_lb:>3}':<62}║")
        print("╚══════════════════════════════════════════════════════════════╝\n")

    def initialize(self) -> bool:
        self.rule_manager = RuleManager()

        if self.config.rules_file:
            self.rule_manager.load_rules(self.config.rules_file)

        output_cb = lambda job, action: self.handle_output(job, action)

        total_fps = self.config.num_load_balancers * self.config.fps_per_lb
        self.fp_manager = FPManager(total_fps, self.rule_manager, output_cb)

        self.lb_manager = LBManager(
            self.config.num_load_balancers,
            self.config.fps_per_lb,
            self.fp_manager.get_queue_ptrs()
        )

        self.global_conn_table = GlobalConnectionTable(total_fps)
        for i in range(total_fps):
            self.global_conn_table.register_tracker(i, self.fp_manager.get_fp(i).get_connection_tracker())

        print("[DPIEngine] Initialized successfully")
        return True

    def start(self):
        if self.running:
            return

        self.running = True
        self.processing_complete = False

        self._output_thread = threading.Thread(target=self._output_thread_func, daemon=True)
        self._output_thread.start()

        self.fp_manager.start_all()
        self.lb_manager.start_all()

        print("[DPIEngine] All threads started")

    def stop(self):
        if not self.running:
            return

        self.running = False

        if self.lb_manager:
            self.lb_manager.stop_all()

        if self.fp_manager:
            self.fp_manager.stop_all()

        self._output_queue.shutdown()
        if self._output_thread and self._output_thread.is_alive():
            self._output_thread.join()

        print("[DPIEngine] All threads stopped")

    def wait_for_completion(self):
        if self._reader_thread and self._reader_thread.is_alive():
            self._reader_thread.join()

        time.sleep(0.5)
        self.processing_complete = True

    def process_file(self, input_file: str, output_file: str) -> bool:
        print(f"\n[DPIEngine] Processing: {input_file}")
        print(f"[DPIEngine] Output to:  {output_file}\n")

        if not self.rule_manager:
            if not self.initialize():
                return False

        try:
            self._output_file = open(output_file, 'wb')
        except IOError as e:
            print(f"[DPIEngine] Error: Cannot open output file '{output_file}': {e}")
            return False

        self.start()

        self._reader_thread = threading.Thread(
            target=self._reader_thread_func, args=(input_file,), daemon=True
        )
        self._reader_thread.start()

        self.wait_for_completion()

        time.sleep(0.2)

        self.stop()

        if self._output_file:
            self._output_file.close()
            self._output_file = None

        print(self.generate_report())
        print(self.fp_manager.generate_classification_report())

        return True

    def _reader_thread_func(self, input_file: str):
        reader = PcapReader()
        if not reader.open(input_file):
            print("[Reader] Error: Cannot open input file")
            return

        self.write_output_header(reader.get_global_header())

        raw = RawPacket()
        parsed = ParsedPacket()
        packet_id = 0

        print("[Reader] Starting packet processing...")

        while reader.read_next_packet(raw):
            if not PacketParser.parse(raw, parsed):
                continue

            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            job = self.create_packet_job(raw, parsed, packet_id)
            packet_id += 1

            self.stats.total_packets += 1
            self.stats.total_bytes += len(raw.data)

            if parsed.has_tcp:
                self.stats.tcp_packets += 1
            elif parsed.has_udp:
                self.stats.udp_packets += 1

            lb = self.lb_manager.get_lb_for_packet(job.tuple)
            lb.get_input_queue().push(job)

        print(f"[Reader] Finished reading {packet_id} packets")
        reader.close()

    def create_packet_job(self, raw: RawPacket, parsed: ParsedPacket, packet_id: int) -> PacketJob:
        job = PacketJob()
        job.packet_id = packet_id
        job.ts_sec = raw.header.ts_sec
        job.ts_usec = raw.header.ts_usec

        def parse_ip_str(ip_str: str) -> int:
            parts = [int(x) for x in ip_str.split('.')]
            return parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24)

        job.tuple.src_ip = parse_ip_str(parsed.src_ip)
        job.tuple.dst_ip = parse_ip_str(parsed.dest_ip)
        job.tuple.src_port = parsed.src_port
        job.tuple.dst_port = parsed.dest_port
        job.tuple.protocol = parsed.protocol

        job.tcp_flags = parsed.tcp_flags
        job.data = raw.data

        job.eth_offset = 0
        job.ip_offset = 14

        if len(job.data) > 14:
            ip_ihl = job.data[14] & 0x0F
            ip_header_len = ip_ihl * 4
            job.transport_offset = 14 + ip_header_len

            if parsed.has_tcp and len(job.data) > job.transport_offset:
                tcp_data_offset = (job.data[job.transport_offset + 12] >> 4) & 0x0F
                tcp_header_len = tcp_data_offset * 4
                job.payload_offset = job.transport_offset + tcp_header_len
            elif parsed.has_udp:
                job.payload_offset = job.transport_offset + 8

            if job.payload_offset < len(job.data):
                job.payload_length = len(job.data) - job.payload_offset

        return job

    def _output_thread_func(self):
        while self.running or not self._output_queue.empty():
            job_opt = self._output_queue.pop(timeout_ms=100)
            if job_opt is not None:
                self.write_output_packet(job_opt)

    def handle_output(self, job: PacketJob, action: PacketAction):
        if action == PacketAction.DROP:
            self.stats.dropped_packets += 1
            return

        self.stats.forwarded_packets += 1
        self._output_queue.push(job)

    def write_output_header(self, header: PcapGlobalHeader) -> bool:
        with self._output_lock:
            if not self._output_file:
                return False
            hdr_bytes = struct.pack(
                '<IHHIIII',
                header.magic_number,
                header.version_major,
                header.version_minor,
                header.thiszone,
                header.sigfigs,
                header.snaplen,
                header.network
            )
            self._output_file.write(hdr_bytes)
            return True

    def write_output_packet(self, job: PacketJob):
        with self._output_lock:
            if not self._output_file:
                return
            pkt_hdr = struct.pack(
                '<IIII',
                job.ts_sec,
                job.ts_usec,
                len(job.data),
                len(job.data)
            )
            self._output_file.write(pkt_hdr)
            self._output_file.write(job.data)

    def block_ip(self, ip: str):
        if self.rule_manager:
            self.rule_manager.block_ip(ip)

    def unblock_ip(self, ip: str):
        if self.rule_manager:
            self.rule_manager.unblock_ip(ip)

    def block_app(self, app):
        if self.rule_manager:
            self.rule_manager.block_app(app)

    def unblock_app(self, app):
        if self.rule_manager:
            self.rule_manager.unblock_app(app)

    def block_domain(self, domain: str):
        if self.rule_manager:
            self.rule_manager.block_domain(domain)

    def unblock_domain(self, domain: str):
        if self.rule_manager:
            self.rule_manager.unblock_domain(domain)

    def load_rules(self, filename: str) -> bool:
        if self.rule_manager:
            return self.rule_manager.load_rules(filename)
        return False

    def save_rules(self, filename: str) -> bool:
        if self.rule_manager:
            return self.rule_manager.save_rules(filename)
        return False

    def generate_report(self) -> str:
        lines = []
        lines.append("\n╔══════════════════════════════════════════════════════════════╗")
        lines.append(f"║{'DPI ENGINE STATISTICS':^62}║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║{' PACKET STATISTICS':<62}║")
        lines.append(f"║{'   Total Packets:      ' + f'{self.stats.total_packets:>12}':<62}║")
        lines.append(f"║{'   Total Bytes:        ' + f'{self.stats.total_bytes:>12}':<62}║")
        lines.append(f"║{'   TCP Packets:        ' + f'{self.stats.tcp_packets:>12}':<62}║")
        lines.append(f"║{'   UDP Packets:        ' + f'{self.stats.udp_packets:>12}':<62}║")

        lines.append("╠══════════════════════════════════════════════════════════════╣")
        lines.append(f"║{' FILTERING STATISTICS':<62}║")
        lines.append(f"║{'   Forwarded:          ' + f'{self.stats.forwarded_packets:>12}':<62}║")
        lines.append(f"║{'   Dropped/Blocked:    ' + f'{self.stats.dropped_packets:>12}':<62}║")

        if self.stats.total_packets > 0:
            drop_rate = 100.0 * self.stats.dropped_packets / self.stats.total_packets
            lines.append(f"║{'   Drop Rate:          ' + f'{drop_rate:>11.2f}%':<62}║")

        if self.lb_manager:
            lb_stats = self.lb_manager.get_aggregated_stats()
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append(f"║{' LOAD BALANCER STATISTICS':<62}║")
            lines.append(f"║{'   LB Received:        ' + f'{lb_stats.total_received:>12}':<62}║")
            lines.append(f"║{'   LB Dispatched:      ' + f'{lb_stats.total_dispatched:>12}':<62}║")

        if self.fp_manager:
            fp_stats = self.fp_manager.get_aggregated_stats()
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append(f"║{' FAST PATH STATISTICS':<62}║")
            lines.append(f"║{'   FP Processed:       ' + f'{fp_stats.total_processed:>12}':<62}║")
            lines.append(f"║{'   FP Forwarded:       ' + f'{fp_stats.total_forwarded:>12}':<62}║")
            lines.append(f"║{'   FP Dropped:         ' + f'{fp_stats.total_dropped:>12}':<62}║")
            lines.append(f"║{'   Active Connections: ' + f'{fp_stats.total_connections:>12}':<62}║")

        if self.rule_manager:
            rule_stats = self.rule_manager.get_stats()
            lines.append("╠══════════════════════════════════════════════════════════════╣")
            lines.append(f"║{' BLOCKING RULES':<62}║")
            lines.append(f"║{'   Blocked IPs:        ' + f'{rule_stats.blocked_ips:>12}':<62}║")
            lines.append(f"║{'   Blocked Apps:       ' + f'{rule_stats.blocked_apps:>12}':<62}║")
            lines.append(f"║{'   Blocked Domains:    ' + f'{rule_stats.blocked_domains:>12}':<62}║")
            lines.append(f"║{'   Blocked Ports:      ' + f'{rule_stats.blocked_ports:>12}':<62}║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines)

    def generate_classification_report(self) -> str:
        if self.fp_manager:
            return self.fp_manager.generate_classification_report()
        return ""

    def get_stats(self) -> DPIStats:
        return self.stats
