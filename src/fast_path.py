import threading
import time
from typing import List, Callable, Optional, Dict
from dataclasses import dataclass
from .types import PacketJob, PacketAction, AppType, FiveTuple, app_type_to_string, sni_to_app_type
from .thread_safe_queue import TSQueue
from .rule_manager import RuleManager
from .connection_tracker import ConnectionTracker
from .sni_extractor import SNIExtractor, HTTPHostExtractor, DNSExtractor


@dataclass
class FPStats:
    total_processed: int = 0
    total_forwarded: int = 0
    total_dropped: int = 0
    total_connections: int = 0


class FastPathProcessor:
    def __init__(self, thread_id: int, rule_manager: RuleManager, output_cb: Callable[[PacketJob, PacketAction], None]):
        self.id = thread_id
        self._rule_manager = rule_manager
        self._output_cb = output_cb
        self._input_queue = TSQueue[PacketJob](max_size=10000)
        self._connection_tracker = ConnectionTracker()
        self._running = False
        self._thread: Optional[threading.Thread] = None

        self.processed_count = 0
        self.forwarded_count = 0
        self.dropped_count = 0
        self.app_counts: Dict[AppType, int] = {}
        self.detected_snis: Dict[str, AppType] = {}

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        self._input_queue.shutdown()
        if self._thread and self._thread.is_alive():
            self._thread.join()

    def get_input_queue(self) -> TSQueue[PacketJob]:
        return self._input_queue

    def get_connection_tracker(self) -> ConnectionTracker:
        return self._connection_tracker

    def _run(self):
        while self._running or not self._input_queue.empty():
            job_opt = self._input_queue.pop(timeout_ms=100)
            if job_opt is None:
                continue

            self.processed_count += 1
            self.process_packet(job_opt)

    def process_packet(self, job: PacketJob):
        conn = self._connection_tracker.get_or_create_connection(job.tuple)

        # Update TCP state / flags
        if job.tcp_flags:
            if job.tcp_flags & 0x02:  # SYN
                conn.syn_seen = True
            if (job.tcp_flags & 0x02) and (job.tcp_flags & 0x10):  # SYN-ACK
                conn.syn_ack_seen = True
            if job.tcp_flags & 0x01:  # FIN
                conn.fin_seen = True

        # Inspect payload if not already classified
        if conn.app_type in (AppType.UNKNOWN, AppType.HTTPS, AppType.HTTP) or not conn.sni:
            if job.payload_length > 0:
                payload = job.data[job.payload_offset : job.payload_offset + job.payload_length]

                # TLS / HTTPS (port 443)
                if job.tuple.dst_port == 443 and job.payload_length > 5:
                    sni = SNIExtractor.extract(payload, job.payload_length)
                    if sni:
                        conn.sni = sni
                        conn.app_type = sni_to_app_type(sni)

                # HTTP (port 80)
                elif job.tuple.dst_port == 80 and job.payload_length > 10:
                    host = HTTPHostExtractor.extract(payload, job.payload_length)
                    if host:
                        conn.sni = host
                        conn.app_type = sni_to_app_type(host)

                # DNS (port 53)
                elif job.tuple.dst_port == 53 or job.tuple.src_port == 53:
                    conn.app_type = AppType.DNS

        # Port-based fallback
        if conn.app_type == AppType.UNKNOWN:
            if job.tuple.dst_port == 443:
                conn.app_type = AppType.HTTPS
            elif job.tuple.dst_port == 80:
                conn.app_type = AppType.HTTP

        # Check blocking rules
        is_blocked = self._rule_manager.should_block(
            job.tuple.src_ip,
            job.tuple.dst_port,
            conn.app_type,
            conn.sni
        )

        if is_blocked:
            self.dropped_count += 1
            action = PacketAction.DROP
        else:
            self.forwarded_count += 1
            action = PacketAction.FORWARD

        # Record app stats
        self.app_counts[conn.app_type] = self.app_counts.get(conn.app_type, 0) + 1
        if conn.sni:
            self.detected_snis[conn.sni] = conn.app_type

        # Dispatch output callback
        self._output_cb(job, action)


class FPManager:
    def __init__(self, num_fps: int, rule_manager: RuleManager, output_cb: Callable[[PacketJob, PacketAction], None]):
        self.num_fps = num_fps
        self.fps: List[FastPathProcessor] = [
            FastPathProcessor(i, rule_manager, output_cb) for i in range(num_fps)
        ]

    def start_all(self):
        for fp in self.fps:
            fp.start()

    def stop_all(self):
        for fp in self.fps:
            fp.stop()

    def get_fp(self, idx: int) -> FastPathProcessor:
        return self.fps[idx]

    def get_queue_ptrs(self) -> List[TSQueue[PacketJob]]:
        return [fp.get_input_queue() for fp in self.fps]

    def get_aggregated_stats(self) -> FPStats:
        proc = sum(fp.processed_count for fp in self.fps)
        fwd = sum(fp.forwarded_count for fp in self.fps)
        drop = sum(fp.dropped_count for fp in self.fps)
        conns = sum(fp.get_connection_tracker().get_active_count() for fp in self.fps)
        return FPStats(
            total_processed=proc,
            total_forwarded=fwd,
            total_dropped=drop,
            total_connections=conns
        )

    def generate_classification_report(self) -> str:
        aggregated_apps: Dict[AppType, int] = {}
        detected_snis: Dict[str, AppType] = {}
        total_pkts = 0

        for fp in self.fps:
            for app, count in fp.app_counts.items():
                aggregated_apps[app] = aggregated_apps.get(app, 0) + count
                total_pkts += count
            for sni, app in fp.detected_snis.items():
                detected_snis[sni] = app

        lines = []
        lines.append("╔══════════════════════════════════════════════════════════════╗")
        lines.append(f"║{'APPLICATION BREAKDOWN':^62}║")
        lines.append("╠══════════════════════════════════════════════════════════════╣")

        sorted_apps = sorted(aggregated_apps.items(), key=lambda x: x[1], reverse=True)
        for app, count in sorted_apps:
            pct = (100.0 * count / total_pkts) if total_pkts > 0 else 0
            bar_len = int(pct / 5)
            bar = "#" * bar_len
            row = f" {app_type_to_string(app):<15} {count:>8}  {pct:>5.1f}% {bar:<20}"
            lines.append(f"║{row:<62}║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")

        if detected_snis:
            lines.append("\n[Detected Applications/Domains]")
            for sni, app in detected_snis.items():
                lines.append(f"  - {sni} -> {app_type_to_string(app)}")

        lines.append("")
        return "\n".join(lines)
