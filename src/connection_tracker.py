import time
import threading
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass
from .types import FiveTuple, Connection, ConnectionState, AppType, PacketAction, app_type_to_string


@dataclass
class TrackerStats:
    total_connections: int = 0
    active_connections: int = 0
    classified_connections: int = 0
    blocked_connections: int = 0
    closed_connections: int = 0


class ConnectionTracker:
    def __init__(self, max_connections: int = 100000, stale_timeout_sec: int = 300):
        self._max_connections = max_connections
        self._stale_timeout_sec = stale_timeout_sec
        self._lock = threading.RLock()
        self._connections: Dict[FiveTuple, Connection] = {}

    def get_or_create_connection(self, tuple_obj: FiveTuple) -> Connection:
        with self._lock:
            # Check forward tuple
            if tuple_obj in self._connections:
                return self._connections[tuple_obj]

            # Check reverse tuple
            rev_tuple = tuple_obj.reverse()
            if rev_tuple in self._connections:
                return self._connections[rev_tuple]

            # Evict if full
            if len(self._connections) >= self._max_connections:
                self.evict_oldest()

            # Create new
            now = int(time.time())
            conn = Connection(
                tuple=tuple_obj,
                state=ConnectionState.NEW,
                app_type=AppType.UNKNOWN,
                sni="",
                packets_in=0,
                packets_out=0,
                bytes_in=0,
                bytes_out=0,
                first_seen=now,
                last_seen=now,
                action=PacketAction.FORWARD
            )
            self._connections[tuple_obj] = conn
            return conn

    def get_connection(self, tuple_obj: FiveTuple) -> Optional[Connection]:
        with self._lock:
            if tuple_obj in self._connections:
                return self._connections[tuple_obj]
            rev_tuple = tuple_obj.reverse()
            if rev_tuple in self._connections:
                return self._connections[rev_tuple]
            return None

    def update_connection(self, tuple_obj: FiveTuple, packet_bytes: int, is_outbound: bool = True):
        with self._lock:
            conn = self.get_or_create_connection(tuple_obj)
            conn.last_seen = int(time.time())
            if is_outbound:
                conn.packets_out += 1
                conn.bytes_out += packet_bytes
            else:
                conn.packets_in += 1
                conn.bytes_in += packet_bytes

    def classify_connection(self, tuple_obj: FiveTuple, app_type: AppType, sni: str = ""):
        with self._lock:
            conn = self.get_connection(tuple_obj)
            if conn:
                conn.app_type = app_type
                if sni:
                    conn.sni = sni
                conn.state = ConnectionState.CLASSIFIED

    def block_connection(self, tuple_obj: FiveTuple):
        with self._lock:
            conn = self.get_connection(tuple_obj)
            if conn:
                conn.state = ConnectionState.BLOCKED
                conn.action = PacketAction.DROP

    def close_connection(self, tuple_obj: FiveTuple):
        with self._lock:
            conn = self.get_connection(tuple_obj)
            if conn:
                conn.state = ConnectionState.CLOSED

    def cleanup_stale(self, current_time: Optional[int] = None) -> int:
        if current_time is None:
            current_time = int(time.time())

        with self._lock:
            to_remove = []
            for t, conn in self._connections.items():
                if current_time - conn.last_seen > self._stale_timeout_sec:
                    to_remove.append(t)

            for t in to_remove:
                del self._connections[t]

            return len(to_remove)

    def evict_oldest(self) -> bool:
        with self._lock:
            if not self._connections:
                return False
            oldest_tuple = min(self._connections.keys(), key=lambda t: self._connections[t].last_seen)
            del self._connections[oldest_tuple]
            return True

    def get_all_connections(self) -> List[Connection]:
        with self._lock:
            return list(self._connections.values())

    def get_active_count(self) -> int:
        with self._lock:
            return len(self._connections)

    def for_each(self, callback: Callable[[Connection], None]):
        with self._lock:
            for conn in list(self._connections.values()):
                callback(conn)

    def get_stats(self) -> TrackerStats:
        with self._lock:
            total = len(self._connections)
            active = 0
            classified = 0
            blocked = 0
            closed = 0
            for conn in self._connections.values():
                if conn.state == ConnectionState.BLOCKED:
                    blocked += 1
                elif conn.state == ConnectionState.CLOSED:
                    closed += 1
                elif conn.state == ConnectionState.CLASSIFIED:
                    classified += 1
                else:
                    active += 1
            return TrackerStats(
                total_connections=total,
                active_connections=active,
                classified_connections=classified,
                blocked_connections=blocked,
                closed_connections=closed
            )


class GlobalConnectionTable:
    def __init__(self, num_trackers: int):
        self._trackers: Dict[int, ConnectionTracker] = {}
        self._lock = threading.Lock()

    def register_tracker(self, thread_id: int, tracker: ConnectionTracker):
        with self._lock:
            self._trackers[thread_id] = tracker

    def get_global_stats(self) -> Dict:
        with self._lock:
            total_conns = 0
            app_counts: Dict[AppType, int] = {}
            for tracker in self._trackers.values():
                total_conns += tracker.get_active_count()
                for conn in tracker.get_all_connections():
                    app_counts[conn.app_type] = app_counts.get(conn.app_type, 0) + 1

            return {
                "active_connections": total_conns,
                "app_counts": app_counts
            }

    def generate_report(self) -> str:
        stats = self.get_global_stats()
        lines = []
        lines.append("\n================ GLOBAL CONNECTION REPORT ================")
        lines.append(f"Total Active Connections across threads: {stats['active_connections']}")
        lines.append("App Breakdown:")
        for app, count in sorted(stats['app_counts'].items(), key=lambda x: x[1], reverse=True):
            lines.append(f"  - {app_type_to_string(app)}: {count}")
        lines.append("==========================================================\n")
        return "\n".join(lines)
