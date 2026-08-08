import threading
from typing import Set, List, Dict
from dataclasses import dataclass
from .types import AppType, app_type_to_string, sni_to_app_type


@dataclass
class RuleStats:
    blocked_ips: int = 0
    blocked_apps: int = 0
    blocked_domains: int = 0
    blocked_ports: int = 0
    total_rules: int = 0


def parse_ip(ip_str: str) -> int:
    try:
        octets = [int(x) for x in ip_str.strip().split(".")]
        if len(octets) != 4:
            return 0
        return octets[0] | (octets[1] << 8) | (octets[2] << 16) | (octets[3] << 24)
    except Exception:
        return 0


class RuleManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._blocked_ips: Set[int] = set()
        self._blocked_apps: Set[AppType] = set()
        self._blocked_domains: List[str] = []
        self._blocked_ports: Set[int] = set()

    def block_ip(self, ip_str: str):
        with self._lock:
            ip_val = parse_ip(ip_str)
            self._blocked_ips.add(ip_val)
            print(f"[Rules] Blocked IP: {ip_str}")

    def unblock_ip(self, ip_str: str):
        with self._lock:
            ip_val = parse_ip(ip_str)
            self._blocked_ips.discard(ip_val)
            print(f"[Rules] Unblocked IP: {ip_str}")

    def block_app(self, app):
        with self._lock:
            if isinstance(app, str):
                for a in AppType:
                    if app_type_to_string(a).lower() == app.lower() or a.name.lower() == app.lower():
                        self._blocked_apps.add(a)
                        print(f"[Rules] Blocked app: {app_type_to_string(a)}")
                        return
                print(f"[Rules] Unknown app: {app}")
            elif isinstance(app, AppType):
                self._blocked_apps.add(app)
                print(f"[Rules] Blocked app: {app_type_to_string(app)}")

    def unblock_app(self, app):
        with self._lock:
            if isinstance(app, str):
                for a in AppType:
                    if app_type_to_string(a).lower() == app.lower() or a.name.lower() == app.lower():
                        self._blocked_apps.discard(a)
                        print(f"[Rules] Unblocked app: {app_type_to_string(a)}")
                        return
            elif isinstance(app, AppType):
                self._blocked_apps.discard(app)

    def block_domain(self, domain: str):
        with self._lock:
            domain_clean = domain.strip().lower()
            if domain_clean not in self._blocked_domains:
                self._blocked_domains.append(domain_clean)
                print(f"[Rules] Blocked domain: {domain}")

    def unblock_domain(self, domain: str):
        with self._lock:
            domain_clean = domain.strip().lower()
            if domain_clean in self._blocked_domains:
                self._blocked_domains.remove(domain_clean)
                print(f"[Rules] Unblocked domain: {domain}")

    def block_port(self, port: int):
        with self._lock:
            self._blocked_ports.add(port)
            print(f"[Rules] Blocked port: {port}")

    def unblock_port(self, port: int):
        with self._lock:
            self._blocked_ports.discard(port)

    def is_domain_match(self, domain: str, pattern: str) -> bool:
        if pattern.startswith("*."):
            base_pattern = pattern[2:]
            return domain == base_pattern or domain.endswith("." + base_pattern)
        return pattern in domain

    def should_block(self, src_ip: int, dst_port: int, app: AppType, domain: str) -> bool:
        with self._lock:
            if src_ip in self._blocked_ips:
                return True
            if dst_port in self._blocked_ports:
                return True
            if app in self._blocked_apps:
                return True
            if domain:
                domain_lower = domain.lower()
                for pattern in self._blocked_domains:
                    if self.is_domain_match(domain_lower, pattern):
                        return True
            return False

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        return self.should_block(src_ip, 0, app, sni)

    def load_rules(self, filename: str) -> bool:
        try:
            with open(filename, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(maxsplit=1)
                    if len(parts) < 2:
                        continue
                    rule_type, rule_val = parts[0].lower(), parts[1].strip()
                    if rule_type == "ip":
                        self.block_ip(rule_val)
                    elif rule_type == "app":
                        self.block_app(rule_val)
                    elif rule_type == "domain":
                        self.block_domain(rule_val)
                    elif rule_type == "port":
                        self.block_port(int(rule_val))
            print(f"[RuleManager] Loaded rules from {filename}")
            return True
        except Exception as e:
            print(f"[RuleManager] Error loading rules file '{filename}': {e}")
            return False

    def save_rules(self, filename: str) -> bool:
        try:
            with self._lock:
                with open(filename, "w") as f:
                    f.write("# DPI Engine Rules File\n")
                    for ip in self._blocked_ips:
                        ip_str = f"{ip & 0xFF}.{(ip >> 8) & 0xFF}.{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}"
                        f.write(f"ip {ip_str}\n")
                    for app in self._blocked_apps:
                        f.write(f"app {app_type_to_string(app)}\n")
                    for domain in self._blocked_domains:
                        f.write(f"domain {domain}\n")
                    for port in self._blocked_ports:
                        f.write(f"port {port}\n")
            print(f"[RuleManager] Saved rules to {filename}")
            return True
        except Exception as e:
            print(f"[RuleManager] Error saving rules file '{filename}': {e}")
            return False

    def clear_all(self):
        with self._lock:
            self._blocked_ips.clear()
            self._blocked_apps.clear()
            self._blocked_domains.clear()
            self._blocked_ports.clear()

    def get_stats(self) -> RuleStats:
        with self._lock:
            total = len(self._blocked_ips) + len(self._blocked_apps) + len(self._blocked_domains) + len(self._blocked_ports)
            return RuleStats(
                blocked_ips=len(self._blocked_ips),
                blocked_apps=len(self._blocked_apps),
                blocked_domains=len(self._blocked_domains),
                blocked_ports=len(self._blocked_ports),
                total_rules=total
            )
