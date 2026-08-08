import struct
from enum import IntEnum, auto
from dataclasses import dataclass, field
from typing import Optional, List
import threading


class AppType(IntEnum):
    UNKNOWN = 0
    HTTP = 1
    HTTPS = 2
    DNS = 3
    TLS = 4
    QUIC = 5
    GOOGLE = 6
    FACEBOOK = 7
    YOUTUBE = 8
    TWITTER = 9
    INSTAGRAM = 10
    NETFLIX = 11
    AMAZON = 12
    MICROSOFT = 13
    APPLE = 14
    WHATSAPP = 15
    TELEGRAM = 16
    TIKTOK = 17
    SPOTIFY = 18
    ZOOM = 19
    DISCORD = 20
    GITHUB = 21
    CLOUDFLARE = 22
    APP_COUNT = 23


def app_type_to_string(app: AppType) -> str:
    mapping = {
        AppType.UNKNOWN: "Unknown",
        AppType.HTTP: "HTTP",
        AppType.HTTPS: "HTTPS",
        AppType.DNS: "DNS",
        AppType.TLS: "TLS",
        AppType.QUIC: "QUIC",
        AppType.GOOGLE: "Google",
        AppType.FACEBOOK: "Facebook",
        AppType.YOUTUBE: "YouTube",
        AppType.TWITTER: "Twitter/X",
        AppType.INSTAGRAM: "Instagram",
        AppType.NETFLIX: "Netflix",
        AppType.AMAZON: "Amazon",
        AppType.MICROSOFT: "Microsoft",
        AppType.APPLE: "Apple",
        AppType.WHATSAPP: "WhatsApp",
        AppType.TELEGRAM: "Telegram",
        AppType.TIKTOK: "TikTok",
        AppType.SPOTIFY: "Spotify",
        AppType.ZOOM: "Zoom",
        AppType.DISCORD: "Discord",
        AppType.GITHUB: "GitHub",
        AppType.CLOUDFLARE: "Cloudflare",
    }
    return mapping.get(app, "Unknown")


def sni_to_app_type(sni: str) -> AppType:
    sni_lower = sni.lower()
    if "youtube" in sni_lower or "googlevideo" in sni_lower or "ytimg" in sni_lower:
        return AppType.YOUTUBE
    if "facebook" in sni_lower or "fbcdn" in sni_lower or "fbsbx" in sni_lower:
        return AppType.FACEBOOK
    if "instagram" in sni_lower or "cdninstagram" in sni_lower:
        return AppType.INSTAGRAM
    if "twitter" in sni_lower or "twimg" in sni_lower or "x.com" in sni_lower:
        return AppType.TWITTER
    if "netflix" in sni_lower or "nflxvideo" in sni_lower or "nflxext" in sni_lower:
        return AppType.NETFLIX
    if "amazon" in sni_lower or "amazonaws" in sni_lower or "a2z" in sni_lower:
        return AppType.AMAZON
    if "google" in sni_lower or "gstatic" in sni_lower or "googleapis" in sni_lower or "1e100" in sni_lower:
        return AppType.GOOGLE
    if "microsoft" in sni_lower or "live.com" in sni_lower or "office" in sni_lower or "azure" in sni_lower or "msn.com" in sni_lower:
        return AppType.MICROSOFT
    if "apple.com" in sni_lower or "icloud" in sni_lower or "mzstatic" in sni_lower:
        return AppType.APPLE
    if "whatsapp" in sni_lower:
        return AppType.WHATSAPP
    if "telegram" in sni_lower or "t.me" in sni_lower:
        return AppType.TELEGRAM
    if "tiktok" in sni_lower or "byteoversea" in sni_lower or "musically" in sni_lower:
        return AppType.TIKTOK
    if "spotify" in sni_lower or "scdn.co" in sni_lower:
        return AppType.SPOTIFY
    if "zoom.us" in sni_lower or "zoom.gov" in sni_lower:
        return AppType.ZOOM
    if "discord" in sni_lower or "discordapp" in sni_lower:
        return AppType.DISCORD
    if "github" in sni_lower or "githubusercontent" in sni_lower:
        return AppType.GITHUB
    if "cloudflare" in sni_lower:
        return AppType.CLOUDFLARE
    
    return AppType.HTTPS


class ConnectionState(IntEnum):
    NEW = 0
    ESTABLISHED = 1
    CLASSIFIED = 2
    BLOCKED = 3
    CLOSED = 4


class PacketAction(IntEnum):
    FORWARD = 0
    DROP = 1
    INSPECT = 2
    LOG_ONLY = 3


@dataclass(unsafe_hash=True)
class FiveTuple:
    src_ip: int = 0
    dst_ip: int = 0
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 0

    def reverse(self) -> 'FiveTuple':
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol
        )

    def to_string(self) -> str:
        s_ip = f"{(self.src_ip) & 0xFF}.{(self.src_ip >> 8) & 0xFF}.{(self.src_ip >> 16) & 0xFF}.{(self.src_ip >> 24) & 0xFF}"
        d_ip = f"{(self.dst_ip) & 0xFF}.{(self.dst_ip >> 8) & 0xFF}.{(self.dst_ip >> 16) & 0xFF}.{(self.dst_ip >> 24) & 0xFF}"
        proto = "TCP" if self.protocol == 6 else ("UDP" if self.protocol == 17 else str(self.protocol))
        return f"{s_ip}:{self.src_port} -> {d_ip}:{self.dst_port} ({proto})"


class FiveTupleHash:
    def __call__(self, tuple_obj: FiveTuple) -> int:
        h1 = tuple_obj.src_ip ^ (tuple_obj.dst_ip << 1)
        h2 = (tuple_obj.src_port << 2) ^ (tuple_obj.dst_port << 3)
        h3 = tuple_obj.protocol << 4
        return (h1 ^ h2 ^ h3) & 0xFFFFFFFF


@dataclass
class Connection:
    tuple: FiveTuple = field(default_factory=FiveTuple)
    state: ConnectionState = ConnectionState.NEW
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    first_seen: int = 0
    last_seen: int = 0
    action: PacketAction = PacketAction.FORWARD
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False


@dataclass
class PacketJob:
    packet_id: int = 0
    tuple: FiveTuple = field(default_factory=FiveTuple)
    data: bytes = b""
    eth_offset: int = 0
    ip_offset: int = 0
    transport_offset: int = 0
    payload_offset: int = 0
    payload_length: int = 0
    tcp_flags: int = 0
    ts_sec: int = 0
    ts_usec: int = 0


class DPIStats:
    def __init__(self):
        self._lock = threading.Lock()
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.forwarded_packets: int = 0
        self.dropped_packets: int = 0
        self.tcp_packets: int = 0
        self.udp_packets: int = 0
        self.other_packets: int = 0
        self.active_connections: int = 0

    def reset(self):
        with self._lock:
            self.total_packets = 0
            self.total_bytes = 0
            self.forwarded_packets = 0
            self.dropped_packets = 0
            self.tcp_packets = 0
            self.udp_packets = 0
            self.other_packets = 0
            self.active_connections = 0
