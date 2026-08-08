import struct
from dataclasses import dataclass, field
from typing import Optional, Tuple
from .pcap_reader import RawPacket


class EtherType:
    IPv4 = 0x0800
    ARP = 0x0806
    IPv6 = 0x86DD


class Protocol:
    ICMP = 1
    TCP = 6
    UDP = 17


class TCPFlags:
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20


@dataclass
class EthernetHeader:
    dest_mac: bytes = b"\x00" * 6
    src_mac: bytes = b"\x00" * 6
    ether_type: int = 0


@dataclass
class IPv4Header:
    version_ihl: int = 0
    tos: int = 0
    total_length: int = 0
    identification: int = 0
    flags_fragment: int = 0
    ttl: int = 0
    protocol: int = 0
    checksum: int = 0
    src_ip: int = 0
    dest_ip: int = 0


@dataclass
class TCPHeader:
    src_port: int = 0
    dest_port: int = 0
    seq_number: int = 0
    ack_number: int = 0
    data_offset: int = 0
    flags: int = 0
    window: int = 0
    checksum: int = 0
    urgent_pointer: int = 0


@dataclass
class UDPHeader:
    src_port: int = 0
    dest_port: int = 0
    length: int = 0
    checksum: int = 0


@dataclass
class ParsedPacket:
    timestamp_sec: int = 0
    timestamp_usec: int = 0
    src_mac: str = ""
    dest_mac: str = ""
    ether_type: int = 0
    has_ip: bool = False
    ip_version: int = 0
    src_ip: str = ""
    dest_ip: str = ""
    protocol: int = 0
    ttl: int = 0
    has_tcp: bool = False
    has_udp: bool = False
    src_port: int = 0
    dest_port: int = 0
    tcp_flags: int = 0
    seq_number: int = 0
    ack_number: int = 0
    payload_length: int = 0
    payload_data: bytes = b""


class PacketParser:
    @staticmethod
    def mac_to_string(mac_bytes: bytes) -> str:
        if len(mac_bytes) < 6:
            return "00:00:00:00:00:00"
        return ":".join(f"{b:02x}" for b in mac_bytes[:6])

    @staticmethod
    def ip_to_string(ip_int: int) -> str:
        # Converts network byte order int (or host order byte sequence) to IP string
        return f"{ip_int & 0xFF}.{(ip_int >> 8) & 0xFF}.{(ip_int >> 16) & 0xFF}.{(ip_int >> 24) & 0xFF}"

    @staticmethod
    def protocol_to_string(proto: int) -> str:
        if proto == Protocol.TCP:
            return "TCP"
        elif proto == Protocol.UDP:
            return "UDP"
        elif proto == Protocol.ICMP:
            return "ICMP"
        return f"Unknown ({proto})"

    @staticmethod
    def tcp_flags_to_string(flags: int) -> str:
        flag_strs = []
        if flags & TCPFlags.SYN:
            flag_strs.append("SYN")
        if flags & TCPFlags.ACK:
            flag_strs.append("ACK")
        if flags & TCPFlags.FIN:
            flag_strs.append("FIN")
        if flags & TCPFlags.RST:
            flag_strs.append("RST")
        if flags & TCPFlags.PSH:
            flag_strs.append("PSH")
        if flags & TCPFlags.URG:
            flag_strs.append("URG")

        if not flag_strs:
            return "NONE"
        return "|".join(flag_strs)

    @staticmethod
    def parse(raw: RawPacket, parsed: ParsedPacket) -> bool:
        data = raw.data
        if len(data) < 14:
            return False

        parsed.timestamp_sec = raw.header.ts_sec
        parsed.timestamp_usec = raw.header.ts_usec

        # Parse Ethernet (14 bytes)
        parsed.dest_mac = PacketParser.mac_to_string(data[0:6])
        parsed.src_mac = PacketParser.mac_to_string(data[6:12])
        parsed.ether_type = struct.unpack(">H", data[12:14])[0]

        offset = 14

        # Only process IPv4 for now
        if parsed.ether_type == EtherType.IPv4:
            if len(data) < offset + 20:
                return False

            parsed.has_ip = True
            version_ihl = data[offset]
            parsed.ip_version = (version_ihl >> 4) & 0x0F
            ihl = version_ihl & 0x0F
            ip_header_len = ihl * 4

            if ip_header_len < 20 or len(data) < offset + ip_header_len:
                return False

            parsed.ttl = data[offset + 8]
            parsed.protocol = data[offset + 9]

            # IP addresses (packed as big endian bytes or read as bytes)
            src_ip_bytes = data[offset + 12 : offset + 16]
            dest_ip_bytes = data[offset + 16 : offset + 20]

            parsed.src_ip = f"{src_ip_bytes[0]}.{src_ip_bytes[1]}.{src_ip_bytes[2]}.{src_ip_bytes[3]}"
            parsed.dest_ip = f"{dest_ip_bytes[0]}.{dest_ip_bytes[1]}.{dest_ip_bytes[2]}.{dest_ip_bytes[3]}"

            offset += ip_header_len

            if parsed.protocol == Protocol.TCP:
                if len(data) < offset + 20:
                    return False

                parsed.has_tcp = True
                parsed.src_port, parsed.dest_port = struct.unpack(">HH", data[offset : offset + 4])
                parsed.seq_number, parsed.ack_number = struct.unpack(">II", data[offset + 4 : offset + 12])

                data_offset_byte = data[offset + 12]
                tcp_header_len = ((data_offset_byte >> 4) & 0x0F) * 4

                parsed.tcp_flags = data[offset + 13]

                if tcp_header_len < 20 or len(data) < offset + tcp_header_len:
                    return False

                payload_offset = offset + tcp_header_len
                if len(data) > payload_offset:
                    parsed.payload_length = len(data) - payload_offset
                    parsed.payload_data = data[payload_offset:]
                else:
                    parsed.payload_length = 0
                    parsed.payload_data = b""

                return True

            elif parsed.protocol == Protocol.UDP:
                if len(data) < offset + 8:
                    return False

                parsed.has_udp = True
                parsed.src_port, parsed.dest_port = struct.unpack(">HH", data[offset : offset + 4])

                payload_offset = offset + 8
                if len(data) > payload_offset:
                    parsed.payload_length = len(data) - payload_offset
                    parsed.payload_data = data[payload_offset:]
                else:
                    parsed.payload_length = 0
                    parsed.payload_data = b""

                return True

            return True

        return True
