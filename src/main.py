#!/usr/bin/env python3
"""
Packet Analyzer CLI Tool.
Equivalent to src/main.cpp
"""

import sys
import time
from .pcap_reader import PcapReader, RawPacket
from .packet_parser import PacketParser, ParsedPacket, EtherType


def print_packet_summary(pkt: ParsedPacket, packet_num: int):
    formatted_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(pkt.timestamp_sec))

    print(f"\n========== Packet #{packet_num} ==========")
    print(f"Time: {formatted_time}.{pkt.timestamp_usec:06d}")

    # Ethernet layer
    print("\n[Ethernet]")
    print(f"  Source MAC:      {pkt.src_mac}")
    print(f"  Destination MAC: {pkt.dest_mac}")
    ether_str = ""
    if pkt.ether_type == EtherType.IPv4:
        ether_str = " (IPv4)"
    elif pkt.ether_type == EtherType.IPv6:
        ether_str = " (IPv6)"
    elif pkt.ether_type == EtherType.ARP:
        ether_str = " (ARP)"
    print(f"  EtherType:       0x{pkt.ether_type:04x}{ether_str}")

    # IP layer
    if pkt.has_ip:
        print(f"\n[IPv{pkt.ip_version}]")
        print(f"  Source IP:      {pkt.src_ip}")
        print(f"  Destination IP: {pkt.dest_ip}")
        print(f"  Protocol:       {PacketParser.protocol_to_string(pkt.protocol)}")
        print(f"  TTL:            {pkt.ttl}")

    # TCP layer
    if pkt.has_tcp:
        print("\n[TCP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")
        print(f"  Sequence Number:  {pkt.seq_number}")
        print(f"  Ack Number:       {pkt.ack_number}")
        print(f"  Flags:            {PacketParser.tcp_flags_to_string(pkt.tcp_flags)}")

    # UDP layer
    if pkt.has_udp:
        print("\n[UDP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")

    # Payload info
    if pkt.payload_length > 0:
        print("\n[Payload]")
        print(f"  Length: {pkt.payload_length} bytes")
        preview_len = min(pkt.payload_length, 32)
        hex_preview = " ".join(f"{b:02x}" for b in pkt.payload_data[:preview_len])
        if pkt.payload_length > 32:
            hex_preview += " ..."
        print(f"  Preview: {hex_preview}")


def print_usage(program_name: str):
    print(f"Usage: {program_name} <pcap_file> [max_packets]\n")
    print("Arguments:")
    print("  pcap_file   - Path to a .pcap file captured by Wireshark")
    print("  max_packets - (Optional) Maximum number of packets to display\n")
    print("Example:")
    print(f"  {program_name} capture.pcap")
    print(f"  {program_name} capture.pcap 10")


def main():
    argv = sys.argv
    print("====================================")
    print("     Packet Analyzer v1.0")
    print("====================================\n")

    if len(argv) < 2:
        print_usage(argv[0])
        sys.exit(1)

    filename = argv[1]
    max_packets = -1

    if len(argv) >= 3:
        max_packets = int(argv[2])

    reader = PcapReader()
    if not reader.open(filename):
        sys.exit(1)

    print("\n--- Reading packets ---\n")

    raw_packet = RawPacket()
    parsed_packet = ParsedPacket()
    packet_count = 0
    parse_errors = 0

    while reader.read_next_packet(raw_packet):
        packet_count += 1

        if PacketParser.parse(raw_packet, parsed_packet):
            print_packet_summary(parsed_packet, packet_count)
        else:
            print(f"Warning: Failed to parse packet #{packet_count}", file=sys.stderr)
            parse_errors += 1

        if max_packets > 0 and packet_count >= max_packets:
            print(f"\n(Stopped after {max_packets} packets)")
            break

    print("\n====================================")
    print("Summary:")
    print(f"  Total packets read:  {packet_count}")
    print(f"  Parse errors:        {parse_errors}")
    print("====================================")

    reader.close()


if __name__ == '__main__':
    main()
