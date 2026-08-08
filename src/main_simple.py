#!/usr/bin/env python3
"""
Simple single-threaded test script.
Equivalent to src/main_simple.cpp
"""

import sys
from .pcap_reader import PcapReader, RawPacket
from .packet_parser import PacketParser, ParsedPacket
from .sni_extractor import SNIExtractor


def main():
    argv = sys.argv
    if len(argv) < 2:
        print(f"Usage: {argv[0]} <pcap_file>", file=sys.stderr)
        sys.exit(1)

    reader = PcapReader()
    if not reader.open(argv[1]):
        sys.exit(1)

    raw = RawPacket()
    parsed = ParsedPacket()
    count = 0
    tls_count = 0

    print("Processing packets...")

    while reader.read_next_packet(raw):
        count += 1

        if not PacketParser.parse(raw, parsed):
            continue

        if not parsed.has_ip:
            continue

        output_line = f"Packet {count}: {parsed.src_ip}:{parsed.src_port} -> {parsed.dest_ip}:{parsed.dest_port}"

        if parsed.has_tcp and parsed.dest_port == 443 and parsed.payload_length > 0:
            payload_offset = 14
            ip_ihl = raw.data[14] & 0x0F
            payload_offset += ip_ihl * 4
            tcp_offset = (raw.data[payload_offset + 12] >> 4) & 0x0F
            payload_offset += tcp_offset * 4

            if payload_offset < len(raw.data):
                payload_len = len(raw.data) - payload_offset
                sni = SNIExtractor.extract(raw.data[payload_offset:], payload_len)
                if sni:
                    output_line += f" [SNI: {sni}]"
                    tls_count += 1

        print(output_line)

    print(f"\nTotal packets: {count}")
    print(f"SNI extracted: {tls_count}")

    reader.close()


if __name__ == '__main__':
    main()
