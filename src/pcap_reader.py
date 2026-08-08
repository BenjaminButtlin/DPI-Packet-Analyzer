import struct
from dataclasses import dataclass, field
from typing import Optional, BinaryIO

PCAP_MAGIC_SAME = 0xa1b2c3d4
PCAP_MAGIC_SWAPPED = 0xd4c3b2a1


@dataclass
class PcapGlobalHeader:
    magic_number: int = 0
    version_major: int = 0
    version_minor: int = 0
    thiszone: int = 0
    sigfigs: int = 0
    snaplen: int = 0
    network: int = 0


@dataclass
class PcapPacketHeader:
    ts_sec: int = 0
    ts_usec: int = 0
    incl_len: int = 0
    orig_len: int = 0


@dataclass
class RawPacket:
    header: PcapPacketHeader = field(default_factory=PcapPacketHeader)
    data: bytes = b""


class PcapReader:
    def __init__(self):
        self._file: Optional[BinaryIO] = None
        self._global_header = PcapGlobalHeader()
        self._needs_byte_swap = False
        self._is_open = False

    def open(self, filename: str) -> bool:
        try:
            self._file = open(filename, 'rb')
        except IOError as e:
            print(f"[PcapReader] Error opening file '{filename}': {e}")
            return False

        header_bytes = self._file.read(24)
        if len(header_bytes) < 24:
            print("[PcapReader] Error: File too small to contain PCAP global header")
            self.close()
            return False

        # Try native / little-endian first
        magic = struct.unpack('<I', header_bytes[0:4])[0]
        if magic == PCAP_MAGIC_SAME:
            self._needs_byte_swap = False
            fmt = '<IHHIIII'
        elif magic == PCAP_MAGIC_SWAPPED:
            self._needs_byte_swap = True
            fmt = '>IHHIIII'
        else:
            # Check big-endian magic
            magic_be = struct.unpack('>I', header_bytes[0:4])[0]
            if magic_be == PCAP_MAGIC_SAME:
                self._needs_byte_swap = False
                fmt = '>IHHIIII'
            elif magic_be == PCAP_MAGIC_SWAPPED:
                self._needs_byte_swap = True
                fmt = '<IHHIIII'
            else:
                print(f"[PcapReader] Error: Invalid PCAP magic number 0x{magic:08x}")
                self.close()
                return False

        unpacked = struct.unpack(fmt, header_bytes)
        self._global_header = PcapGlobalHeader(
            magic_number=unpacked[0],
            version_major=unpacked[1],
            version_minor=unpacked[2],
            thiszone=unpacked[3],
            sigfigs=unpacked[4],
            snaplen=unpacked[5],
            network=unpacked[6]
        )

        self._is_open = True
        return True

    def read_next_packet(self, packet: RawPacket) -> bool:
        if not self._is_open or self._file is None:
            return False

        hdr_bytes = self._file.read(16)
        if len(hdr_bytes) < 16:
            return False  # EOF or partial header

        fmt = '>IIII' if self._needs_byte_swap else '<IIII'
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(fmt, hdr_bytes)

        packet.header.ts_sec = ts_sec
        packet.header.ts_usec = ts_usec
        packet.header.incl_len = incl_len
        packet.header.orig_len = orig_len

        packet.data = self._file.read(incl_len)
        if len(packet.data) < incl_len:
            print("[PcapReader] Warning: Truncated packet read")
            return False

        return True

    def close(self):
        if self._file:
            self._file.close()
            self._file = None
        self._is_open = False

    def get_global_header(self) -> PcapGlobalHeader:
        return self._global_header

    def is_open(self) -> bool:
        return self._is_open

    def needs_byte_swap(self) -> bool:
        return self._needs_byte_swap
