import struct
from typing import Optional


class SNIExtractor:
    @staticmethod
    def is_tls_client_hello(payload: bytes, length: int) -> bool:
        if length < 43:
            return False
        # Record Type: Handshake (0x16)
        if payload[0] != 0x16:
            return False
        # Handshake Type: Client Hello (0x01)
        if payload[5] != 0x01:
            return False
        return True

    @staticmethod
    def extract(payload: bytes, length: int) -> Optional[str]:
        if not SNIExtractor.is_tls_client_hello(payload, length):
            return None

        try:
            offset = 43  # Skip TLS Record Header(5) + Handshake Header(4) + Version(2) + Random(32)

            if offset >= length:
                return None

            # Skip Session ID
            session_len = payload[offset]
            offset += 1 + session_len

            if offset + 2 > length:
                return None

            # Skip Cipher Suites
            cipher_len = struct.unpack(">H", payload[offset : offset + 2])[0]
            offset += 2 + cipher_len

            if offset + 1 > length:
                return None

            # Skip Compression Methods
            comp_len = payload[offset]
            offset += 1 + comp_len

            if offset + 2 > length:
                return None

            # Extensions Length
            ext_len = struct.unpack(">H", payload[offset : offset + 2])[0]
            offset += 2

            ext_end = min(length, offset + ext_len)

            while offset + 4 <= ext_end:
                ext_type = struct.unpack(">H", payload[offset : offset + 2])[0]
                ext_data_len = struct.unpack(">H", payload[offset + 2 : offset + 4])[0]
                offset += 4

                if ext_type == 0x0000:  # Server Name Indication
                    if offset + 5 > ext_end:
                        return None

                    # SNI Extension Structure:
                    # 2 bytes: SNI List Length
                    # 1 byte:  SNI Type (0 = Host Name)
                    # 2 bytes: SNI Length
                    # N bytes: Host Name String
                    sni_type = payload[offset + 2]
                    sni_len = struct.unpack(">H", payload[offset + 3 : offset + 5])[0]

                    if sni_type == 0 and offset + 5 + sni_len <= ext_end:
                        return payload[offset + 5 : offset + 5 + sni_len].decode("ascii", errors="ignore")

                offset += ext_data_len

        except Exception:
            return None

        return None


class HTTPHostExtractor:
    @staticmethod
    def is_http_request(payload: bytes, length: int) -> bool:
        if length < 10:
            return False
        methods = [b"GET ", b"POST", b"PUT ", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH"]
        return any(payload.startswith(m) for m in methods)

    @staticmethod
    def extract(payload: bytes, length: int) -> Optional[str]:
        if not HTTPHostExtractor.is_http_request(payload, length):
            return None

        try:
            # Case insensitive search for "Host: "
            lowered = payload.lower()
            idx = lowered.find(b"host:")
            if idx == -1:
                return None

            start = idx + 5
            # Skip leading spaces
            while start < length and payload[start:start + 1] in (b" ", b"\t"):
                start += 1

            end = start
            while end < length and payload[end:end + 1] not in (b"\r", b"\n"):
                end += 1

            host_bytes = payload[start:end].strip()
            # Remove port if present (e.g. example.com:80)
            if b":" in host_bytes:
                host_bytes = host_bytes.split(b":")[0]

            if host_bytes:
                return host_bytes.decode("ascii", errors="ignore")
        except Exception:
            return None

        return None


class DNSExtractor:
    @staticmethod
    def is_dns_query(payload: bytes, length: int) -> bool:
        if length < 12:
            return False
        flags = struct.unpack(">H", payload[2:4])[0]
        qr = (flags >> 15) & 0x01
        qdcount = struct.unpack(">H", payload[4:6])[0]
        return qr == 0 and qdcount > 0

    @staticmethod
    def extract_query(payload: bytes, length: int) -> Optional[str]:
        if not DNSExtractor.is_dns_query(payload, length):
            return None

        try:
            offset = 12
            labels = []
            while offset < length:
                label_len = payload[offset]
                if label_len == 0:
                    break
                offset += 1
                if offset + label_len > length:
                    return None
                label = payload[offset : offset + label_len].decode("ascii", errors="ignore")
                labels.append(label)
                offset += label_len

            if labels:
                return ".".join(labels)
        except Exception:
            return None

        return None


class QUICSNIExtractor:
    @staticmethod
    def is_quic_initial(payload: bytes, length: int) -> bool:
        if length < 20:
            return False
        # Long header indicator in QUIC
        return (payload[0] & 0x80) != 0

    @staticmethod
    def extract(payload: bytes, length: int) -> Optional[str]:
        # Simple heuristic search for SNI string patterns inside QUIC initial payload
        if not QUICSNIExtractor.is_quic_initial(payload, length):
            return None
        return None
