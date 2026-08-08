# DPI Engine - Deep Packet Inspection System

A Python Deep Packet Inspection engine that analyzes PCAP network traffic by parsing Ethernet, IP, TCP/UDP, HTTP, and TLS packets. It tracks network flows, extracts domains through TLS SNI and HTTP Host headers, classifies applications, and applies configurable blocking rules. The project also includes a multi-threaded processing pipeline using load balancing, flow-aware packet distribution, and thread-safe producer-consumer queues for efficient packet processing.


---

## Features

- **Binary PCAP Reader/Writer**: Reads raw `.pcap` files, parses global & packet headers, handles big/little endian byte swaps.
- **Protocol Parsing**: Manual parsing of Ethernet, IPv4, TCP, and UDP layers using Python's standard `struct` module.
- **Deep Packet Inspection (DPI)**:
  - TLS Client Hello SNI (Server Name Indication) extraction.
  - HTTP Host header extraction.
  - DNS Query domain extraction.
- **Rule Engine**: IP blacklisting, Application blacklisting, Wildcard domain blacklisting (`*.facebook.com`), and Port filtering.
- **Multi-threaded Architecture**:
  - **Reader Thread**: Ingests packets from PCAP file.
  - **Load Balancer Threads**: Consistent 5-tuple hash distribution.
  - **Fast Path Threads**: Concurrent flow classification, rule checking, and payload inspection.
  - **Output Writer Thread**: Writes forwarded packets to an output `.pcap` file.

---

## File Structure

```
Packet_analyzer_python/
├── src/
│   ├── __init__.py
│   ├── types.py               # Data structures (FiveTuple, AppType, DPIStats, Connection)
│   ├── pcap_reader.py         # Binary PCAP file reader/writer
│   ├── packet_parser.py       # Ethernet, IPv4, TCP, UDP header parser
│   ├── sni_extractor.py       # TLS SNI, HTTP Host, DNS query extraction
│   ├── rule_manager.py        # Thread-safe rule management & matching
│   ├── connection_tracker.py  # Flow table & connection state tracking
│   ├── thread_safe_queue.py   # Thread-safe queue wrapper
│   ├── load_balancer.py       # Load Balancer worker threads & consistent hashing
│   ├── fast_path.py           # Fast Path worker threads & DPI processing
│   ├── dpi_engine.py          # System orchestrator
│   ├── main_working.py        # Single-threaded CLI tool
│   ├── dpi_mt.py              # Multi-threaded CLI tool
│   ├── main_dpi.py            # Multi-threaded DPIEngine CLI tool
│   ├── main.py                # Packet analyzer CLI tool
│   └── main_simple.py         # Simple test CLI tool
├── generate_test_pcap.py      # Test PCAP generator
├── requirements.txt           # Standard library only
└── README.md                  # Documentation
```

---

## Quick Start & Execution

### 1. Generate Test PCAP Data
```bash
python generate_test_pcap.py
```
This generates `test_dpi.pcap` containing TLS Client Hello packets (YouTube, Facebook, Google, etc.), HTTP requests, DNS queries, and traffic from a blocked IP.

---

### 2. Single-Threaded DPI Engine (`main_working.py`)
```bash
python -m src.main_working test_dpi.pcap output_single.pcap --block-app YouTube --block-ip 192.168.1.50
```

---

### 3. Multi-Threaded DPI Engine (`dpi_mt.py`)
```bash
python -m src.dpi_mt test_dpi.pcap output_mt.pcap --block-app YouTube --block-ip 192.168.1.50 --lbs 2 --fps 2
```

---

### 4. Multi-Threaded Engine Entry (`main_dpi.py`)
```bash
python -m src.main_dpi test_dpi.pcap output_dpi.pcap --block-app Facebook --block-domain *.youtube.com
```

---

### 5. Packet Analyzer Tool (`main.py`)
```bash
python -m src.main test_dpi.pcap 10
```

---

## Requirements

- **Python 3.8+**
- **Standard Library Only**
