# Network Traffic Reader (`netreader`)

A simple, functioning, **zero-dependency** Python network traffic reader, `.pcap` packet analyzer, live traffic monitor, and interactive local Web Dashboard.

Built with **100% Python Standard Library** (Python 3.9+) — no `scapy`, no `Npcap`, no external `pip` packages required to inspect traffic, monitor live bandwidth, or run the web UI.

---

## Key Features

- **Pure-Python Multi-Layer Packet Decoder**
  - **Layer 2 (Link):** Ethernet II, 802.1Q VLAN tags, Raw IP, BSD Loopback, Linux SLL
  - **Layer 3 (Network):** IPv4, IPv6, ARP
  - **Layer 4 (Transport):** TCP (flags, seq/ack, window), UDP, ICMP, ICMPv6
  - **Layer 7 (Application):** DNS (queries, answers, RFC 1035 name decompression), HTTP/1.x (method, path, status, headers), TLS ClientHello (**SNI hostname** & TLS 1.3 detection), SSH banner, NTP, QUIC
- **Standard `.pcap` Reader, Writer & Sample Generator**
  - Reads little-endian and big-endian `libpcap` files (microsecond & nanosecond precision)
  - Writes Wireshark-compatible `.pcap` captures
  - Includes a built-in realistic multi-protocol sample generator (`samples/demo_traffic.pcap`)
- **Non-Privileged Live Traffic Monitor (`monitor`)**
  - Works **without Administrator/root rights**
  - Shows live per-interface RX/TX bandwidth rates and active TCP/UDP connections with owning PID/process/service (Windows `iphlpapi.dll` via `ctypes`, Linux `/proc/net`, macOS `netstat`)
- **Live Raw-Socket Packet Capture (`capture`)**
  - Live sniffing on Windows (`SIO_RCVALL`) and Linux (`AF_PACKET`) when run with Administrator/root privileges, with optional live `.pcap` recording
- **Interactive Local Web Dashboard (`web`)**
  - Offline dark-mode UI with real-time packet search & protocol filtering, click-to-inspect layer breakdown + hex/ASCII dump, visual traffic analytics, drag-and-drop `.pcap` upload, and auto-refreshing live host bandwidth monitor
- **Filtering, Analytics & Export**
  - Filter by protocol, host/src/dst IP, port, packet length, or free-text search
  - Export filtered packets and summary statistics to **JSON** or **CSV**

---

## Quick Start

Clone the repository and run immediately — zero installation required:

```bash
git clone https://github.com/darshanpoojary455-art/network-traffic-reader.git
cd network-traffic-reader

# 1. Read the included sample capture with a traffic summary
python netreader.py read samples/demo_traffic.pcap --summary

# 2. Monitor live network bandwidth & active connections (no admin required)
python netreader.py monitor

# 3. Launch the interactive Web Dashboard at http://127.0.0.1:8765
python netreader.py web
```

### Optional Editable Install

Install the `netreader` CLI command globally or in a virtual environment:

```bash
pip install -e .
netreader read samples/demo_traffic.pcap --summary
```

---

## CLI Examples

### Read & Filter a `.pcap` File

```bash
# Show only DNS and TLS packets
python netreader.py read samples/demo_traffic.pcap --proto dns,tls

# Inspect HTTP packets with full layer details and raw Hex/ASCII dump
python netreader.py read samples/demo_traffic.pcap --proto http --verbose --hex

# Filter by host or port and export to JSON and CSV
python netreader.py read samples/demo_traffic.pcap --port 443 --export-json tls.json --export-csv tls.csv
```

### Traffic Analytics Summary

```bash
python netreader.py summary samples/demo_traffic.pcap
python netreader.py summary samples/demo_traffic.pcap --json
```

Sample output:

```text
=== NETWORK TRAFFIC SUMMARY ===
Packets: 35   Total Size: 3.0 KB   Avg Size: 88.0 B   Duration: 0.800s   Rate: 43.75 pkt/s (3.8 KB/s)

Protocol Breakdown:
  TCP         10 pkts ( 28.6%)      540 B  ████████████████████████
  DNS          8 pkts ( 22.9%)      704 B  ███████████████████
  TLS          4 pkts ( 11.4%)      783 B  █████████
  ICMP         4 pkts ( 11.4%)      224 B  █████████
  ARP          2 pkts (  5.7%)       84 B  ████
  HTTP         2 pkts (  5.7%)      334 B  ████
  ICMPv6       2 pkts (  5.7%)      136 B  ████
  SSH          1 pkts (  2.9%)       75 B  ██
  NTP          1 pkts (  2.9%)       90 B  ██
  QUIC         1 pkts (  2.9%)      111 B  ██

DNS Domains Observed:
  api.github.com (2), example.com (2), docs.python.org (2), cloudflare.com (2)

TLS SNI Hostnames:
  api.github.com (1), docs.python.org (1)

HTTP Hosts:
  example.com (1)
```

### Live Bandwidth & Socket Monitor (No Admin Required)

```bash
# Single snapshot
python netreader.py monitor

# Continuous live updates every 2 seconds, TCP established connections only
python netreader.py monitor --interval 2 --iterations 0 --proto tcp --state ESTABLISHED
```

### Live Raw Packet Capture (Requires Administrator / `sudo`)

```bash
# Windows (Administrator terminal) or Linux (sudo)
python netreader.py capture --count 50 --output live_capture.pcap --summary

# Sniff only DNS & TLS traffic for 15 seconds
python netreader.py capture --duration 15 --proto dns,tls
```

### Web Dashboard

```bash
# Preload any .pcap file and open in your browser
python netreader.py web --pcap samples/demo_traffic.pcap --port 8765
```

---

## Project Structure

```text
network-traffic-reader/
├── netreader.py                # Zero-install CLI launcher
├── pyproject.toml              # Package metadata & `netreader` console entrypoint
├── samples/
│   └── demo_traffic.pcap       # Realistic multi-protocol demo capture (35 packets)
├── src/netreader/
│   ├── models.py               # PacketRecord, ConnectionInfo, InterfaceStats dataclasses
│   ├── decoder.py              # L2–L7 pure-Python protocol decoder + hex/ASCII dump
│   ├── pcap.py                 # libpcap binary reader/writer + sample capture builder
│   ├── capture.py              # Live raw-socket sniffer (Windows SIO_RCVALL / Linux AF_PACKET)
│   ├── monitor.py              # Non-privileged live bandwidth & socket monitor
│   ├── filters.py              # Composable packet filter engine
│   ├── stats.py                # Streaming analytics + JSON/CSV exporters
│   ├── display.py              # ANSI terminal tables, summary charts & verbose views
│   ├── web.py                  # Zero-dependency local HTTP server & web dashboard
│   └── cli.py                  # Argparse CLI commands
└── tests/
    ├── test_decoder.py         # Protocol decoder unit tests
    ├── test_pcap.py            # PCAP format & endianness round-trip tests
    ├── test_filters_stats.py   # Filtering, stats & export tests
    └── test_cli_and_web.py     # CLI integration & Web API tests
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
