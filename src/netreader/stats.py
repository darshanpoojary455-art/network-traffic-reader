"""Traffic analytics aggregator and JSON / CSV exporters."""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Optional, Union

from .decoder import lookup_service
from .models import PacketRecord

PathLike = Union[str, Path]


class TrafficStats:
    """Streaming traffic statistics collector."""

    def __init__(self) -> None:
        self.total_packets = 0
        self.total_bytes = 0
        self.first_timestamp: Optional[float] = None
        self.last_timestamp: Optional[float] = None
        self.protocols: Counter[str] = Counter()
        self.protocol_bytes: Counter[str] = Counter()
        self.network_protocols: Counter[str] = Counter()
        self.src_ips: Counter[str] = Counter()
        self.dst_ips: Counter[str] = Counter()
        self.host_bytes: Counter[str] = Counter()
        self.dst_ports: Counter[int] = Counter()
        self.tcp_flags: Counter[str] = Counter()
        self.dns_queries: Counter[str] = Counter()
        self.http_hosts: Counter[str] = Counter()
        self.tls_snis: Counter[str] = Counter()
        self.conversations: Counter[tuple[str, str, str]] = Counter()
        self.conversation_bytes: Counter[tuple[str, str, str]] = Counter()

    def add(self, packet: PacketRecord) -> None:
        self.total_packets += 1
        self.total_bytes += packet.length

        if self.first_timestamp is None or packet.timestamp < self.first_timestamp:
            self.first_timestamp = packet.timestamp
        if self.last_timestamp is None or packet.timestamp > self.last_timestamp:
            self.last_timestamp = packet.timestamp

        self.protocols[packet.protocol] += 1
        self.protocol_bytes[packet.protocol] += packet.length
        self.network_protocols[packet.network_proto] += 1

        if packet.src_ip:
            self.src_ips[packet.src_ip] += 1
            self.host_bytes[packet.src_ip] += packet.length
        if packet.dst_ip:
            self.dst_ips[packet.dst_ip] += 1
            self.host_bytes[packet.dst_ip] += packet.length

        if packet.src_ip and packet.dst_ip:
            key = (packet.src_ip, packet.dst_ip, packet.protocol)
            self.conversations[key] += 1
            self.conversation_bytes[key] += packet.length

        if packet.dst_port is not None:
            self.dst_ports[packet.dst_port] += 1

        for flag in packet.tcp_flags:
            self.tcp_flags[flag] += 1

        dns = packet.details.get("dns")
        if isinstance(dns, dict):
            for q in dns.get("questions", []):
                name = q.get("name")
                if name:
                    self.dns_queries[name] += 1

        http = packet.details.get("http")
        if isinstance(http, dict) and http.get("host"):
            self.http_hosts[http["host"]] += 1

        tls = packet.details.get("tls")
        if isinstance(tls, dict) and tls.get("sni"):
            self.tls_snis[tls["sni"]] += 1

    def update(self, packets: Iterable[PacketRecord]) -> "TrafficStats":
        for pkt in packets:
            self.add(pkt)
        return self

    @property
    def duration_seconds(self) -> float:
        if self.first_timestamp is None or self.last_timestamp is None:
            return 0.0
        return max(0.0, self.last_timestamp - self.first_timestamp)

    def summary(self, *, top_n: int = 8) -> dict[str, Any]:
        duration = self.duration_seconds
        avg_packet_size = (self.total_bytes / self.total_packets) if self.total_packets else 0.0
        pps = (self.total_packets / duration) if duration > 0 else float(self.total_packets)
        bps = (self.total_bytes / duration) if duration > 0 else float(self.total_bytes)

        protocol_rows = []
        for proto, count in self.protocols.most_common():
            pct = (count / self.total_packets * 100.0) if self.total_packets else 0.0
            protocol_rows.append(
                {
                    "protocol": proto,
                    "packets": count,
                    "bytes": self.protocol_bytes[proto],
                    "percent": round(pct, 1),
                }
            )

        top_conversations = []
        for (src, dst, proto), count in self.conversations.most_common(top_n):
            top_conversations.append(
                {
                    "src_ip": src,
                    "dst_ip": dst,
                    "protocol": proto,
                    "packets": count,
                    "bytes": self.conversation_bytes[(src, dst, proto)],
                }
            )

        top_ports = []
        for port, count in self.dst_ports.most_common(top_n):
            top_ports.append(
                {
                    "port": port,
                    "service": lookup_service(port) or "unknown",
                    "packets": count,
                }
            )

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "duration_seconds": round(duration, 4),
            "avg_packet_bytes": round(avg_packet_size, 1),
            "packets_per_second": round(pps, 2),
            "bytes_per_second": round(bps, 2),
            "protocols": protocol_rows,
            "network_protocols": dict(self.network_protocols.most_common()),
            "top_sources": [{"ip": ip, "packets": c} for ip, c in self.src_ips.most_common(top_n)],
            "top_destinations": [{"ip": ip, "packets": c} for ip, c in self.dst_ips.most_common(top_n)],
            "top_conversations": top_conversations,
            "top_dst_ports": top_ports,
            "tcp_flags": dict(self.tcp_flags.most_common()),
            "dns_queries": [{"domain": d, "count": c} for d, c in self.dns_queries.most_common(top_n)],
            "http_hosts": [{"host": h, "count": c} for h, c in self.http_hosts.most_common(top_n)],
            "tls_snis": [{"sni": s, "count": c} for s, c in self.tls_snis.most_common(top_n)],
        }


def export_json(
    packets: Iterable[PacketRecord],
    output_path: PathLike,
    *,
    include_summary: bool = True,
    include_hex: bool = False,
) -> int:
    """Export decoded packets (and optional summary) to a JSON file."""
    pkt_list = list(packets)
    payload: dict[str, Any] = {
        "packets": [pkt.to_dict(include_hex=include_hex) for pkt in pkt_list],
    }
    if include_summary:
        stats = TrafficStats().update(pkt_list)
        payload["summary"] = stats.summary()

    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return len(pkt_list)


def export_csv(packets: Iterable[PacketRecord], output_path: PathLike) -> int:
    """Export decoded packets to a flat CSV spreadsheet."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "index",
        "timestamp",
        "time",
        "protocol",
        "network_proto",
        "transport_proto",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "length",
        "ttl",
        "tcp_flags",
        "info",
    ]
    count = 0
    with dest.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for pkt in packets:
            writer.writerow(
                {
                    "index": pkt.index,
                    "timestamp": round(pkt.timestamp, 6),
                    "time": pkt.iso_time,
                    "protocol": pkt.protocol,
                    "network_proto": pkt.network_proto,
                    "transport_proto": pkt.transport_proto,
                    "src_ip": pkt.src_ip,
                    "src_port": "" if pkt.src_port is None else pkt.src_port,
                    "dst_ip": pkt.dst_ip,
                    "dst_port": "" if pkt.dst_port is None else pkt.dst_port,
                    "length": pkt.length,
                    "ttl": "" if pkt.ttl is None else pkt.ttl,
                    "tcp_flags": ",".join(pkt.tcp_flags),
                    "info": pkt.info,
                }
            )
            count += 1
    return count
