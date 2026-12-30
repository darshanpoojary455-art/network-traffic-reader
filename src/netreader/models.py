"""Core data models for packets, active connections, and interface counters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass
class PacketRecord:
    """Normalized representation of a single decoded network packet."""

    index: int
    timestamp: float
    length: int
    captured_length: int
    link_type: int = 1
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    network_proto: str = "UNKNOWN"
    src_ip: str = ""
    dst_ip: str = ""
    ttl: Optional[int] = None
    transport_proto: str = ""
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: tuple[str, ...] = ()
    app_proto: Optional[str] = None
    protocol: str = "UNKNOWN"
    info: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    raw_data: bytes = field(default=b"", repr=False)

    @property
    def iso_time(self) -> str:
        """UTC ISO-8601 timestamp with millisecond precision."""
        dt = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    @property
    def short_time(self) -> str:
        """Compact HH:MM:SS.mmm time string for table displays."""
        dt = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        return dt.strftime("%H:%M:%S.%f")[:-3]

    @property
    def src_endpoint(self) -> str:
        """Formatted source address with optional port."""
        host = self.src_ip or self.src_mac or "unknown"
        if self.src_port is not None:
            if ":" in host and not host.startswith("["):
                return f"[{host}]:{self.src_port}"
            return f"{host}:{self.src_port}"
        return host

    @property
    def dst_endpoint(self) -> str:
        """Formatted destination address with optional port."""
        host = self.dst_ip or self.dst_mac or "unknown"
        if self.dst_port is not None:
            if ":" in host and not host.startswith("["):
                return f"[{host}]:{self.dst_port}"
            return f"{host}:{self.dst_port}"
        return host

    def to_dict(self, *, include_hex: bool = False) -> dict[str, Any]:
        """Serialize packet metadata for JSON export or web API responses."""
        payload: dict[str, Any] = {
            "index": self.index,
            "timestamp": round(self.timestamp, 6),
            "time": self.iso_time,
            "short_time": self.short_time,
            "length": self.length,
            "captured_length": self.captured_length,
            "link_type": self.link_type,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "network_proto": self.network_proto,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_endpoint": self.src_endpoint,
            "dst_endpoint": self.dst_endpoint,
            "ttl": self.ttl,
            "transport_proto": self.transport_proto,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "tcp_flags": list(self.tcp_flags),
            "app_proto": self.app_proto,
            "protocol": self.protocol,
            "info": self.info,
            "details": self.details,
        }
        if include_hex:
            payload["raw_hex"] = self.raw_data.hex()
        return payload


@dataclass
class ConnectionInfo:
    """Snapshot of a live TCP or UDP socket connection on the local host."""

    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    pid: Optional[int] = None
    process_name: str = ""
    service: str = ""

    @property
    def local_endpoint(self) -> str:
        if ":" in self.local_ip and not self.local_ip.startswith("["):
            return f"[{self.local_ip}]:{self.local_port}"
        return f"{self.local_ip}:{self.local_port}"

    @property
    def remote_endpoint(self) -> str:
        if not self.remote_ip or self.remote_ip in ("0.0.0.0", "::", "*"):
            return "*:*" if self.remote_port == 0 else f"*:{self.remote_port}"
        if ":" in self.remote_ip and not self.remote_ip.startswith("["):
            return f"[{self.remote_ip}]:{self.remote_port}"
        return f"{self.remote_ip}:{self.remote_port}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "local_endpoint": self.local_endpoint,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "remote_endpoint": self.remote_endpoint,
            "state": self.state,
            "pid": self.pid,
            "process_name": self.process_name,
            "service": self.service,
        }


@dataclass
class InterfaceStats:
    """Network interface byte/packet counters and computed throughput rates."""

    index: int
    name: str
    status: str
    speed_bps: int = 0
    mtu: int = 0
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    rx_errors: int = 0
    tx_errors: int = 0
    rx_rate_bps: float = 0.0
    tx_rate_bps: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "status": self.status,
            "speed_bps": self.speed_bps,
            "mtu": self.mtu,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "rx_packets": self.rx_packets,
            "tx_packets": self.tx_packets,
            "rx_errors": self.rx_errors,
            "tx_errors": self.tx_errors,
            "rx_rate_bps": round(self.rx_rate_bps, 2),
            "tx_rate_bps": round(self.tx_rate_bps, 2),
        }
