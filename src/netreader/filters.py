"""Composable packet filtering engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Iterator, Optional

from .models import PacketRecord


@dataclass
class PacketFilter:
    """Filter packets by protocol, host IP, port, packet size, or free-text search."""

    protocols: set[str] = field(default_factory=set)
    host: Optional[str] = None
    src_host: Optional[str] = None
    dst_host: Optional[str] = None
    port: Optional[int] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    contains: Optional[str] = None
    min_length: Optional[int] = None
    max_length: Optional[int] = None

    @classmethod
    def from_args(
        cls,
        *,
        protocol: Optional[str] = None,
        host: Optional[str] = None,
        src_host: Optional[str] = None,
        dst_host: Optional[str] = None,
        port: Optional[int] = None,
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
        contains: Optional[str] = None,
        min_length: Optional[int] = None,
        max_length: Optional[int] = None,
    ) -> "PacketFilter":
        proto_set: set[str] = set()
        if protocol:
            for item in protocol.split(","):
                cleaned = item.strip().upper()
                if cleaned:
                    proto_set.add(cleaned)
        return cls(
            protocols=proto_set,
            host=host.strip().lower() if host else None,
            src_host=src_host.strip().lower() if src_host else None,
            dst_host=dst_host.strip().lower() if dst_host else None,
            port=port,
            src_port=src_port,
            dst_port=dst_port,
            contains=contains.strip().lower() if contains else None,
            min_length=min_length,
            max_length=max_length,
        )

    def is_empty(self) -> bool:
        return not any(
            [
                self.protocols,
                self.host,
                self.src_host,
                self.dst_host,
                self.port is not None,
                self.src_port is not None,
                self.dst_port is not None,
                self.contains,
                self.min_length is not None,
                self.max_length is not None,
            ]
        )

    def matches(self, packet: PacketRecord) -> bool:
        if self.protocols:
            candidates = {
                packet.protocol.upper(),
                packet.transport_proto.upper(),
                packet.network_proto.upper(),
                (packet.app_proto or "").upper(),
            }
            if not (self.protocols & candidates):
                return False

        src_ip = packet.src_ip.lower()
        dst_ip = packet.dst_ip.lower()
        if self.host and self.host not in src_ip and self.host not in dst_ip:
            return False
        if self.src_host and self.src_host not in src_ip:
            return False
        if self.dst_host and self.dst_host not in dst_ip:
            return False

        if self.port is not None and packet.src_port != self.port and packet.dst_port != self.port:
            return False
        if self.src_port is not None and packet.src_port != self.src_port:
            return False
        if self.dst_port is not None and packet.dst_port != self.dst_port:
            return False

        if self.min_length is not None and packet.length < self.min_length:
            return False
        if self.max_length is not None and packet.length > self.max_length:
            return False

        if self.contains:
            haystack = " ".join(
                [
                    packet.protocol,
                    packet.network_proto,
                    packet.transport_proto,
                    packet.app_proto or "",
                    packet.src_endpoint,
                    packet.dst_endpoint,
                    packet.info,
                ]
            ).lower()
            if self.contains not in haystack:
                return False

        return True

    def apply(self, packets: Iterable[PacketRecord]) -> Iterator[PacketRecord]:
        for pkt in packets:
            if self.matches(pkt):
                yield pkt
