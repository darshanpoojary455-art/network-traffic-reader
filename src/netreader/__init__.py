"""Network Traffic Reader — a lightweight, zero-dependency Python network analyzer."""

from __future__ import annotations

__version__ = "1.0.0"

from .decoder import (
    LINKTYPE_ETHERNET,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_LOOP,
    LINKTYPE_NULL,
    LINKTYPE_RAW,
    decode_packet,
    format_hex_dump,
)
from .models import ConnectionInfo, InterfaceStats, PacketRecord
from .pcap import PcapWriter, generate_sample_pcap, iter_pcap, read_pcap

__all__ = [
    "__version__",
    "LINKTYPE_ETHERNET",
    "LINKTYPE_LINUX_SLL",
    "LINKTYPE_LOOP",
    "LINKTYPE_NULL",
    "LINKTYPE_RAW",
    "ConnectionInfo",
    "InterfaceStats",
    "PacketRecord",
    "PcapWriter",
    "decode_packet",
    "format_hex_dump",
    "generate_sample_pcap",
    "iter_pcap",
    "read_pcap",
]
