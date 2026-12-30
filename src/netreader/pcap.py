"""Standard libpcap (.pcap) binary reader, writer, and realistic sample generator.

Supports little-endian and big-endian .pcap files with both microsecond and
nanosecond timestamp precision. Generated files are Wireshark-compatible.
"""

from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator, Optional, Union

from .decoder import (
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    LINKTYPE_ETHERNET,
    decode_packet,
)
from .models import PacketRecord

# PCAP Global Header magic numbers
MAGIC_LE_US = b"\xd4\xc3\xb2\xa1"  # 0xa1b2c3d4 in little-endian
MAGIC_BE_US = b"\xa1\xb2\xc3\xd4"  # 0xa1b2c3d4 in big-endian
MAGIC_LE_NS = b"\x4d\x3c\xb2\xa1"  # 0xa1b23c4d in little-endian (nanosecond)
MAGIC_BE_NS = b"\xa1\xb2\x3c\x4d"  # 0xa1b23c4d in big-endian (nanosecond)

PathLike = Union[str, Path]


@dataclass(frozen=True)
class PcapHeader:
    """Parsed 24-byte libpcap global header."""

    endian: str  # "<" or ">"
    nanosecond: bool
    version_major: int
    version_minor: int
    snaplen: int
    link_type: int


class PcapFormatError(ValueError):
    """Raised when a file does not have a valid libpcap header."""


def read_pcap_header(stream: BinaryIO) -> PcapHeader:
    """Read and validate the 24-byte libpcap global header."""
    raw = stream.read(24)
    if len(raw) < 24:
        raise PcapFormatError("File is too small to be a valid PCAP capture (< 24 bytes).")

    magic = raw[:4]
    if magic == MAGIC_LE_US:
        endian, nanosecond = "<", False
    elif magic == MAGIC_BE_US:
        endian, nanosecond = ">", False
    elif magic == MAGIC_LE_NS:
        endian, nanosecond = "<", True
    elif magic == MAGIC_BE_NS:
        endian, nanosecond = ">", True
    elif magic == b"\x0a\x0d\x0d\x0a":
        raise PcapFormatError(
            "PCAPNG format detected. Convert to classic libpcap (.pcap) via `tshark -F pcap` or Wireshark."
        )
    else:
        raise PcapFormatError(f"Unrecognized PCAP magic bytes: {magic.hex()}")

    ver_major, ver_minor, _thiszone, _sigfigs, snaplen, link_type = struct.unpack(
        f"{endian}HHiiii", raw[4:24]
    )
    return PcapHeader(
        endian=endian,
        nanosecond=nanosecond,
        version_major=ver_major,
        version_minor=ver_minor,
        snaplen=snaplen,
        link_type=link_type,
    )


def iter_pcap_raw(path: PathLike) -> Iterator[tuple[float, int, int, bytes]]:
    """Stream raw packet tuples `(timestamp, orig_len, link_type, raw_bytes)` from a .pcap file."""
    with Path(path).open("rb") as fh:
        header = read_pcap_header(fh)
        rec_struct = struct.Struct(f"{header.endian}IIII")
        subsec_divisor = 1_000_000_000.0 if header.nanosecond else 1_000_000.0

        while True:
            rec_hdr = fh.read(16)
            if not rec_hdr:
                break
            if len(rec_hdr) < 16:
                break
            ts_sec, ts_subsec, incl_len, orig_len = rec_struct.unpack(rec_hdr)
            raw_pkt = fh.read(incl_len)
            if len(raw_pkt) < incl_len:
                break
            timestamp = ts_sec + (ts_subsec / subsec_divisor)
            yield timestamp, orig_len, header.link_type, raw_pkt


def iter_pcap(path: PathLike) -> Iterator[PacketRecord]:
    """Stream decoded PacketRecord objects from a .pcap file."""
    for idx, (ts, orig_len, link_type, raw_pkt) in enumerate(iter_pcap_raw(path), start=1):
        yield decode_packet(
            raw_pkt,
            index=idx,
            timestamp=ts,
            original_length=orig_len,
            link_type=link_type,
        )


def read_pcap(path: PathLike, *, limit: Optional[int] = None) -> list[PacketRecord]:
    """Load decoded packets from a .pcap file into memory."""
    packets: list[PacketRecord] = []
    for pkt in iter_pcap(path):
        packets.append(pkt)
        if limit is not None and len(packets) >= limit:
            break
    return packets


class PcapWriter:
    """Context manager for writing standard Wireshark-compatible .pcap files."""

    def __init__(
        self,
        path: PathLike,
        *,
        link_type: int = LINKTYPE_ETHERNET,
        snaplen: int = 65535,
        endian: str = "<",
        nanosecond: bool = False,
    ) -> None:
        self.path = Path(path)
        self.link_type = link_type
        self.snaplen = snaplen
        self.endian = endian
        self.nanosecond = nanosecond
        self._fh: Optional[BinaryIO] = None
        self.packets_written = 0

    def __enter__(self) -> "PcapWriter":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("wb")
        if self.endian == "<":
            magic = MAGIC_LE_NS if self.nanosecond else MAGIC_LE_US
        else:
            magic = MAGIC_BE_NS if self.nanosecond else MAGIC_BE_US
        global_hdr = magic + struct.pack(
            f"{self.endian}HHiiii", 2, 4, 0, 0, self.snaplen, self.link_type
        )
        self._fh.write(global_hdr)
        return self

    def write_packet(
        self,
        raw_data: bytes,
        *,
        timestamp: Optional[float] = None,
        original_length: Optional[int] = None,
    ) -> None:
        if self._fh is None:
            raise RuntimeError("PcapWriter must be used as a context manager.")
        ts = time.time() if timestamp is None else float(timestamp)
        ts_sec = int(ts)
        sub_scale = 1_000_000_000 if self.nanosecond else 1_000_000
        ts_subsec = int(round((ts - ts_sec) * sub_scale))
        if ts_subsec >= sub_scale:
            ts_sec += 1
            ts_subsec = 0
        clipped = raw_data[: self.snaplen]
        orig_len = len(raw_data) if original_length is None else int(original_length)
        rec_hdr = struct.pack(f"{self.endian}IIII", ts_sec, ts_subsec, len(clipped), orig_len)
        self._fh.write(rec_hdr)
        self._fh.write(clipped)
        self.packets_written += 1

    def flush(self) -> None:
        if self._fh is not None:
            self._fh.flush()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


# ---------------------------------------------------------------------------
# Realistic packet crafting helpers for sample captures & tests
# ---------------------------------------------------------------------------


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth(src_mac: str, dst_mac: str, ethertype: int, payload: bytes) -> bytes:
    dst = bytes(int(x, 16) for x in dst_mac.split(":"))
    src = bytes(int(x, 16) for x in src_mac.split(":"))
    return dst + src + struct.pack("!H", ethertype) + payload


def _arp(op: int, sender_mac: str, sender_ip: str, target_mac: str, target_ip: str) -> bytes:
    s_mac = bytes(int(x, 16) for x in sender_mac.split(":"))
    t_mac = bytes(int(x, 16) for x in target_mac.split(":"))
    return (
        struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, op)
        + s_mac
        + socket.inet_aton(sender_ip)
        + t_mac
        + socket.inet_aton(target_ip)
    )


def _ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes, *, ttl: int = 64, ident: int = 0x1234) -> bytes:
    total_len = 20 + len(payload)
    hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident,
        0x4000,
        ttl,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = _ipv4_checksum(hdr_no_csum)
    hdr = hdr_no_csum[:10] + struct.pack("!H", csum) + hdr_no_csum[12:]
    return hdr + payload


def _ipv6(src_ip: str, dst_ip: str, next_header: int, payload: bytes, *, hop_limit: int = 64) -> bytes:
    hdr = (
        struct.pack("!IHBB", 0x60000000, len(payload), next_header, hop_limit)
        + socket.inet_pton(socket.AF_INET6, src_ip)
        + socket.inet_pton(socket.AF_INET6, dst_ip)
    )
    return hdr + payload


def _tcp(
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    *,
    window: int = 65535,
) -> bytes:
    offset_flags = (5 << 12) | (flags & 0x0FFF)
    hdr = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack, offset_flags, window, 0, 0)
    return hdr + payload


def _udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _icmp(icmp_type: int, code: int, ident: int, seq: int, payload: bytes = b"netreader-ping") -> bytes:
    body = struct.pack("!BBHHH", icmp_type, code, 0, ident, seq) + payload
    csum = _ipv4_checksum(body)
    return body[:2] + struct.pack("!H", csum) + body[4:]


def _encode_dns_name(domain: str) -> bytes:
    out = bytearray()
    for label in domain.strip(".").split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _dns_query(txid: int, domain: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    return header + question


def _dns_response(txid: int, domain: str, ip_addr: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    rdata = socket.inet_pton(socket.AF_INET6, ip_addr) if qtype == 28 else socket.inet_aton(ip_addr)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 300, len(rdata)) + rdata
    return header + question + answer


def _tls_client_hello(sni: str) -> bytes:
    host_bytes = sni.encode("ascii")
    # SNI extension (0x0000)
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    # supported_versions extension (0x002b) advertising TLS 1.3 + TLS 1.2
    sv_data = struct.pack("!BHH", 4, 0x0304, 0x0303)
    sv_ext = struct.pack("!HH", 0x002B, len(sv_data)) + sv_data
    extensions = sni_ext + sv_ext

    body = (
        struct.pack("!H", 0x0303)  # legacy TLS 1.2 version
        + bytes(range(32))  # 32-byte client random
        + b"\x00"  # session_id length = 0
        + struct.pack("!HHH", 4, 0x1301, 0x1302)  # cipher suites
        + b"\x01\x00"  # compression methods
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record


def generate_sample_pcap(path: PathLike, *, base_time: Optional[float] = None) -> int:
    """Generate a realistic multi-protocol sample .pcap file and return packet count."""
    t0 = 1735560000.0 if base_time is None else float(base_time)
    client_mac = "aa:bb:cc:11:22:33"
    gw_mac = "de:ad:be:ef:00:01"
    bcast_mac = "ff:ff:ff:ff:ff:ff"
    client_ip = "192.168.1.42"
    gw_ip = "192.168.1.1"
    dns_ip = "8.8.8.8"

    SYN = 0x002
    ACK = 0x010
    PSH = 0x008
    FIN = 0x001
    RST = 0x004

    frames: list[tuple[float, bytes]] = []
    dt = 0.0

    def add(raw: bytes, step: float = 0.045) -> None:
        nonlocal dt
        frames.append((t0 + dt, raw))
        dt += step

    # 1. ARP gateway discovery
    add(_eth(client_mac, bcast_mac, ETHERTYPE_ARP, _arp(1, client_mac, client_ip, "00:00:00:00:00:00", gw_ip)), 0.012)
    add(_eth(gw_mac, client_mac, ETHERTYPE_ARP, _arp(2, gw_mac, gw_ip, client_mac, client_ip)), 0.030)

    # 2. DNS lookup for api.github.com
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, dns_ip, 17, _udp(53104, 53, _dns_query(0xA101, "api.github.com")))), 0.022)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(dns_ip, client_ip, 17, _udp(53, 53104, _dns_response(0xA101, "api.github.com", "140.82.121.6")))), 0.018)

    # 3. HTTPS (TLS 1.3) session to api.github.com
    gh_ip = "140.82.121.6"
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, gh_ip, 6, _tcp(51420, 443, 1000, 0, SYN))), 0.028)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(gh_ip, client_ip, 6, _tcp(443, 51420, 5000, 1001, SYN | ACK))), 0.004)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, gh_ip, 6, _tcp(51420, 443, 1001, 5001, ACK))), 0.009)
    ch_gh = _tls_client_hello("api.github.com")
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, gh_ip, 6, _tcp(51420, 443, 1001, 5001, PSH | ACK, ch_gh))), 0.031)
    tls_app_resp = struct.pack("!BHH", 0x17, 0x0303, 128) + (b"\xab" * 128)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(gh_ip, client_ip, 6, _tcp(443, 51420, 5001, 1001 + len(ch_gh), PSH | ACK, tls_app_resp))), 0.015)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, gh_ip, 6, _tcp(51420, 443, 1001 + len(ch_gh), 5001 + len(tls_app_resp), FIN | ACK))), 0.025)

    # 4. DNS lookup + HTTP/1.1 request/response to example.com
    ex_ip = "93.184.216.34"
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, dns_ip, 17, _udp(53105, 53, _dns_query(0xA102, "example.com")))), 0.021)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(dns_ip, client_ip, 17, _udp(53, 53105, _dns_response(0xA102, "example.com", ex_ip)))), 0.015)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, ex_ip, 6, _tcp(51422, 80, 2000, 0, SYN))), 0.024)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(ex_ip, client_ip, 6, _tcp(80, 51422, 9000, 2001, SYN | ACK))), 0.003)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, ex_ip, 6, _tcp(51422, 80, 2001, 9001, ACK))), 0.006)
    http_req = (
        b"GET /api/v1/health HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: netreader-demo/1.0\r\n"
        b"Accept: application/json\r\n\r\n"
    )
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, ex_ip, 6, _tcp(51422, 80, 2001, 9001, PSH | ACK, http_req))), 0.042)
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.26\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 27\r\n\r\n"
        b'{"status":"ok","uptime":99}'
    )
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(ex_ip, client_ip, 6, _tcp(80, 51422, 9001, 2001 + len(http_req), PSH | ACK, http_resp))), 0.014)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, ex_ip, 6, _tcp(51422, 80, 2001 + len(http_req), 9001 + len(http_resp), FIN | ACK))), 0.018)

    # 5. DNS + TLS ClientHello to docs.python.org
    py_ip = "151.101.1.223"
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, dns_ip, 17, _udp(53106, 53, _dns_query(0xA103, "docs.python.org")))), 0.019)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(dns_ip, client_ip, 17, _udp(53, 53106, _dns_response(0xA103, "docs.python.org", py_ip)))), 0.014)
    ch_py = _tls_client_hello("docs.python.org")
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, py_ip, 6, _tcp(51430, 443, 3000, 7000, PSH | ACK, ch_py))), 0.033)
    tls_py_data = struct.pack("!BHH", 0x17, 0x0303, 256) + (b"\xcd" * 256)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(py_ip, client_ip, 6, _tcp(443, 51430, 7000, 3000 + len(ch_py), PSH | ACK, tls_py_data))), 0.025)

    # 6. ICMP Ping to 8.8.8.8 (2 rounds)
    for seq in (1, 2):
        add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, dns_ip, 1, _icmp(8, 0, 0x0401, seq))), 0.016)
        add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(dns_ip, client_ip, 1, _icmp(0, 0, 0x0401, seq))), 0.080)

    # 7. Internal SSH banner + refused Postgres connection (TCP RST)
    srv_ip = "192.168.1.10"
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, srv_ip, 6, _tcp(52000, 22, 4100, 8100, PSH | ACK, b"SSH-2.0-OpenSSH_9.6\r\n"))), 0.020)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, srv_ip, 6, _tcp(52010, 5432, 4200, 0, SYN))), 0.005)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV4, _ipv4(srv_ip, client_ip, 6, _tcp(5432, 52010, 0, 4201, RST | ACK))), 0.035)

    # 8. UDP NTP time sync & UDP QUIC packet
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, "162.159.200.1", 17, _udp(54000, 123, b"\x1b" + b"\x00" * 47))), 0.027)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV4, _ipv4(client_ip, "142.250.190.46", 17, _udp(54010, 443, b"\xc0\x00\x00\x00\x01" + b"\x00" * 64))), 0.030)

    # 9. IPv6 DNS AAAA query & response + ICMPv6 ping
    c_v6 = "2001:db8::42"
    d_v6 = "2001:4860:4860::8888"
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV6, _ipv6(c_v6, d_v6, 17, _udp(55001, 53, _dns_query(0xB201, "cloudflare.com", qtype=28)))), 0.020)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV6, _ipv6(d_v6, c_v6, 17, _udp(53, 55001, _dns_response(0xB201, "cloudflare.com", "2606:4700:4700::1111", qtype=28)))), 0.025)
    add(_eth(client_mac, gw_mac, ETHERTYPE_IPV6, _ipv6(c_v6, d_v6, 58, struct.pack("!BBHHH", 128, 0, 0, 0x10, 1) + b"v6ping")), 0.018)
    add(_eth(gw_mac, client_mac, ETHERTYPE_IPV6, _ipv6(d_v6, c_v6, 58, struct.pack("!BBHHH", 129, 0, 0, 0x10, 1) + b"v6ping")), 0.010)

    with PcapWriter(path, link_type=LINKTYPE_ETHERNET) as writer:
        for ts, frame in frames:
            writer.write_packet(frame, timestamp=ts)
        return writer.packets_written
