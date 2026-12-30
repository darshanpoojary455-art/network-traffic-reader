"""Pure-Python multi-layer network packet decoder.

Decodes raw packet bytes from Layer 2 through Layer 7 without external dependencies:
- Link layer: Ethernet II (with 802.1Q VLAN), Raw IP, Linux SLL, BSD Loopback
- Network layer: IPv4, IPv6, ARP
- Transport layer: TCP, UDP, ICMP, ICMPv6
- Application layer: DNS (queries & answers), HTTP/1.x, TLS ClientHello (SNI)
"""

from __future__ import annotations

import socket
import struct
import time
from typing import Any, Optional

from .models import PacketRecord

# Standard PCAP Link-Layer Header Types
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_IPV6 = 0x86DD

IP_PROTO_NAMES: dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6-Encap",
    47: "GRE",
    50: "ESP",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}

WELL_KNOWN_PORTS: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1883: "MQTT",
    3306: "MYSQL",
    3389: "RDP",
    5353: "MDNS",
    5432: "POSTGRES",
    6379: "REDIS",
    8000: "HTTP-ALT",
    8080: "HTTP-PROXY",
    8443: "HTTPS-ALT",
    27017: "MONGODB",
}

ICMP_TYPES: dict[int, str] = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    9: "Router Advertisement",
    10: "Router Solicitation",
    11: "Time Exceeded",
    12: "Parameter Problem",
}

ICMPV6_TYPES: dict[int, str] = {
    1: "Destination Unreachable",
    2: "Packet Too Big",
    3: "Time Exceeded",
    128: "Echo Request",
    129: "Echo Reply",
    133: "Router Solicitation",
    134: "Router Advertisement",
    135: "Neighbor Solicitation",
    136: "Neighbor Advertisement",
}

DNS_QTYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

TLS_VERSIONS: dict[int, str] = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

HTTP_PREFIXES = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"HTTP/1.",
)


def lookup_service(port: Optional[int]) -> str:
    """Return a well-known service name for a TCP/UDP port, or empty string."""
    if port is None:
        return ""
    return WELL_KNOWN_PORTS.get(port, "")


def format_mac(raw: bytes) -> str:
    """Format a 6-byte hardware address as colon-separated lowercase hex."""
    return ":".join(f"{b:02x}" for b in raw[:6])


def format_hex_dump(data: bytes, *, max_bytes: int = 256) -> str:
    """Render raw packet bytes as a classic 16-byte offset / hex / ASCII dump."""
    if not data:
        return "(empty payload)"
    truncated = len(data) > max_bytes
    view = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(view), 16):
        chunk = view[offset : offset + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{left:<23}  {right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  |{ascii_part}|")
    if truncated:
        lines.append(f"... ({len(data) - max_bytes} more bytes omitted)")
    return "\n".join(lines)


def _read_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name supporting RFC 1035 label compression pointers."""
    labels: list[str] = []
    visited: set[int] = set()
    cur = offset
    end_offset = offset
    jumped = False

    while cur < len(data) and len(visited) < 64:
        length = data[cur]
        if length == 0:
            if not jumped:
                end_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[cur + 1]
            if pointer in visited or pointer >= len(data):
                break
            visited.add(pointer)
            if not jumped:
                end_offset = cur + 2
                jumped = True
            cur = pointer
            continue
        cur += 1
        if cur + length > len(data):
            break
        labels.append(data[cur : cur + length].decode("ascii", errors="replace"))
        cur += length
        if not jumped:
            end_offset = cur

    return ".".join(labels), end_offset


def decode_dns(payload: bytes) -> Optional[dict[str, Any]]:
    """Decode a DNS message (query or response) from UDP or TCP payload."""
    if len(payload) < 12:
        return None
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", payload[:12])
    is_response = bool((flags >> 15) & 1)
    rcode = flags & 0x0F

    offset = 12
    questions: list[dict[str, Any]] = []
    for _ in range(min(qdcount, 4)):
        if offset >= len(payload):
            break
        qname, offset = _read_dns_name(payload, offset)
        if offset + 4 > len(payload):
            break
        qtype, qclass = struct.unpack("!HH", payload[offset : offset + 4])
        offset += 4
        questions.append(
            {
                "name": qname,
                "type": DNS_QTYPES.get(qtype, str(qtype)),
                "class": qclass,
            }
        )

    answers: list[str] = []
    for _ in range(min(ancount, 6)):
        if offset >= len(payload):
            break
        _, offset = _read_dns_name(payload, offset)
        if offset + 10 > len(payload):
            break
        rtype, _, _, rdlength = struct.unpack("!HHIH", payload[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(payload):
            break
        rdata = payload[offset : offset + rdlength]
        if rtype == 1 and rdlength == 4:
            answers.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and rdlength == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype in (2, 5, 12):
            target, _ = _read_dns_name(payload, offset)
            if target:
                answers.append(target)
        offset += rdlength

    if not questions and not is_response:
        return None

    return {
        "txid": f"0x{txid:04x}",
        "kind": "response" if is_response else "query",
        "rcode": rcode,
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
        "questions": questions,
        "answers": answers,
    }


def decode_http(payload: bytes) -> Optional[dict[str, Any]]:
    """Decode plain-text HTTP/1.x request or response start line and headers."""
    if len(payload) < 8 or not payload.startswith(HTTP_PREFIXES):
        return None
    header_end = payload.find(b"\r\n\r\n")
    head = payload[:header_end] if header_end != -1 else payload[:512]
    try:
        text = head.decode("iso-8859-1")
    except UnicodeDecodeError:
        return None

    lines = text.split("\r\n")
    if not lines:
        return None
    first_line = lines[0].strip()
    if not first_line:
        return None

    headers: dict[str, str] = {}
    for line in lines[1:16]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()

    if first_line.startswith("HTTP/"):
        parts = first_line.split(" ", 2)
        return {
            "kind": "response",
            "version": parts[0],
            "status_code": parts[1] if len(parts) > 1 else "",
            "reason": parts[2] if len(parts) > 2 else "",
            "first_line": first_line,
            "content_type": headers.get("content-type", ""),
            "server": headers.get("server", ""),
        }

    parts = first_line.split(" ")
    return {
        "kind": "request",
        "method": parts[0],
        "path": parts[1] if len(parts) > 1 else "/",
        "version": parts[2] if len(parts) > 2 else "HTTP/1.1",
        "first_line": first_line,
        "host": headers.get("host", ""),
        "user_agent": headers.get("user-agent", ""),
    }


def decode_tls_client_hello(payload: bytes) -> Optional[dict[str, Any]]:
    """Extract TLS version and Server Name Indication (SNI) from a TLS ClientHello."""
    # Record header (5B) + Handshake header (4B) + ClientHello version/random (34B)
    if len(payload) < 43:
        return None
    content_type = payload[0]
    record_ver = struct.unpack("!H", payload[1:3])[0]
    if content_type != 0x16 or (record_ver >> 8) != 0x03:
        return None

    handshake_type = payload[5]
    if handshake_type != 0x01:  # ClientHello
        return None

    client_ver = struct.unpack("!H", payload[9:11])[0]
    offset = 11 + 32  # skip 32-byte random

    if offset >= len(payload):
        return None
    session_id_len = payload[offset]
    offset += 1 + session_id_len

    if offset + 2 > len(payload):
        return None
    cipher_suites_len = struct.unpack("!H", payload[offset : offset + 2])[0]
    offset += 2 + cipher_suites_len

    if offset + 1 > len(payload):
        return None
    comp_methods_len = payload[offset]
    offset += 1 + comp_methods_len

    sni: Optional[str] = None
    negotiated_ver = TLS_VERSIONS.get(client_ver, f"0x{client_ver:04x}")

    if offset + 2 <= len(payload):
        ext_total_len = struct.unpack("!H", payload[offset : offset + 2])[0]
        offset += 2
        ext_end = min(len(payload), offset + ext_total_len)
        while offset + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", payload[offset : offset + 4])
            offset += 4
            if offset + ext_len > ext_end:
                break
            ext_data = payload[offset : offset + ext_len]
            if ext_type == 0x0000 and len(ext_data) >= 5:
                # server_name extension: list_len (2B), name_type (1B=0), name_len (2B)
                name_type = ext_data[2]
                name_len = struct.unpack("!H", ext_data[3:5])[0]
                if name_type == 0 and 5 + name_len <= len(ext_data):
                    sni = ext_data[5 : 5 + name_len].decode("ascii", errors="replace")
            elif ext_type == 0x002B and len(ext_data) >= 3:
                # supported_versions extension (detects TLS 1.3)
                list_len = ext_data[0]
                for idx in range(1, min(1 + list_len, len(ext_data) - 1), 2):
                    ver = struct.unpack("!H", ext_data[idx : idx + 2])[0]
                    if ver == 0x0304:
                        negotiated_ver = "TLS 1.3"
                        break
            offset += ext_len

    return {
        "handshake": "ClientHello",
        "version": negotiated_ver,
        "sni": sni or "",
    }


def _decode_arp(data: bytes, record: PacketRecord) -> None:
    record.network_proto = "ARP"
    record.transport_proto = "ARP"
    record.protocol = "ARP"
    if len(data) < 28:
        record.info = "Truncated ARP packet"
        return
    htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", data[:8])
    if hlen == 6 and plen == 4:
        sender_mac = format_mac(data[8:14])
        sender_ip = socket.inet_ntoa(data[14:18])
        target_mac = format_mac(data[18:24])
        target_ip = socket.inet_ntoa(data[24:28])
        record.src_ip = sender_ip
        record.dst_ip = target_ip
        op_name = "Request" if opcode == 1 else "Reply" if opcode == 2 else f"Op({opcode})"
        record.details["arp"] = {
            "hardware_type": htype,
            "protocol_type": f"0x{ptype:04x}",
            "operation": op_name,
            "sender_mac": sender_mac,
            "sender_ip": sender_ip,
            "target_mac": target_mac,
            "target_ip": target_ip,
        }
        if opcode == 1:
            record.info = f"Who has {target_ip}? Tell {sender_ip}"
        elif opcode == 2:
            record.info = f"{sender_ip} is at {sender_mac}"
        else:
            record.info = f"ARP {op_name} {sender_ip} -> {target_ip}"
    else:
        record.info = f"ARP opcode={opcode}"


def _decode_application(payload: bytes, record: PacketRecord, *, is_tcp: bool) -> None:
    """Inspect transport payload for DNS, HTTP, TLS SNI, or well-known port hints."""
    ports = (record.src_port, record.dst_port)

    # DNS over UDP/TCP port 53 (or mDNS 5353)
    if 53 in ports or 5353 in ports:
        dns_bytes = payload[2:] if (is_tcp and len(payload) > 2) else payload
        dns = decode_dns(dns_bytes)
        if dns is not None:
            record.app_proto = "MDNS" if 5353 in ports else "DNS"
            record.protocol = record.app_proto
            record.details["dns"] = dns
            qdesc = ""
            if dns["questions"]:
                q = dns["questions"][0]
                qdesc = f"{q['type']} {q['name']}"
            if dns["kind"] == "query":
                record.info = f"Standard query {dns['txid']} {qdesc}".strip()
            else:
                ans = ", ".join(dns["answers"][:3])
                suffix = f" -> {ans}" if ans else f" (answers={dns['ancount']})"
                record.info = f"Response {dns['txid']} {qdesc}{suffix}".strip()
            return

    if is_tcp and payload:
        http = decode_http(payload)
        if http is not None:
            record.app_proto = "HTTP"
            record.protocol = "HTTP"
            record.details["http"] = http
            if http["kind"] == "request":
                host = f" (Host: {http['host']})" if http.get("host") else ""
                record.info = f"{http['method']} {http['path']}{host}"
            else:
                record.info = http["first_line"]
            return

        tls = decode_tls_client_hello(payload)
        if tls is not None:
            record.app_proto = "TLS"
            record.protocol = "TLS"
            record.details["tls"] = tls
            sni_part = f" SNI={tls['sni']}" if tls["sni"] else ""
            record.info = f"{tls['version']} ClientHello{sni_part}"
            return

        # Detect TLS Application Data / ServerHello on TLS ports
        if (443 in ports or 8443 in ports) and len(payload) >= 5 and payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0x03:
            record.app_proto = "TLS"
            record.protocol = "TLS"
            rec_names = {0x14: "ChangeCipherSpec", 0x15: "Alert", 0x16: "Handshake", 0x17: "Application Data"}
            ver = TLS_VERSIONS.get(struct.unpack("!H", payload[1:3])[0], "TLS")
            record.details["tls"] = {"record_type": rec_names[payload[0]], "version": ver}
            record.info = f"{ver} {rec_names[payload[0]]} ({len(payload)} bytes)"
            return

    # Fallback well-known service hint
    service = lookup_service(record.dst_port) or lookup_service(record.src_port)
    if service:
        record.app_proto = service
        if not is_tcp and service in ("NTP", "DHCP", "SNMP", "QUIC"):
            record.protocol = service
        elif not is_tcp and service == "HTTPS":
            record.app_proto = "QUIC"
            record.protocol = "QUIC"
        elif is_tcp and service == "SSH" and payload.startswith(b"SSH-"):
            record.protocol = "SSH"
            banner = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0].decode("ascii", errors="replace")
            record.details["ssh"] = {"banner": banner}
            record.info = f"SSH Banner: {banner}"


def _decode_transport(proto_num: int, data: bytes, record: PacketRecord) -> None:
    proto_name = IP_PROTO_NAMES.get(proto_num, f"IP({proto_num})")
    record.transport_proto = proto_name
    record.protocol = proto_name

    if proto_num == 6:  # TCP
        if len(data) < 20:
            record.info = "Truncated TCP segment"
            return
        src_port, dst_port, seq, ack, offset_flags, window, checksum, urgent = struct.unpack(
            "!HHIIHHHH", data[:20]
        )
        header_len = ((offset_flags >> 12) & 0x0F) * 4
        if header_len < 20:
            header_len = 20
        flag_bits = [
            ("FIN", 0x001),
            ("SYN", 0x002),
            ("RST", 0x004),
            ("PSH", 0x008),
            ("ACK", 0x010),
            ("URG", 0x020),
            ("ECE", 0x040),
            ("CWR", 0x080),
        ]
        flags = tuple(name for name, bit in flag_bits if offset_flags & bit)
        payload = data[header_len:] if len(data) >= header_len else b""

        record.src_port = src_port
        record.dst_port = dst_port
        record.tcp_flags = flags
        record.details["tcp"] = {
            "src_port": src_port,
            "dst_port": dst_port,
            "seq": seq,
            "ack": ack,
            "header_len": header_len,
            "flags": list(flags),
            "window": window,
            "checksum": f"0x{checksum:04x}",
            "urgent_ptr": urgent,
            "payload_len": len(payload),
        }
        flag_str = ",".join(flags) if flags else "NONE"
        record.info = f"{src_port} -> {dst_port} [{flag_str}] Seq={seq} Win={window} Len={len(payload)}"
        _decode_application(payload, record, is_tcp=True)

    elif proto_num == 17:  # UDP
        if len(data) < 8:
            record.info = "Truncated UDP datagram"
            return
        src_port, dst_port, udp_len, checksum = struct.unpack("!HHHH", data[:8])
        payload = data[8:]
        record.src_port = src_port
        record.dst_port = dst_port
        record.details["udp"] = {
            "src_port": src_port,
            "dst_port": dst_port,
            "length": udp_len,
            "checksum": f"0x{checksum:04x}",
            "payload_len": len(payload),
        }
        record.info = f"{src_port} -> {dst_port} Len={len(payload)}"
        _decode_application(payload, record, is_tcp=False)

    elif proto_num == 1:  # ICMP
        if len(data) < 4:
            record.info = "Truncated ICMP packet"
            return
        icmp_type, icmp_code, checksum = struct.unpack("!BBH", data[:4])
        type_label = ICMP_TYPES.get(icmp_type, f"Type {icmp_type}")
        icmp_details: dict[str, Any] = {
            "type": icmp_type,
            "type_name": type_label,
            "code": icmp_code,
            "checksum": f"0x{checksum:04x}",
        }
        extra = ""
        if icmp_type in (0, 8) and len(data) >= 8:
            ident, seq = struct.unpack("!HH", data[4:8])
            icmp_details["id"] = ident
            icmp_details["seq"] = seq
            extra = f" id=0x{ident:04x} seq={seq}"
        record.details["icmp"] = icmp_details
        record.info = f"{type_label} (type={icmp_type}, code={icmp_code}){extra}"

    elif proto_num == 58:  # ICMPv6
        if len(data) < 4:
            record.info = "Truncated ICMPv6 packet"
            return
        icmp_type, icmp_code, checksum = struct.unpack("!BBH", data[:4])
        type_label = ICMPV6_TYPES.get(icmp_type, f"Type {icmp_type}")
        record.details["icmpv6"] = {
            "type": icmp_type,
            "type_name": type_label,
            "code": icmp_code,
            "checksum": f"0x{checksum:04x}",
        }
        record.info = f"ICMPv6 {type_label} (type={icmp_type}, code={icmp_code})"

    else:
        record.info = f"{proto_name} payload ({len(data)} bytes)"


def _decode_ipv4(data: bytes, record: PacketRecord) -> None:
    record.network_proto = "IPv4"
    if len(data) < 20:
        record.protocol = "IPv4"
        record.info = "Truncated IPv4 header"
        return
    ver_ihl, tos, total_len, ident, flags_frag, ttl, proto, checksum = struct.unpack("!BBHHHBBH", data[:12])
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or ihl > len(data):
        record.protocol = "IPv4"
        record.info = f"Malformed IPv4 header (IHL={ihl})"
        return
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    record.src_ip = src_ip
    record.dst_ip = dst_ip
    record.ttl = ttl
    record.details["ipv4"] = {
        "version": ver_ihl >> 4,
        "ihl": ihl,
        "tos": tos,
        "total_length": total_len,
        "identification": f"0x{ident:04x}",
        "df": bool(flags_frag & 0x4000),
        "mf": bool(flags_frag & 0x2000),
        "frag_offset": flags_frag & 0x1FFF,
        "ttl": ttl,
        "protocol_num": proto,
        "checksum": f"0x{checksum:04x}",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
    }
    payload_end = min(len(data), total_len) if total_len >= ihl else len(data)
    _decode_transport(proto, data[ihl:payload_end], record)


def _decode_ipv6(data: bytes, record: PacketRecord) -> None:
    record.network_proto = "IPv6"
    if len(data) < 40:
        record.protocol = "IPv6"
        record.info = "Truncated IPv6 header"
        return
    ver_tc_fl, payload_len, next_header, hop_limit = struct.unpack("!IHBB", data[:8])
    src_ip = socket.inet_ntop(socket.AF_INET6, data[8:24])
    dst_ip = socket.inet_ntop(socket.AF_INET6, data[24:40])
    record.src_ip = src_ip
    record.dst_ip = dst_ip
    record.ttl = hop_limit
    record.details["ipv6"] = {
        "version": ver_tc_fl >> 28,
        "traffic_class": (ver_tc_fl >> 20) & 0xFF,
        "flow_label": ver_tc_fl & 0xFFFFF,
        "payload_length": payload_len,
        "next_header": next_header,
        "hop_limit": hop_limit,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
    }
    payload = data[40 : 40 + payload_len] if payload_len > 0 else data[40:]
    _decode_transport(next_header, payload, record)


def decode_packet(
    raw_data: bytes,
    *,
    index: int = 1,
    timestamp: Optional[float] = None,
    original_length: Optional[int] = None,
    link_type: int = LINKTYPE_ETHERNET,
) -> PacketRecord:
    """Decode raw bytes captured at the given PCAP link-layer type into a PacketRecord."""
    ts = time.time() if timestamp is None else float(timestamp)
    orig_len = len(raw_data) if original_length is None else int(original_length)
    record = PacketRecord(
        index=index,
        timestamp=ts,
        length=orig_len,
        captured_length=len(raw_data),
        link_type=link_type,
        raw_data=raw_data,
    )

    if not raw_data:
        record.info = "Empty packet"
        return record

    if link_type == LINKTYPE_ETHERNET:
        if len(raw_data) < 14:
            record.protocol = "ETH"
            record.info = "Truncated Ethernet frame"
            return record
        dst_mac = format_mac(raw_data[0:6])
        src_mac = format_mac(raw_data[6:12])
        ethertype = struct.unpack("!H", raw_data[12:14])[0]
        offset = 14
        vlan_id: Optional[int] = None
        if ethertype == ETHERTYPE_VLAN and len(raw_data) >= 18:
            tci, ethertype = struct.unpack("!HH", raw_data[14:18])
            vlan_id = tci & 0x0FFF
            offset = 18
        record.src_mac = src_mac
        record.dst_mac = dst_mac
        eth_details: dict[str, Any] = {
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "ethertype": f"0x{ethertype:04x}",
        }
        if vlan_id is not None:
            eth_details["vlan_id"] = vlan_id
        record.details["ethernet"] = eth_details

        payload = raw_data[offset:]
        if ethertype == ETHERTYPE_IPV4:
            _decode_ipv4(payload, record)
        elif ethertype == ETHERTYPE_IPV6:
            _decode_ipv6(payload, record)
        elif ethertype == ETHERTYPE_ARP:
            _decode_arp(payload, record)
        else:
            record.protocol = f"ETH(0x{ethertype:04x})"
            record.info = f"{src_mac} -> {dst_mac} EtherType=0x{ethertype:04x}"
        return record

    if link_type == LINKTYPE_RAW:
        version = raw_data[0] >> 4
        if version == 4:
            _decode_ipv4(raw_data, record)
        elif version == 6:
            _decode_ipv6(raw_data, record)
        else:
            record.info = f"Unknown raw IP version {version}"
        return record

    if link_type in (LINKTYPE_NULL, LINKTYPE_LOOP):
        if len(raw_data) < 4:
            record.info = "Truncated loopback frame"
            return record
        fmt = "<I" if link_type == LINKTYPE_NULL else "!I"
        family = struct.unpack(fmt, raw_data[:4])[0]
        if family == 2:
            _decode_ipv4(raw_data[4:], record)
        elif family in (10, 24, 28, 30):
            _decode_ipv6(raw_data[4:], record)
        else:
            record.info = f"Loopback family={family}"
        return record

    if link_type == LINKTYPE_LINUX_SLL:
        if len(raw_data) < 16:
            record.info = "Truncated Linux SLL frame"
            return record
        proto = struct.unpack("!H", raw_data[14:16])[0]
        if proto == ETHERTYPE_IPV4:
            _decode_ipv4(raw_data[16:], record)
        elif proto == ETHERTYPE_IPV6:
            _decode_ipv6(raw_data[16:], record)
        elif proto == ETHERTYPE_ARP:
            _decode_arp(raw_data[16:], record)
        else:
            record.protocol = f"SLL(0x{proto:04x})"
            record.info = f"Linux cooked frame proto=0x{proto:04x}"
        return record

    record.info = f"Unsupported link layer type {link_type}"
    return record
