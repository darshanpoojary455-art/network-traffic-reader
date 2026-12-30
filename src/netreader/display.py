"""Clean ANSI terminal formatters for packets, summaries, hex dumps, and live monitoring."""

from __future__ import annotations

import os
import sys
from typing import Any

from .decoder import format_hex_dump
from .models import PacketRecord

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

PROTO_COLORS: dict[str, str] = {
    "TCP": "\033[36m",      # Cyan
    "UDP": "\033[34m",      # Blue
    "DNS": "\033[92m",      # Bright Green
    "MDNS": "\033[92m",
    "HTTP": "\033[93m",     # Bright Yellow
    "TLS": "\033[95m",      # Bright Magenta
    "QUIC": "\033[95m",
    "SSH": "\033[96m",      # Bright Cyan
    "ICMP": "\033[91m",     # Bright Red
    "ICMPv6": "\033[91m",
    "ARP": "\033[33m",      # Yellow
    "NTP": "\033[32m",      # Green
}


def enable_windows_ansi() -> None:
    """Enable virtual terminal processing on Windows consoles when available."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def supports_color(*, force_disable: bool = False) -> bool:
    if force_disable or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def format_bytes(num_bytes: float) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(num_bytes)
    for unit in units:
        if abs(val) < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def format_rate(bytes_per_sec: float) -> str:
    return f"{format_bytes(bytes_per_sec)}/s"


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)] + "…"


def format_packet_header(*, color: bool = True) -> str:
    header = f"{'#':>4}  {'TIME':<12}  {'PROTO':<7}  {'SOURCE':<22}  {'DESTINATION':<22}  {'LEN':>5}  INFO"
    rule = "-" * 106
    return f"{_paint(header, BOLD, color)}\n{_paint(rule, DIM, color)}"


def format_packet_row(packet: PacketRecord, *, color: bool = True) -> str:
    proto_code = PROTO_COLORS.get(packet.protocol, "\033[37m")
    proto_str = f"{packet.protocol:<7}"
    if color:
        proto_str = _paint(proto_str, proto_code + BOLD, True)
    src = _truncate(packet.src_endpoint, 22)
    dst = _truncate(packet.dst_endpoint, 22)
    info = _truncate(packet.info, 72)
    return f"{packet.index:>4}  {packet.short_time:<12}  {proto_str}  {src:<22}  {dst:<22}  {packet.length:>5}  {info}"


def format_packet_verbose(packet: PacketRecord, *, show_hex: bool = False, color: bool = True) -> str:
    lines = [format_packet_row(packet, color=color)]
    for layer_name, fields in packet.details.items():
        if isinstance(fields, dict):
            summary_pairs = ", ".join(f"{k}={v}" for k, v in fields.items() if v not in ("", [], None))
            lines.append(_paint(f"      ├─ {layer_name.upper()}: {summary_pairs}", DIM, color))
    if show_hex:
        for hex_line in format_hex_dump(packet.raw_data).splitlines():
            lines.append(_paint(f"      │  {hex_line}", DIM, color))
    return "\n".join(lines)


def format_summary(summary: dict[str, Any], *, color: bool = True) -> str:
    lines: list[str] = []
    title = "=== NETWORK TRAFFIC SUMMARY ==="
    lines.append(_paint(title, BOLD + "\033[96m", color))
    lines.append(
        f"Packets: {summary['total_packets']}   "
        f"Total Size: {format_bytes(summary['total_bytes'])}   "
        f"Avg Size: {summary['avg_packet_bytes']} B   "
        f"Duration: {summary['duration_seconds']:.3f}s   "
        f"Rate: {summary['packets_per_second']} pkt/s ({format_rate(summary['bytes_per_second'])})"
    )

    protocols = summary.get("protocols", [])
    if protocols:
        lines.append("")
        lines.append(_paint("Protocol Breakdown:", BOLD, color))
        max_pkts = max((p["packets"] for p in protocols), default=1)
        for row in protocols:
            bar_len = max(1, int((row["packets"] / max_pkts) * 24))
            bar = "█" * bar_len
            proto_color = PROTO_COLORS.get(row["protocol"], "\033[37m")
            colored_bar = _paint(bar, proto_color, color)
            lines.append(
                f"  {row['protocol']:<8} {row['packets']:>5} pkts ({row['percent']:>5.1f}%)  "
                f"{format_bytes(row['bytes']):>9}  {colored_bar}"
            )

    top_convos = summary.get("top_conversations", [])
    if top_convos:
        lines.append("")
        lines.append(_paint("Top Conversations:", BOLD, color))
        for item in top_convos[:6]:
            lines.append(
                f"  {item['src_ip']:<18} -> {item['dst_ip']:<18} "
                f"[{item['protocol']:<6}]  {item['packets']:>4} pkts  {format_bytes(item['bytes']):>9}"
            )

    top_ports = summary.get("top_dst_ports", [])
    if top_ports:
        lines.append("")
        lines.append(_paint("Top Destination Ports:", BOLD, color))
        port_chunks = [f"{p['port']} ({p['service']}): {p['packets']}" for p in top_ports[:6]]
        lines.append("  " + "  |  ".join(port_chunks))

    dns_queries = summary.get("dns_queries", [])
    if dns_queries:
        lines.append("")
        lines.append(_paint("DNS Domains Observed:", BOLD, color))
        lines.append("  " + ", ".join(f"{d['domain']} ({d['count']})" for d in dns_queries))

    tls_snis = summary.get("tls_snis", [])
    if tls_snis:
        lines.append("")
        lines.append(_paint("TLS SNI Hostnames:", BOLD, color))
        lines.append("  " + ", ".join(f"{s['sni']} ({s['count']})" for s in tls_snis))

    http_hosts = summary.get("http_hosts", [])
    if http_hosts:
        lines.append("")
        lines.append(_paint("HTTP Hosts:", BOLD, color))
        lines.append("  " + ", ".join(f"{h['host']} ({h['count']})" for h in http_hosts))

    return "\n".join(lines)


def format_monitor_snapshot(
    snapshot: dict[str, Any],
    *,
    color: bool = True,
    max_connections: int = 20,
) -> str:
    lines: list[str] = []
    lines.append(_paint("=== LIVE NETWORK MONITOR (No Admin Required) ===", BOLD + "\033[96m", color))
    lines.append(
        f"Throughput: RX {format_rate(snapshot['total_rx_rate_bps'])}  |  "
        f"TX {format_rate(snapshot['total_tx_rate_bps'])}  |  "
        f"Active Sockets: {snapshot['connection_count']}"
    )

    lines.append("")
    lines.append(_paint("Network Interfaces:", BOLD, color))
    lines.append(
        f"  {'INTERFACE':<42}  {'STATUS':<12}  {'RX TOTAL':>10}  {'TX TOTAL':>10}  {'RX RATE':>11}  {'TX RATE':>11}"
    )
    for iface in snapshot["interfaces"][:8]:
        lines.append(
            f"  {_truncate(iface['name'], 42):<42}  {iface['status']:<12}  "
            f"{format_bytes(iface['rx_bytes']):>10}  {format_bytes(iface['tx_bytes']):>10}  "
            f"{format_rate(iface['rx_rate_bps']):>11}  {format_rate(iface['tx_rate_bps']):>11}"
        )
    if not snapshot["interfaces"]:
        lines.append("  (No active network interfaces reported)")

    conns = snapshot.get("connections", [])
    lines.append("")
    lines.append(_paint(f"Active Connections (showing up to {max_connections} of {len(conns)}):", BOLD, color))
    if conns:
        lines.append(
            f"  {'PROTO':<5}  {'LOCAL':<22}  {'REMOTE':<22}  {'STATE':<12}  {'PID':>6}  {'PROCESS / SERVICE'}"
        )
        for conn in conns[:max_connections]:
            proc = conn.get("process_name") or "-"
            svc = f" ({conn['service']})" if conn.get("service") else ""
            pid_s = str(conn["pid"]) if conn.get("pid") is not None else "-"
            lines.append(
                f"  {conn['protocol']:<5}  {_truncate(conn['local_endpoint'], 22):<22}  "
                f"{_truncate(conn['remote_endpoint'], 22):<22}  {conn['state']:<12}  "
                f"{pid_s:>6}  {proc}{svc}"
            )
    else:
        lines.append("  (No active sockets visible in current process context)")

    return "\n".join(lines)
