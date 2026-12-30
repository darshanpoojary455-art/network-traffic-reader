"""Command-line interface for Network Traffic Reader."""

from __future__ import annotations

import argparse
import json
import sys
import time
import webbrowser
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .capture import CaptureError, capture_live, detect_local_ipv4
from .display import (
    enable_windows_ansi,
    format_monitor_snapshot,
    format_packet_header,
    format_packet_row,
    format_packet_verbose,
    format_summary,
    supports_color,
)
from .filters import PacketFilter
from .monitor import TrafficMonitor
from .pcap import PcapFormatError, generate_sample_pcap, iter_pcap
from .stats import TrafficStats, export_csv, export_json
from .web import create_server


def _add_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--proto", help="Filter by protocol(s), comma-separated (e.g. tcp,dns,http,tls)")
    parser.add_argument("--host", help="Filter by source or destination IP substring")
    parser.add_argument("--src", dest="src_host", help="Filter by source IP substring")
    parser.add_argument("--dst", dest="dst_host", help="Filter by destination IP substring")
    parser.add_argument("--port", type=int, help="Filter by source or destination port")
    parser.add_argument("--src-port", type=int, help="Filter by source port")
    parser.add_argument("--dst-port", type=int, help="Filter by destination port")
    parser.add_argument("--contains", help="Case-insensitive text search in packet summary/info")
    parser.add_argument("--min-len", type=int, dest="min_length", help="Minimum packet byte length")
    parser.add_argument("--max-len", type=int, dest="max_length", help="Maximum packet byte length")


def _filter_from_ns(args: argparse.Namespace) -> PacketFilter:
    return PacketFilter.from_args(
        protocol=getattr(args, "proto", None),
        host=getattr(args, "host", None),
        src_host=getattr(args, "src_host", None),
        dst_host=getattr(args, "dst_host", None),
        port=getattr(args, "port", None),
        src_port=getattr(args, "src_port", None),
        dst_port=getattr(args, "dst_port", None),
        contains=getattr(args, "contains", None),
        min_length=getattr(args, "min_length", None),
        max_length=getattr(args, "max_length", None),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netreader",
        description="Network Traffic Reader — lightweight, zero-dependency packet analyzer & live traffic monitor.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # read
    p_read = sub.add_parser("read", help="Read, filter, and decode packets from a .pcap capture file")
    p_read.add_argument("pcap", help="Path to the .pcap file")
    _add_filter_args(p_read)
    p_read.add_argument("-n", "--limit", type=int, help="Maximum number of matching packets to display")
    p_read.add_argument("-v", "--verbose", action="store_true", help="Show decoded protocol layer details")
    p_read.add_argument("--hex", action="store_true", help="Show hex + ASCII dump for each packet")
    p_read.add_argument("--summary", action="store_true", help="Print traffic summary at the end")
    p_read.add_argument("--export-json", help="Export matching packets and summary to JSON")
    p_read.add_argument("--export-csv", help="Export matching packets to CSV")
    p_read.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    # summary
    p_sum = sub.add_parser("summary", help="Print protocol breakdown and traffic analytics for a .pcap file")
    p_sum.add_argument("pcap", help="Path to the .pcap file")
    _add_filter_args(p_sum)
    p_sum.add_argument("--json", dest="as_json", action="store_true", help="Output summary as JSON")
    p_sum.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    # capture
    p_cap = sub.add_parser("capture", help="Sniff live raw packets (requires Administrator/root)")
    p_cap.add_argument("-i", "--interface", help="Local IPv4 (Windows) or interface name (Linux)")
    p_cap.add_argument("-c", "--count", type=int, help="Stop after capturing N matching packets")
    p_cap.add_argument("-d", "--duration", type=float, help="Stop after N seconds")
    _add_filter_args(p_cap)
    p_cap.add_argument("-o", "--output", help="Save captured packets to a .pcap file")
    p_cap.add_argument("-v", "--verbose", action="store_true", help="Show decoded layer details")
    p_cap.add_argument("--hex", action="store_true", help="Show hex + ASCII dump")
    p_cap.add_argument("--summary", action="store_true", help="Print traffic summary when capture stops")
    p_cap.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    # monitor
    p_mon = sub.add_parser("monitor", help="Live bandwidth & active connections monitor (no admin required)")
    p_mon.add_argument("--interval", type=float, default=1.5, help="Refresh interval in seconds (default: 1.5)")
    p_mon.add_argument(
        "--iterations",
        type=int,
        default=1,
        help="Number of snapshots to capture (0 = run continuously until Ctrl+C; default: 1)",
    )
    p_mon.add_argument("--proto", help="Filter connections by protocol (tcp or udp)")
    p_mon.add_argument("--state", help="Filter TCP connections by state (e.g. ESTABLISHED,LISTEN)")
    p_mon.add_argument("--all-interfaces", action="store_true", help="Include virtual/filter interfaces")
    p_mon.add_argument("--max-connections", type=int, default=20, help="Max active sockets to print")
    p_mon.add_argument("--json", dest="as_json", action="store_true", help="Output snapshot as JSON")
    p_mon.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    # web
    p_web = sub.add_parser("web", help="Launch the interactive local Web Dashboard")
    p_web.add_argument("--pcap", help="Optional .pcap file to preload in the dashboard")
    p_web.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    p_web.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")

    # sample
    p_sample = sub.add_parser("sample", help="Generate a realistic multi-protocol sample .pcap file")
    p_sample.add_argument(
        "-o",
        "--output",
        default="samples/demo_traffic.pcap",
        help="Destination path for sample capture (default: samples/demo_traffic.pcap)",
    )

    return parser


def _cmd_read(args: argparse.Namespace) -> int:
    path = Path(args.pcap)
    if not path.exists():
        print(f"Error: PCAP file not found: {path}", file=sys.stderr)
        return 1

    color = supports_color(force_disable=args.no_color)
    flt = _filter_from_ns(args)
    stats = TrafficStats()
    matched_packets = []

    try:
        print(format_packet_header(color=color))
        for pkt in iter_pcap(path):
            if not flt.matches(pkt):
                continue
            stats.add(pkt)
            matched_packets.append(pkt)
            if args.verbose or args.hex:
                print(format_packet_verbose(pkt, show_hex=args.hex, color=color))
            else:
                print(format_packet_row(pkt, color=color))
            if args.limit is not None and len(matched_packets) >= args.limit:
                break
    except PcapFormatError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not matched_packets:
        print("(No packets matched the given filters.)")

    if args.summary:
        print("")
        print(format_summary(stats.summary(), color=color))

    if args.export_json:
        written = export_json(matched_packets, args.export_json)
        print(f"\nExported {written} packets to JSON: {args.export_json}")
    if args.export_csv:
        written = export_csv(matched_packets, args.export_csv)
        print(f"\nExported {written} packets to CSV: {args.export_csv}")

    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    path = Path(args.pcap)
    if not path.exists():
        print(f"Error: PCAP file not found: {path}", file=sys.stderr)
        return 1

    flt = _filter_from_ns(args)
    stats = TrafficStats()
    try:
        for pkt in iter_pcap(path):
            if flt.matches(pkt):
                stats.add(pkt)
    except PcapFormatError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    summary = stats.summary()
    if args.as_json:
        print(json.dumps(summary, indent=2))
    else:
        color = supports_color(force_disable=args.no_color)
        print(format_summary(summary, color=color))
    return 0


def _cmd_capture(args: argparse.Namespace) -> int:
    color = supports_color(force_disable=args.no_color)
    flt = _filter_from_ns(args)
    stats = TrafficStats()
    iface_label = args.interface or (detect_local_ipv4() if sys.platform == "win32" else "any")
    print(f"Listening on {iface_label}... (Press Ctrl+C to stop)")

    try:
        header_printed = False
        for pkt in capture_live(
            interface=args.interface,
            count=args.count,
            duration=args.duration,
            packet_filter=flt,
            output_pcap=args.output,
        ):
            if not header_printed:
                print(format_packet_header(color=color))
                header_printed = True
            stats.add(pkt)
            if args.verbose or args.hex:
                print(format_packet_verbose(pkt, show_hex=args.hex, color=color))
            else:
                print(format_packet_row(pkt, color=color))
    except CaptureError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    if args.output:
        print(f"Saved {stats.total_packets} packets to {args.output}")
    if args.summary or stats.total_packets > 0:
        print("")
        print(format_summary(stats.summary(), color=color))
    return 0


def _cmd_monitor(args: argparse.Namespace) -> int:
    color = supports_color(force_disable=args.no_color)
    monitor = TrafficMonitor()
    # Initial baseline read
    monitor.sample(include_virtual=args.all_interfaces, protocol=args.proto, state=args.state)

    step = 0
    try:
        while True:
            time.sleep(max(0.1, args.interval))
            snap = monitor.sample(
                include_virtual=args.all_interfaces,
                protocol=args.proto,
                state=args.state,
            )
            step += 1
            if args.as_json:
                print(json.dumps(snap, indent=2))
            else:
                if args.iterations != 1 and step > 1:
                    print("\n")
                print(format_monitor_snapshot(snap, color=color, max_connections=args.max_connections))
            if args.iterations > 0 and step >= args.iterations:
                break
    except KeyboardInterrupt:
        print("\nMonitor stopped.")
    return 0


def _cmd_web(args: argparse.Namespace) -> int:
    pcap_path: Optional[Path] = None
    if args.pcap:
        pcap_path = Path(args.pcap)
        if not pcap_path.exists():
            print(f"Error: PCAP file not found: {pcap_path}", file=sys.stderr)
            return 1
    else:
        default_sample = Path("samples/demo_traffic.pcap")
        if default_sample.exists():
            pcap_path = default_sample

    try:
        server, state = create_server(host=args.host, port=args.port, pcap_path=pcap_path)
    except PcapFormatError as exc:
        print(f"Error loading PCAP: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error binding {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1

    url = f"http://{args.host}:{server.server_port}"
    print(f"Network Traffic Reader Web Dashboard running at {url}")
    print(f"Loaded capture: {state.source_name} ({len(state.packets)} packets)")
    print("Press Ctrl+C to stop.")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down web dashboard...")
    finally:
        server.server_close()
    return 0


def _cmd_sample(args: argparse.Namespace) -> int:
    out = Path(args.output)
    count = generate_sample_pcap(out)
    print(f"Generated sample capture with {count} packets: {out}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    enable_windows_ansi()
    parser = build_parser()
    args = parser.parse_args(argv)

    handlers = {
        "read": _cmd_read,
        "summary": _cmd_summary,
        "capture": _cmd_capture,
        "monitor": _cmd_monitor,
        "web": _cmd_web,
        "sample": _cmd_sample,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
