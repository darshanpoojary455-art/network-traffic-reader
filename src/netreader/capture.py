"""Live raw-socket packet capture (Windows SIO_RCVALL & Linux AF_PACKET).

Live raw-packet sniffing requires elevated OS privileges (Administrator on Windows,
root or CAP_NET_RAW on Linux). When privileges are unavailable, CapturePermissionError
is raised with clear guidance to use `netreader monitor` or `netreader read`.
"""

from __future__ import annotations

import socket
import sys
import time
from pathlib import Path
from typing import Iterator, Optional, Union

from .decoder import LINKTYPE_ETHERNET, LINKTYPE_RAW, decode_packet
from .filters import PacketFilter
from .models import PacketRecord
from .pcap import PcapWriter

PathLike = Union[str, Path]


class CaptureError(RuntimeError):
    """Base error raised when live packet capture cannot be started."""


class CapturePermissionError(CaptureError):
    """Raised when the process lacks privileges to open a raw capture socket."""


def detect_local_ipv4() -> str:
    """Detect the primary local IPv4 address used for outbound routing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 80))
            addr = probe.getsockname()[0]
            if addr and not addr.startswith("0."):
                return addr
    except OSError:
        pass

    try:
        addr = socket.gethostbyname(socket.gethostname())
        if addr and not addr.startswith("0."):
            return addr
    except OSError:
        pass

    return "127.0.0.1"


def _open_capture_socket(interface: Optional[str]) -> tuple[socket.socket, int, str]:
    """Open an OS-appropriate raw capture socket and return `(sock, link_type, label)`."""
    if sys.platform == "win32":
        bind_ip = interface or detect_local_ipv4()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((bind_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        except PermissionError as exc:
            raise CapturePermissionError(
                "Live raw-packet capture on Windows requires Administrator privileges.\n"
                "Tip: Re-run your terminal as Administrator, or use `netreader monitor` "
                "(no admin required) or `netreader read samples/demo_traffic.pcap`."
            ) from exc
        except OSError as exc:
            if getattr(exc, "winerror", None) in (10013, 5):
                raise CapturePermissionError(
                    "Live raw-packet capture on Windows requires Administrator privileges.\n"
                    "Tip: Re-run your terminal as Administrator, or use `netreader monitor` "
                    "(no admin required)."
                ) from exc
            raise CaptureError(f"Failed to start Windows raw capture on {bind_ip}: {exc}") from exc
        return sock, LINKTYPE_RAW, bind_ip

    if sys.platform.startswith("linux"):
        if not hasattr(socket, "AF_PACKET"):
            raise CaptureError("AF_PACKET is not available in this Python build.")
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            if interface:
                sock.bind((interface, 0))
        except PermissionError as exc:
            raise CapturePermissionError(
                "Live raw-packet capture on Linux requires root or CAP_NET_RAW.\n"
                "Tip: Run with `sudo` or use `netreader monitor` (no root required)."
            ) from exc
        except OSError as exc:
            raise CaptureError(f"Failed to open Linux capture socket: {exc}") from exc
        return sock, LINKTYPE_ETHERNET, interface or "any"

    raise CaptureError(
        f"Raw socket capture without libpcap is not supported on {sys.platform}. "
        "Use `netreader monitor` for live host traffic or `netreader read <file.pcap>`."
    )


def _close_capture_socket(sock: socket.socket) -> None:
    if sys.platform == "win32":
        try:
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        except OSError:
            pass
    try:
        sock.close()
    except OSError:
        pass


def capture_live(
    *,
    interface: Optional[str] = None,
    count: Optional[int] = None,
    duration: Optional[float] = None,
    packet_filter: Optional[PacketFilter] = None,
    output_pcap: Optional[PathLike] = None,
    timeout: float = 0.5,
) -> Iterator[PacketRecord]:
    """Yield live decoded packets from a raw OS socket.

    Optionally filters packets and writes matched packets to a Wireshark-compatible .pcap file.
    """
    sock, link_type, _label = _open_capture_socket(interface)
    sock.settimeout(timeout)

    writer: Optional[PcapWriter] = None
    if output_pcap is not None:
        writer = PcapWriter(output_pcap, link_type=link_type)
        writer.__enter__()

    start = time.monotonic()
    matched_index = 0

    try:
        while True:
            if duration is not None and (time.monotonic() - start) >= duration:
                break
            if count is not None and matched_index >= count:
                break
            try:
                raw_data, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            now = time.time()
            record = decode_packet(
                raw_data,
                index=matched_index + 1,
                timestamp=now,
                original_length=len(raw_data),
                link_type=link_type,
            )
            if packet_filter and not packet_filter.matches(record):
                continue

            matched_index += 1
            record.index = matched_index
            if writer is not None:
                writer.write_packet(raw_data, timestamp=now)
            yield record
    finally:
        if writer is not None:
            writer.__exit__(None, None, None)
        _close_capture_socket(sock)
