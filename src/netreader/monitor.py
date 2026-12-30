"""Non-privileged live network interface throughput & active connection monitor.

Works out-of-the-box without Administrator/root privileges using OS-native APIs:
- Windows: iphlpapi.dll (GetIfTable, GetExtendedTcpTable, GetExtendedUdpTable)
  + kernel32 process snapshots (with graceful netstat fallback)
- Linux: /proc/net/dev, /proc/net/tcp, /proc/net/udp, /proc/<pid>/comm
- macOS: netstat / ps fallback
"""

from __future__ import annotations

import ctypes
import re
import socket
import struct
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from .decoder import lookup_service
from .models import ConnectionInfo, InterfaceStats

TCP_STATE_MAP: dict[int, str] = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

LINUX_TCP_STATES: dict[str, str] = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

WIN_OPER_STATUS: dict[int, str] = {
    0: "NON_OPERATIONAL",
    1: "UNREACHABLE",
    2: "DISCONNECTED",
    3: "CONNECTING",
    4: "CONNECTED",
    5: "OPERATIONAL",
}

_WIN_FILTER_PATTERNS = (
    "-WFP ",
    "LightWeight Filter",
    "Light-Weight Filter",
    "QoS Packet Scheduler",
    "Virtual WiFi Filter",
    "Native WiFi Filter",
    "Filter-0000",
    "Packet Scheduler-0000",
    "WAN Miniport",
)


def _is_windows_filter_iface(name: str) -> bool:
    return any(pat in name for pat in _WIN_FILTER_PATTERNS)


def get_process_map() -> dict[int, str]:
    """Return a `{pid: process_name}` map without requiring external packages."""
    if sys.platform == "win32":
        return _win_process_map()
    if sys.platform.startswith("linux"):
        return _linux_process_map()
    return _posix_ps_map()


def _win_process_map() -> dict[int, str]:
    mapping: dict[int, str] = {0: "System Idle", 4: "System"}
    try:
        from ctypes import wintypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        k32 = ctypes.windll.kernel32
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            return mapping

        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if k32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(entry)):
                while True:
                    mapping[int(entry.th32ProcessID)] = entry.szExeFile
                    if not k32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(entry)):
                        break
        finally:
            k32.CloseHandle(ctypes.c_void_p(snap))
    except Exception:
        pass
    return mapping


def _linux_process_map() -> dict[int, str]:
    mapping: dict[int, str] = {}
    proc_root = Path("/proc")
    if not proc_root.exists():
        return mapping
    for entry in proc_root.iterdir():
        if entry.name.isdigit():
            try:
                comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
                mapping[int(entry.name)] = comm
            except OSError:
                continue
    return mapping


def _posix_ps_map() -> dict[int, str]:
    mapping: dict[int, str] = {}
    try:
        out = subprocess.check_output(["ps", "-axo", "pid=,comm="], text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                mapping[int(parts[0])] = Path(parts[1]).name
    except Exception:
        pass
    return mapping


# ---------------------------------------------------------------------------
# Interface byte / packet counters
# ---------------------------------------------------------------------------


def get_interface_stats(*, include_virtual: bool = False) -> list[InterfaceStats]:
    """Read live per-interface RX/TX byte and packet counters."""
    if sys.platform == "win32":
        return _win_interface_stats(include_virtual=include_virtual)
    if sys.platform.startswith("linux"):
        return _linux_interface_stats(include_virtual=include_virtual)
    return _macos_interface_stats(include_virtual=include_virtual)


def _win_interface_stats(*, include_virtual: bool = False) -> list[InterfaceStats]:
    from ctypes import wintypes

    class MIB_IFROW(ctypes.Structure):
        _fields_ = [
            ("wszName", ctypes.c_wchar * 256),
            ("dwIndex", wintypes.DWORD),
            ("dwType", wintypes.DWORD),
            ("dwMtu", wintypes.DWORD),
            ("dwSpeed", wintypes.DWORD),
            ("dwPhysAddrLen", wintypes.DWORD),
            ("bPhysAddr", ctypes.c_ubyte * 8),
            ("dwAdminStatus", wintypes.DWORD),
            ("dwOperStatus", wintypes.DWORD),
            ("dwLastChange", wintypes.DWORD),
            ("dwInOctets", wintypes.DWORD),
            ("dwInUcastPkts", wintypes.DWORD),
            ("dwInNUcastPkts", wintypes.DWORD),
            ("dwInDiscards", wintypes.DWORD),
            ("dwInErrors", wintypes.DWORD),
            ("dwInUnknownProtos", wintypes.DWORD),
            ("dwOutOctets", wintypes.DWORD),
            ("dwOutUcastPkts", wintypes.DWORD),
            ("dwOutNUcastPkts", wintypes.DWORD),
            ("dwOutDiscards", wintypes.DWORD),
            ("dwOutErrors", wintypes.DWORD),
            ("dwOutQLen", wintypes.DWORD),
            ("dwDescrLen", wintypes.DWORD),
            ("bDescr", ctypes.c_ubyte * 256),
        ]

    results: list[InterfaceStats] = []
    try:
        iphlp = ctypes.windll.iphlpapi
        size = wintypes.DWORD(0)
        ret = iphlp.GetIfTable(None, ctypes.byref(size), True)
        if ret not in (0, 122) or size.value < 4:
            return results
        buf = ctypes.create_string_buffer(size.value)
        if iphlp.GetIfTable(buf, ctypes.byref(size), True) != 0:
            return results

        count = struct.unpack_from("<I", buf.raw, 0)[0]
        row_size = ctypes.sizeof(MIB_IFROW)
        base = ctypes.addressof(buf) + 4
        max_rows = min(count, (size.value - 4) // row_size)

        for idx in range(max_rows):
            row = MIB_IFROW.from_address(base + idx * row_size)
            descr_len = min(int(row.dwDescrLen), 256)
            name = bytes(row.bDescr[:descr_len]).decode("utf-8", errors="replace").rstrip("\x00").strip()
            if not name:
                name = f"Interface #{row.dwIndex}"

            if not include_virtual:
                if _is_windows_filter_iface(name):
                    continue
                if row.dwInOctets == 0 and row.dwOutOctets == 0 and row.dwOperStatus < 4:
                    continue

            results.append(
                InterfaceStats(
                    index=int(row.dwIndex),
                    name=name,
                    status=WIN_OPER_STATUS.get(int(row.dwOperStatus), str(row.dwOperStatus)),
                    speed_bps=int(row.dwSpeed),
                    mtu=int(row.dwMtu),
                    rx_bytes=int(row.dwInOctets),
                    tx_bytes=int(row.dwOutOctets),
                    rx_packets=int(row.dwInUcastPkts) + int(row.dwInNUcastPkts),
                    tx_packets=int(row.dwOutUcastPkts) + int(row.dwOutNUcastPkts),
                    rx_errors=int(row.dwInErrors),
                    tx_errors=int(row.dwOutErrors),
                )
            )
    except Exception:
        return results

    results.sort(key=lambda item: (item.rx_bytes + item.tx_bytes), reverse=True)
    return results


def _linux_interface_stats(*, include_virtual: bool = False) -> list[InterfaceStats]:
    path = Path("/proc/net/dev")
    if not path.exists():
        return []
    results: list[InterfaceStats] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for idx, line in enumerate(lines[2:], start=1):
        if ":" not in line:
            continue
        iface, data = line.split(":", 1)
        name = iface.strip()
        if not include_virtual and name == "lo":
            continue
        cols = data.split()
        if len(cols) < 16:
            continue
        rx_bytes, rx_pkts, rx_errs = int(cols[0]), int(cols[1]), int(cols[2])
        tx_bytes, tx_pkts, tx_errs = int(cols[8]), int(cols[9]), int(cols[10])
        results.append(
            InterfaceStats(
                index=idx,
                name=name,
                status="OPERATIONAL" if (rx_bytes or tx_bytes) else "IDLE",
                rx_bytes=rx_bytes,
                tx_bytes=tx_bytes,
                rx_packets=rx_pkts,
                tx_packets=tx_pkts,
                rx_errors=rx_errs,
                tx_errors=tx_errs,
            )
        )
    results.sort(key=lambda item: (item.rx_bytes + item.tx_bytes), reverse=True)
    return results


def _macos_interface_stats(*, include_virtual: bool = False) -> list[InterfaceStats]:
    results: list[InterfaceStats] = []
    seen: set[str] = set()
    try:
        out = subprocess.check_output(["netstat", "-ibn"], text=True, stderr=subprocess.DEVNULL, timeout=3)
    except Exception:
        return results
    for idx, line in enumerate(out.splitlines()[1:], start=1):
        parts = line.split()
        if len(parts) < 10:
            continue
        name = parts[0]
        if name in seen or (not include_virtual and name.startswith("lo")):
            continue
        if not parts[4].isdigit() or not parts[6].isdigit():
            continue
        seen.add(name)
        results.append(
            InterfaceStats(
                index=idx,
                name=name,
                status="OPERATIONAL",
                mtu=int(parts[1]) if parts[1].isdigit() else 0,
                rx_packets=int(parts[4]),
                rx_errors=int(parts[5]) if parts[5].isdigit() else 0,
                rx_bytes=int(parts[6]),
                tx_packets=int(parts[7]) if parts[7].isdigit() else 0,
                tx_errors=int(parts[8]) if parts[8].isdigit() else 0,
                tx_bytes=int(parts[9]) if parts[9].isdigit() else 0,
            )
        )
    return results


# ---------------------------------------------------------------------------
# Active TCP / UDP connections
# ---------------------------------------------------------------------------


def get_active_connections(
    *,
    protocol: Optional[str] = None,
    state: Optional[str] = None,
) -> list[ConnectionInfo]:
    """Enumerate active local TCP and UDP sockets."""
    proc_map = get_process_map()
    if sys.platform == "win32":
        conns = _win_connections(proc_map)
    elif sys.platform.startswith("linux"):
        conns = _linux_connections()
    else:
        conns = _netstat_fallback_connections(proc_map)

    if protocol:
        wanted = {p.strip().upper() for p in protocol.split(",") if p.strip()}
        conns = [c for c in conns if c.protocol.upper() in wanted]
    if state:
        wanted_states = {s.strip().upper() for s in state.split(",") if s.strip()}
        conns = [c for c in conns if c.state.upper() in wanted_states]
    return conns


def _win_connections(proc_map: dict[int, str]) -> list[ConnectionInfo]:
    from ctypes import wintypes

    conns: list[ConnectionInfo] = []
    iphlp_ok = False
    try:
        iphlp = ctypes.windll.iphlpapi
        AF_INET = 2
        TCP_TABLE_OWNER_PID_ALL = 5
        UDP_TABLE_OWNER_PID = 1

        # TCP IPv4 table
        size = wintypes.DWORD(0)
        ret = iphlp.GetExtendedTcpTable(None, ctypes.byref(size), True, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if ret in (0, 122) and size.value >= 4:
            buf = ctypes.create_string_buffer(size.value)
            if iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), True, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == 0:
                iphlp_ok = True
                count = struct.unpack_from("<I", buf.raw, 0)[0]
                for i in range(min(count, (size.value - 4) // 24)):
                    st, la, lp, ra, rp, pid = struct.unpack_from("<6I", buf.raw, 4 + i * 24)
                    local_ip = socket.inet_ntoa(struct.pack("<I", la))
                    remote_ip = socket.inet_ntoa(struct.pack("<I", ra))
                    local_port = socket.ntohs(lp & 0xFFFF)
                    remote_port = socket.ntohs(rp & 0xFFFF)
                    st_name = TCP_STATE_MAP.get(st, str(st))
                    conns.append(
                        ConnectionInfo(
                            protocol="TCP",
                            local_ip=local_ip,
                            local_port=local_port,
                            remote_ip=remote_ip,
                            remote_port=remote_port,
                            state=st_name,
                            pid=pid,
                            process_name=proc_map.get(pid, ""),
                            service=lookup_service(remote_port) or lookup_service(local_port),
                        )
                    )

        # UDP IPv4 table
        usize = wintypes.DWORD(0)
        uret = iphlp.GetExtendedUdpTable(None, ctypes.byref(usize), True, AF_INET, UDP_TABLE_OWNER_PID, 0)
        if uret in (0, 122) and usize.value >= 4:
            ubuf = ctypes.create_string_buffer(usize.value)
            if iphlp.GetExtendedUdpTable(ubuf, ctypes.byref(usize), True, AF_INET, UDP_TABLE_OWNER_PID, 0) == 0:
                iphlp_ok = True
                ucount = struct.unpack_from("<I", ubuf.raw, 0)[0]
                for i in range(min(ucount, (usize.value - 4) // 12)):
                    la, lp, pid = struct.unpack_from("<3I", ubuf.raw, 4 + i * 12)
                    local_ip = socket.inet_ntoa(struct.pack("<I", la))
                    local_port = socket.ntohs(lp & 0xFFFF)
                    conns.append(
                        ConnectionInfo(
                            protocol="UDP",
                            local_ip=local_ip,
                            local_port=local_port,
                            remote_ip="*",
                            remote_port=0,
                            state="OPEN",
                            pid=pid,
                            process_name=proc_map.get(pid, ""),
                            service=lookup_service(local_port),
                        )
                    )
    except Exception:
        iphlp_ok = False

    if not iphlp_ok:
        conns = _netstat_fallback_connections(proc_map)
    return conns


def _split_endpoint(endpoint: str) -> tuple[str, int]:
    if endpoint in ("*:*", "*"):
        return "*", 0
    if endpoint.startswith("[") and "]:" in endpoint:
        host, port_s = endpoint[1:].rsplit("]:", 1)
    elif ":" in endpoint:
        host, port_s = endpoint.rsplit(":", 1)
    else:
        return endpoint, 0
    try:
        port = int(port_s)
    except ValueError:
        port = 0
    return host, port


def _netstat_fallback_connections(proc_map: dict[int, str]) -> list[ConnectionInfo]:
    conns: list[ConnectionInfo] = []
    cmd = ["netstat", "-ano"] if sys.platform == "win32" else ["netstat", "-an"]
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=3)
    except Exception:
        return conns

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not re.match(r"^(TCP|UDP|tcp|udp)", line):
            continue
        parts = line.split()
        proto = parts[0].upper()
        if proto.startswith("TCP") and len(parts) >= 4:
            lip, lport = _split_endpoint(parts[1])
            rip, rport = _split_endpoint(parts[2])
            state = parts[3].upper()
            pid = int(parts[4]) if len(parts) >= 5 and parts[4].isdigit() else None
            conns.append(
                ConnectionInfo(
                    protocol="TCP",
                    local_ip=lip,
                    local_port=lport,
                    remote_ip=rip,
                    remote_port=rport,
                    state=state,
                    pid=pid,
                    process_name=proc_map.get(pid, "") if pid is not None else "",
                    service=lookup_service(rport) or lookup_service(lport),
                )
            )
        elif proto.startswith("UDP") and len(parts) >= 3:
            lip, lport = _split_endpoint(parts[1])
            pid = int(parts[-1]) if parts[-1].isdigit() else None
            conns.append(
                ConnectionInfo(
                    protocol="UDP",
                    local_ip=lip,
                    local_port=lport,
                    remote_ip="*",
                    remote_port=0,
                    state="OPEN",
                    pid=pid,
                    process_name=proc_map.get(pid, "") if pid is not None else "",
                    service=lookup_service(lport),
                )
            )
    return conns


def _parse_linux_hex_ip(hex_addr: str) -> tuple[str, int]:
    ip_hex, port_hex = hex_addr.split(":")
    port = int(port_hex, 16)
    if len(ip_hex) == 8:
        ip = socket.inet_ntoa(struct.pack("<I", int(ip_hex, 16)))
    else:
        raw = bytes.fromhex(ip_hex)
        # /proc/net/tcp6 stores 4 little-endian 32-bit words
        reordered = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
        ip = socket.inet_ntop(socket.AF_INET6, reordered)
    return ip, port


def _linux_connections() -> list[ConnectionInfo]:
    conns: list[ConnectionInfo] = []
    sources = [("TCP", "/proc/net/tcp"), ("TCP", "/proc/net/tcp6"), ("UDP", "/proc/net/udp")]
    for proto, proc_file in sources:
        path = Path(proc_file)
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
        for line in lines:
            cols = line.split()
            if len(cols) < 4:
                continue
            lip, lport = _parse_linux_hex_ip(cols[1])
            rip, rport = _parse_linux_hex_ip(cols[2])
            state = LINUX_TCP_STATES.get(cols[3].upper(), cols[3]) if proto == "TCP" else "OPEN"
            conns.append(
                ConnectionInfo(
                    protocol=proto,
                    local_ip=lip,
                    local_port=lport,
                    remote_ip=rip,
                    remote_port=rport,
                    state=state,
                    service=lookup_service(rport) or lookup_service(lport),
                )
            )
    return conns


# ---------------------------------------------------------------------------
# Stateful throughput & connection monitor
# ---------------------------------------------------------------------------


class TrafficMonitor:
    """Computes live interface bandwidth rates across polling snapshots."""

    def __init__(self) -> None:
        self._prev_ts: Optional[float] = None
        self._prev_counters: dict[int, tuple[int, int]] = {}

    def sample(
        self,
        *,
        include_virtual: bool = False,
        protocol: Optional[str] = None,
        state: Optional[str] = None,
    ) -> dict[str, Any]:
        now = time.monotonic()
        wall_time = time.time()
        interfaces = get_interface_stats(include_virtual=include_virtual)
        connections = get_active_connections(protocol=protocol, state=state)

        elapsed = (now - self._prev_ts) if self._prev_ts is not None else 0.0
        total_rx_rate = 0.0
        total_tx_rate = 0.0
        next_counters: dict[int, tuple[int, int]] = {}

        for iface in interfaces:
            next_counters[iface.index] = (iface.rx_bytes, iface.tx_bytes)
            if elapsed > 0 and iface.index in self._prev_counters:
                prev_rx, prev_tx = self._prev_counters[iface.index]
                rx_delta = iface.rx_bytes - prev_rx
                tx_delta = iface.tx_bytes - prev_tx
                if rx_delta < 0:
                    rx_delta = (rx_delta + (1 << 32)) if sys.platform == "win32" else 0
                if tx_delta < 0:
                    tx_delta = (tx_delta + (1 << 32)) if sys.platform == "win32" else 0
                iface.rx_rate_bps = rx_delta / elapsed
                iface.tx_rate_bps = tx_delta / elapsed
                total_rx_rate += iface.rx_rate_bps
                total_tx_rate += iface.tx_rate_bps

        self._prev_ts = now
        self._prev_counters = next_counters

        state_counts = Counter(c.state for c in connections)
        proto_counts = Counter(c.protocol for c in connections)

        return {
            "timestamp": round(wall_time, 3),
            "platform": sys.platform,
            "interfaces": [i.to_dict() for i in interfaces],
            "total_rx_bytes": sum(i.rx_bytes for i in interfaces),
            "total_tx_bytes": sum(i.tx_bytes for i in interfaces),
            "total_rx_rate_bps": round(total_rx_rate, 2),
            "total_tx_rate_bps": round(total_tx_rate, 2),
            "connection_count": len(connections),
            "connections_by_protocol": dict(proto_counts),
            "connections_by_state": dict(state_counts),
            "connections": [c.to_dict() for c in connections],
        }
