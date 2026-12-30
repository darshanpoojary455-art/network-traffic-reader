"""Zero-dependency interactive Web Dashboard for Network Traffic Reader."""

from __future__ import annotations

import io
import json
import struct
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional, Union
from urllib.parse import parse_qs, urlparse

from . import __version__
from .decoder import decode_packet, format_hex_dump
from .filters import PacketFilter
from .models import PacketRecord
from .monitor import TrafficMonitor
from .pcap import PcapFormatError, read_pcap, read_pcap_header
from .stats import TrafficStats

PathLike = Union[str, Path]
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB


def _decode_pcap_bytes(data: bytes) -> list[PacketRecord]:
    """Decode an in-memory .pcap payload safely."""
    stream = io.BytesIO(data)
    header = read_pcap_header(stream)
    rec_struct = struct.Struct(f"{header.endian}IIII")
    subsec_divisor = 1_000_000_000.0 if header.nanosecond else 1_000_000.0
    records: list[PacketRecord] = []
    idx = 0
    while True:
        rec_hdr = stream.read(16)
        if len(rec_hdr) < 16:
            break
        ts_sec, ts_subsec, incl_len, orig_len = rec_struct.unpack(rec_hdr)
        raw_pkt = stream.read(incl_len)
        if len(raw_pkt) < incl_len:
            break
        idx += 1
        records.append(
            decode_packet(
                raw_pkt,
                index=idx,
                timestamp=ts_sec + (ts_subsec / subsec_divisor),
                original_length=orig_len,
                link_type=header.link_type,
            )
        )
    return records


class DashboardState:
    """Thread-safe shared state for the local web dashboard."""

    def __init__(self, pcap_path: Optional[PathLike] = None) -> None:
        self._lock = threading.Lock()
        self.source_name = "(no capture loaded)"
        self.packets: list[PacketRecord] = []
        self.summary: dict[str, Any] = TrafficStats().summary()
        self.monitor = TrafficMonitor()
        # Prime baseline counters so first UI refresh can compute rates immediately
        self.monitor.sample()
        if pcap_path is not None:
            self.load_pcap_file(pcap_path)

    def load_pcap_file(self, path: PathLike) -> None:
        p = Path(path)
        packets = read_pcap(p)
        summary = TrafficStats().update(packets).summary()
        with self._lock:
            self.source_name = p.name
            self.packets = packets
            self.summary = summary

    def load_pcap_bytes(self, filename: str, raw: bytes) -> dict[str, Any]:
        packets = _decode_pcap_bytes(raw)
        summary = TrafficStats().update(packets).summary()
        with self._lock:
            self.source_name = filename or "uploaded.pcap"
            self.packets = packets
            self.summary = summary
        return {"source": self.source_name, "packet_count": len(packets), "summary": summary}

    def snapshot_packets(
        self,
        *,
        protocol: Optional[str] = None,
        query: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
    ) -> dict[str, Any]:
        flt = PacketFilter.from_args(protocol=protocol, contains=query)
        with self._lock:
            matched = list(flt.apply(self.packets)) if not flt.is_empty() else list(self.packets)
            source = self.source_name
        total = len(matched)
        sliced = matched[offset : offset + max(1, min(limit, 2000))]
        return {
            "source": source,
            "total": total,
            "offset": offset,
            "packets": [pkt.to_dict() for pkt in sliced],
        }

    def get_packet(self, index: int) -> Optional[dict[str, Any]]:
        with self._lock:
            for pkt in self.packets:
                if pkt.index == index:
                    data = pkt.to_dict(include_hex=True)
                    data["hex_dump"] = format_hex_dump(pkt.raw_data, max_bytes=1024)
                    return data
        return None

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            return {"source": self.source_name, **self.summary}

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "version": __version__,
                "source": self.source_name,
                "packet_count": len(self.packets),
            }


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Network Traffic Reader</title>
<style>
  :root {
    --bg: #0b1120;
    --panel: #111a2e;
    --panel-alt: #16223b;
    --border: #243354;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --green: #34d399;
    --yellow: #fbbf24;
    --pink: #f472b6;
    --red: #f87171;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: radial-gradient(circle at top right, #13213e 0%, var(--bg) 55%);
    color: var(--text);
    min-height: 100vh;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 16px 24px;
    background: rgba(17, 26, 46, 0.9);
    border-bottom: 1px solid var(--border);
    backdrop-filter: blur(8px);
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 34px; height: 34px; border-radius: 9px;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    display: grid; place-items: center; font-weight: 800; color: #08101f;
  }
  .brand h1 { margin: 0; font-size: 1.08rem; letter-spacing: 0.01em; }
  .brand small { display: block; color: var(--muted); font-size: 0.78rem; }
  .tabs { display: flex; gap: 8px; }
  .tab-btn {
    border: 1px solid var(--border);
    background: var(--panel-alt);
    color: var(--muted);
    padding: 8px 14px;
    border-radius: 8px;
    cursor: pointer;
    font-weight: 600;
    font-size: 0.85rem;
    transition: all 0.15s ease;
  }
  .tab-btn:hover { color: var(--text); border-color: var(--accent); }
  .tab-btn.active {
    background: rgba(56, 189, 248, 0.16);
    border-color: var(--accent);
    color: var(--accent);
  }
  .upload-label {
    display: inline-flex; align-items: center; gap: 6px;
    background: linear-gradient(135deg, #0284c7, #4f46e5);
    color: #fff; padding: 8px 14px; border-radius: 8px;
    font-size: 0.84rem; font-weight: 600; cursor: pointer;
  }
  .upload-label input { display: none; }
  main { max-width: 1380px; margin: 0 auto; padding: 20px 24px 40px; }
  .grid-4 {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
  }
  .kpi-label { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .kpi-val { font-size: 1.55rem; font-weight: 700; margin-top: 6px; font-family: var(--mono); }
  .kpi-sub { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
  .toolbar {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    margin-bottom: 14px;
  }
  input[type="search"], select {
    background: var(--panel); border: 1px solid var(--border); color: var(--text);
    padding: 9px 12px; border-radius: 8px; font-size: 0.88rem; outline: none;
  }
  input[type="search"] { flex: 1; min-width: 220px; }
  input[type="search"]:focus, select:focus { border-color: var(--accent); }
  .split { display: grid; grid-template-columns: 1.6fr 1fr; gap: 16px; }
  @media (max-width: 980px) { .split { grid-template-columns: 1fr; } }
  .table-wrap {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    overflow: auto; max-height: 62vh;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th {
    position: sticky; top: 0; background: var(--panel-alt);
    text-align: left; padding: 10px 12px; color: var(--muted);
    font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em;
    border-bottom: 1px solid var(--border);
  }
  td {
    padding: 8px 12px; border-bottom: 1px solid rgba(36, 51, 84, 0.65);
    font-family: var(--mono); white-space: nowrap;
  }
  td.info-col { white-space: normal; font-family: var(--sans); color: #cbd5e1; max-width: 360px; }
  tbody tr { cursor: pointer; transition: background 0.1s ease; }
  tbody tr:hover { background: rgba(56, 189, 248, 0.08); }
  tbody tr.selected { background: rgba(56, 189, 248, 0.18); }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 0.73rem; font-weight: 700; font-family: var(--mono);
  }
  .p-TCP { background: rgba(56,189,248,0.16); color: #38bdf8; }
  .p-UDP { background: rgba(129,140,248,0.18); color: #a5b4fc; }
  .p-DNS, .p-MDNS { background: rgba(52,211,153,0.16); color: #34d399; }
  .p-HTTP { background: rgba(251,191,36,0.18); color: #fbbf24; }
  .p-TLS, .p-QUIC { background: rgba(244,114,182,0.18); color: #f472b6; }
  .p-ICMP, .p-ICMPv6 { background: rgba(248,113,113,0.18); color: #f87171; }
  .p-ARP, .p-SSH, .p-NTP { background: rgba(250,204,21,0.15); color: #fde047; }
  .p-DEFAULT { background: rgba(148,163,184,0.16); color: #cbd5e1; }
  .inspector {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px; max-height: 62vh; overflow: auto;
  }
  .inspector h3 { margin: 0 0 10px; font-size: 0.95rem; color: var(--accent); }
  .layer-box {
    background: var(--panel-alt); border: 1px solid var(--border);
    border-radius: 8px; padding: 10px 12px; margin-bottom: 10px;
  }
  .layer-title { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--accent); margin-bottom: 6px; font-weight: 700; }
  .kv { display: grid; grid-template-columns: 130px 1fr; gap: 4px 10px; font-size: 0.8rem; }
  .kv .k { color: var(--muted); }
  .kv .v { font-family: var(--mono); word-break: break-all; }
  pre.hex {
    background: #070c17; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px; overflow: auto; font-family: var(--mono); font-size: 0.75rem;
    line-height: 1.45; color: #93c5fd; margin: 0;
  }
  .bar-row { display: grid; grid-template-columns: 76px 1fr 120px; align-items: center; gap: 10px; margin-bottom: 9px; font-size: 0.83rem; }
  .bar-track { background: #0a1020; border-radius: 999px; height: 10px; overflow: hidden; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, var(--accent), var(--accent-2)); border-radius: 999px; }
  .hidden { display: none !important; }
  .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  @media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } }
  .pill-list { display: flex; flex-wrap: wrap; gap: 8px; }
  .pill {
    background: var(--panel-alt); border: 1px solid var(--border);
    padding: 5px 10px; border-radius: 999px; font-family: var(--mono); font-size: 0.8rem;
  }
  .toast {
    position: fixed; bottom: 20px; right: 20px; background: #0f172a;
    border: 1px solid var(--accent); padding: 10px 16px; border-radius: 10px;
    font-size: 0.86rem; box-shadow: 0 10px 30px rgba(0,0,0,0.4);
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">NR</div>
    <div>
      <h1>Network Traffic Reader</h1>
      <small id="source-label">Loading capture...</small>
    </div>
  </div>
  <div class="tabs">
    <button class="tab-btn active" data-tab="packets">Packets</button>
    <button class="tab-btn" data-tab="analytics">Analytics</button>
    <button class="tab-btn" data-tab="monitor">Live Monitor</button>
  </div>
  <label class="upload-label">
    Upload .pcap
    <input type="file" id="pcap-upload" accept=".pcap,.cap" />
  </label>
</header>

<main>
  <!-- PACKETS TAB -->
  <section id="tab-packets">
    <div class="toolbar">
      <input type="search" id="search-input" placeholder="Search IP, port, domain, TLS SNI, HTTP path, info..." />
      <select id="proto-select">
        <option value="">All Protocols</option>
        <option value="DNS">DNS</option>
        <option value="HTTP">HTTP</option>
        <option value="TLS">TLS</option>
        <option value="TCP">TCP</option>
        <option value="UDP">UDP</option>
        <option value="ICMP">ICMP</option>
        <option value="ICMPv6">ICMPv6</option>
        <option value="ARP">ARP</option>
        <option value="SSH">SSH</option>
      </select>
      <span id="match-count" style="color: var(--muted); font-size: 0.84rem;">0 packets</span>
    </div>
    <div class="split">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th><th>Time</th><th>Proto</th><th>Source</th><th>Destination</th><th>Len</th><th>Info</th>
            </tr>
          </thead>
          <tbody id="packet-tbody"></tbody>
        </table>
      </div>
      <div class="inspector" id="packet-inspector">
        <h3>Packet Inspector</h3>
        <p style="color: var(--muted); font-size: 0.86rem;">Select any packet row to inspect decoded Ethernet, IP, TCP/UDP, DNS, HTTP, TLS SNI headers and raw hex/ASCII payload.</p>
      </div>
    </div>
  </section>

  <!-- ANALYTICS TAB -->
  <section id="tab-analytics" class="hidden">
    <div class="grid-4" id="summary-kpis"></div>
    <div class="two-col">
      <div class="card">
        <h3 style="margin-top:0; font-size:0.95rem; color:var(--accent);">Protocol Distribution</h3>
        <div id="proto-bars"></div>
      </div>
      <div class="card">
        <h3 style="margin-top:0; font-size:0.95rem; color:var(--accent);">Observed Domains & Hosts</h3>
        <div id="observed-domains"></div>
      </div>
    </div>
    <div class="card" style="margin-top:16px;">
      <h3 style="margin-top:0; font-size:0.95rem; color:var(--accent);">Top Conversations</h3>
      <table>
        <thead><tr><th>Source IP</th><th>Destination IP</th><th>Protocol</th><th>Packets</th><th>Bytes</th></tr></thead>
        <tbody id="convos-tbody"></tbody>
      </table>
    </div>
  </section>

  <!-- LIVE MONITOR TAB -->
  <section id="tab-monitor" class="hidden">
    <div class="toolbar">
      <button class="tab-btn active" id="refresh-toggle">Auto-Refresh: ON (2s)</button>
      <button class="tab-btn" id="refresh-now">Refresh Now</button>
      <span id="monitor-meta" style="color:var(--muted); font-size:0.84rem;"></span>
    </div>
    <div class="grid-4" id="monitor-kpis"></div>
    <div class="card" style="margin-bottom:16px;">
      <h3 style="margin-top:0; font-size:0.95rem; color:var(--accent);">Network Interfaces</h3>
      <div style="overflow:auto;">
        <table>
          <thead><tr><th>Interface</th><th>Status</th><th>RX Total</th><th>TX Total</th><th>RX Rate</th><th>TX Rate</th></tr></thead>
          <tbody id="iface-tbody"></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3 style="margin-top:0; font-size:0.95rem; color:var(--accent);">Active Connections</h3>
      <div style="overflow:auto; max-height:42vh;">
        <table>
          <thead><tr><th>Proto</th><th>Local</th><th>Remote</th><th>State</th><th>PID</th><th>Process / Service</th></tr></thead>
          <tbody id="conn-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>
</main>
<div id="toast" class="toast hidden"></div>

<script>
const state = { selectedId: null, autoRefresh: true, activeTab: 'packets', monitorTimer: null };

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtBytes(b) {
  const units = ['B','KB','MB','GB','TB'];
  let n = Number(b || 0), i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return i === 0 ? `${Math.round(n)} B` : `${n.toFixed(1)} ${units[i]}`;
}
function badge(proto) {
  const known = ['TCP','UDP','DNS','MDNS','HTTP','TLS','QUIC','ICMP','ICMPv6','ARP','SSH','NTP'];
  const cls = known.includes(proto) ? `p-${proto}` : 'p-DEFAULT';
  return `<span class="badge ${cls}">${esc(proto)}</span>`;
}
function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add('hidden'), 3200);
}

async function fetchPackets() {
  const q = document.getElementById('search-input').value.trim();
  const proto = document.getElementById('proto-select').value;
  const params = new URLSearchParams();
  if (q) params.set('q', q);
  if (proto) params.set('proto', proto);
  const res = await fetch('/api/packets?' + params.toString());
  const data = await res.json();
  document.getElementById('source-label').textContent = `Source: ${data.source} (${data.total} shown)`;
  document.getElementById('match-count').textContent = `${data.total} packet${data.total === 1 ? '' : 's'}`;
  const tbody = document.getElementById('packet-tbody');
  tbody.innerHTML = data.packets.map(p => `
    <tr data-idx="${p.index}" class="${state.selectedId === p.index ? 'selected' : ''}">
      <td>${p.index}</td>
      <td>${esc(p.short_time)}</td>
      <td>${badge(p.protocol)}</td>
      <td>${esc(p.src_endpoint)}</td>
      <td>${esc(p.dst_endpoint)}</td>
      <td>${p.length}</td>
      <td class="info-col">${esc(p.info)}</td>
    </tr>`).join('');
  tbody.querySelectorAll('tr').forEach(row => {
    row.addEventListener('click', () => inspectPacket(Number(row.dataset.idx)));
  });
}

async function inspectPacket(idx) {
  state.selectedId = idx;
  document.querySelectorAll('#packet-tbody tr').forEach(r => r.classList.toggle('selected', Number(r.dataset.idx) === idx));
  const res = await fetch(`/api/packet/${idx}`);
  if (!res.ok) return;
  const p = await res.json();
  const layers = Object.entries(p.details || {}).map(([name, obj]) => {
    const rows = Object.entries(obj || {}).map(([k, v]) =>
      `<div class="k">${esc(k)}</div><div class="v">${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</div>`
    ).join('');
    return `<div class="layer-box"><div class="layer-title">${esc(name)}</div><div class="kv">${rows}</div></div>`;
  }).join('');
  document.getElementById('packet-inspector').innerHTML = `
    <h3>Packet #${p.index} — ${badge(p.protocol)} <span style="color:var(--muted); font-size:0.8rem;">${p.length} bytes</span></h3>
    <div class="layer-box">
      <div class="layer-title">Frame Overview</div>
      <div class="kv">
        <div class="k">Timestamp</div><div class="v">${esc(p.time)}</div>
        <div class="k">Source</div><div class="v">${esc(p.src_endpoint)}</div>
        <div class="k">Destination</div><div class="v">${esc(p.dst_endpoint)}</div>
        <div class="k">Summary</div><div class="v">${esc(p.info)}</div>
      </div>
    </div>
    ${layers}
    <div class="layer-title" style="margin-top:10px;">Raw Hex / ASCII</div>
    <pre class="hex">${esc(p.hex_dump)}</pre>
  `;
}

async function fetchSummary() {
  const res = await fetch('/api/summary');
  const s = await res.json();
  document.getElementById('summary-kpis').innerHTML = `
    <div class="card"><div class="kpi-label">Total Packets</div><div class="kpi-val">${s.total_packets}</div><div class="kpi-sub">${s.packets_per_second} pkt/s</div></div>
    <div class="card"><div class="kpi-label">Traffic Volume</div><div class="kpi-val">${fmtBytes(s.total_bytes)}</div><div class="kpi-sub">Avg ${s.avg_packet_bytes} B / pkt</div></div>
    <div class="card"><div class="kpi-label">Duration</div><div class="kpi-val">${Number(s.duration_seconds).toFixed(2)}s</div><div class="kpi-sub">${fmtBytes(s.bytes_per_second)}/s</div></div>
    <div class="card"><div class="kpi-label">Unique Protocols</div><div class="kpi-val">${(s.protocols || []).length}</div><div class="kpi-sub">Source: ${esc(s.source)}</div></div>
  `;
  const maxP = Math.max(1, ...(s.protocols || []).map(x => x.packets));
  document.getElementById('proto-bars').innerHTML = (s.protocols || []).map(row => `
    <div class="bar-row">
      <div>${badge(row.protocol)}</div>
      <div class="bar-track"><div class="bar-fill" style="width:${Math.max(4, row.packets / maxP * 100)}%"></div></div>
      <div style="text-align:right; font-family:var(--mono); color:var(--muted);">${row.packets} (${row.percent}%)</div>
    </div>
  `).join('') || '<p style="color:var(--muted);">No packets loaded.</p>';

  const chips = [
    ...(s.dns_queries || []).map(d => `<span class="pill">DNS: ${esc(d.domain)} (${d.count})</span>`),
    ...(s.tls_snis || []).map(d => `<span class="pill">SNI: ${esc(d.sni)} (${d.count})</span>`),
    ...(s.http_hosts || []).map(d => `<span class="pill">HTTP: ${esc(d.host)} (${d.count})</span>`),
  ];
  document.getElementById('observed-domains').innerHTML = chips.length
    ? `<div class="pill-list">${chips.join('')}</div>`
    : '<p style="color:var(--muted);">No DNS, TLS SNI, or HTTP hosts observed in this capture.</p>';

  document.getElementById('convos-tbody').innerHTML = (s.top_conversations || []).map(c => `
    <tr>
      <td>${esc(c.src_ip)}</td><td>${esc(c.dst_ip)}</td>
      <td>${badge(c.protocol)}</td><td>${c.packets}</td><td>${fmtBytes(c.bytes)}</td>
    </tr>
  `).join('') || '<tr><td colspan="5" style="color:var(--muted);">No conversations yet.</td></tr>';
}

async function fetchMonitor() {
  const res = await fetch('/api/monitor');
  const m = await res.json();
  document.getElementById('monitor-meta').textContent = `Updated ${new Date(m.timestamp * 1000).toLocaleTimeString()} · ${m.platform}`;
  document.getElementById('monitor-kpis').innerHTML = `
    <div class="card"><div class="kpi-label">RX Bandwidth</div><div class="kpi-val" style="color:var(--green);">${fmtBytes(m.total_rx_rate_bps)}/s</div><div class="kpi-sub">Total RX: ${fmtBytes(m.total_rx_bytes)}</div></div>
    <div class="card"><div class="kpi-label">TX Bandwidth</div><div class="kpi-val" style="color:var(--accent);">${fmtBytes(m.total_tx_rate_bps)}/s</div><div class="kpi-sub">Total TX: ${fmtBytes(m.total_tx_bytes)}</div></div>
    <div class="card"><div class="kpi-label">Interfaces</div><div class="kpi-val">${(m.interfaces || []).length}</div><div class="kpi-sub">Active adapters</div></div>
    <div class="card"><div class="kpi-label">Active Sockets</div><div class="kpi-val">${m.connection_count}</div><div class="kpi-sub">TCP ${(m.connections_by_protocol?.TCP || 0)} · UDP ${(m.connections_by_protocol?.UDP || 0)}</div></div>
  `;
  document.getElementById('iface-tbody').innerHTML = (m.interfaces || []).map(i => `
    <tr>
      <td class="info-col">${esc(i.name)}</td><td>${esc(i.status)}</td>
      <td>${fmtBytes(i.rx_bytes)}</td><td>${fmtBytes(i.tx_bytes)}</td>
      <td style="color:var(--green);">${fmtBytes(i.rx_rate_bps)}/s</td>
      <td style="color:var(--accent);">${fmtBytes(i.tx_rate_bps)}/s</td>
    </tr>
  `).join('') || '<tr><td colspan="6" style="color:var(--muted);">No active interfaces reported.</td></tr>';

  document.getElementById('conn-tbody').innerHTML = (m.connections || []).slice(0, 120).map(c => `
    <tr>
      <td>${badge(c.protocol)}</td><td>${esc(c.local_endpoint)}</td><td>${esc(c.remote_endpoint)}</td>
      <td>${esc(c.state)}</td><td>${c.pid ?? '-'}</td>
      <td class="info-col">${esc(c.process_name || '-')}${c.service ? ' (' + esc(c.service) + ')' : ''}</td>
    </tr>
  `).join('') || '<tr><td colspan="6" style="color:var(--muted);">No active sockets reported.</td></tr>';
}

document.querySelectorAll('.tabs .tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    state.activeTab = btn.dataset.tab;
    document.querySelectorAll('.tabs .tab-btn').forEach(b => b.classList.toggle('active', b === btn));
    ['packets', 'analytics', 'monitor'].forEach(t => {
      document.getElementById('tab-' + t).classList.toggle('hidden', t !== state.activeTab);
    });
    if (state.activeTab === 'analytics') fetchSummary();
    if (state.activeTab === 'monitor') fetchMonitor();
  });
});

document.getElementById('search-input').addEventListener('input', fetchPackets);
document.getElementById('proto-select').addEventListener('change', fetchPackets);
document.getElementById('refresh-now').addEventListener('click', fetchMonitor);
document.getElementById('refresh-toggle').addEventListener('click', (e) => {
  state.autoRefresh = !state.autoRefresh;
  e.target.textContent = state.autoRefresh ? 'Auto-Refresh: ON (2s)' : 'Auto-Refresh: OFF';
  e.target.classList.toggle('active', state.autoRefresh);
});

document.getElementById('pcap-upload').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    const buf = await file.arrayBuffer();
    const res = await fetch('/api/upload?name=' + encodeURIComponent(file.name), {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: buf,
    });
    const out = await res.json();
    if (!res.ok) throw new Error(out.error || 'Upload failed');
    state.selectedId = null;
    await fetchPackets();
    await fetchSummary();
    showToast(`Loaded ${out.packet_count} packets from ${out.source}`);
  } catch (err) {
    showToast('Error: ' + err.message);
  }
  e.target.value = '';
});

setInterval(() => {
  if (state.activeTab === 'monitor' && state.autoRefresh) fetchMonitor();
}, 2000);

fetchPackets();
fetchSummary();
</script>
</body>
</html>
"""


def _make_handler(state: DashboardState) -> type[BaseHTTPRequestHandler]:
    class NetReaderHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            # Keep terminal output quiet unless debugging
            return

        def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                self._send_html(DASHBOARD_HTML)
                return

            if path == "/api/status":
                self._send_json(state.get_status())
                return

            if path == "/api/summary":
                self._send_json(state.get_summary())
                return

            if path == "/api/monitor":
                proto = qs.get("proto", [None])[0]
                conn_state = qs.get("state", [None])[0]
                self._send_json(state.monitor.sample(protocol=proto, state=conn_state))
                return

            if path == "/api/packets":
                proto = qs.get("proto", [None])[0]
                query = qs.get("q", [None])[0]
                try:
                    limit = int(qs.get("limit", ["500"])[0])
                    offset = int(qs.get("offset", ["0"])[0])
                except ValueError:
                    self._send_json({"error": "Invalid limit or offset"}, HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(
                    state.snapshot_packets(protocol=proto, query=query, limit=limit, offset=max(0, offset))
                )
                return

            if path.startswith("/api/packet/"):
                raw_id = path.rsplit("/", 1)[-1]
                if not raw_id.isdigit():
                    self._send_json({"error": "Invalid packet index"}, HTTPStatus.BAD_REQUEST)
                    return
                pkt = state.get_packet(int(raw_id))
                if pkt is None:
                    self._send_json({"error": "Packet not found"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json(pkt)
                return

            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api/upload":
                self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
                return

            qs = parse_qs(parsed.query)
            filename = Path(qs.get("name", ["uploaded.pcap"])[0]).name
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json({"error": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
                return
            if content_length <= 0 or content_length > MAX_UPLOAD_BYTES:
                self._send_json(
                    {"error": f"Upload must be between 1 byte and {MAX_UPLOAD_BYTES // (1024 * 1024)} MB."},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            raw = self.rfile.read(content_length)
            try:
                result = state.load_pcap_bytes(filename, raw)
            except PcapFormatError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json(result, HTTPStatus.OK)

    return NetReaderHandler


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    pcap_path: Optional[PathLike] = None,
) -> tuple[ThreadingHTTPServer, DashboardState]:
    """Instantiate the dashboard HTTP server without blocking."""
    state = DashboardState(pcap_path=pcap_path)
    server = ThreadingHTTPServer((host, port), _make_handler(state))
    return server, state
