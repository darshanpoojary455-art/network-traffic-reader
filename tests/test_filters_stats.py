"""Unit tests for packet filters, traffic statistics, and JSON/CSV export."""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netreader.filters import PacketFilter
from netreader.pcap import generate_sample_pcap, read_pcap
from netreader.stats import TrafficStats, export_csv, export_json


class FilterAndStatsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.pcap_path = Path(self._tmp.name) / "demo.pcap"
        generate_sample_pcap(self.pcap_path)
        self.packets = read_pcap(self.pcap_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_filters_by_protocol_port_host_and_contains(self) -> None:
        dns_only = list(PacketFilter.from_args(protocol="dns").apply(self.packets))
        self.assertGreaterEqual(len(dns_only), 6)
        self.assertTrue(all(p.protocol == "DNS" for p in dns_only))

        github_tls = list(PacketFilter.from_args(protocol="tls", contains="api.github.com").apply(self.packets))
        self.assertEqual(len(github_tls), 1)
        self.assertEqual(github_tls[0].dst_port, 443)

        port80 = list(PacketFilter.from_args(port=80).apply(self.packets))
        self.assertTrue(len(port80) > 0)
        self.assertTrue(all(80 in (p.src_port, p.dst_port) for p in port80))

        v6 = list(PacketFilter.from_args(protocol="ipv6").apply(self.packets))
        self.assertGreaterEqual(len(v6), 4)

    def test_stats_summary_and_exports(self) -> None:
        stats = TrafficStats().update(self.packets)
        summary = stats.summary()
        self.assertEqual(summary["total_packets"], len(self.packets))
        self.assertGreater(summary["total_bytes"], 1000)

        dns_domains = {d["domain"] for d in summary["dns_queries"]}
        self.assertIn("api.github.com", dns_domains)
        self.assertIn("example.com", dns_domains)

        sni_hosts = {s["sni"] for s in summary["tls_snis"]}
        self.assertIn("docs.python.org", sni_hosts)

        http_hosts = {h["host"] for h in summary["http_hosts"]}
        self.assertIn("example.com", http_hosts)

        json_out = Path(self._tmp.name) / "export.json"
        written_json = export_json(self.packets, json_out)
        self.assertEqual(written_json, len(self.packets))
        parsed = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(len(parsed["packets"]), len(self.packets))
        self.assertEqual(parsed["summary"]["total_packets"], len(self.packets))

        csv_out = Path(self._tmp.name) / "export.csv"
        written_csv = export_csv(self.packets, csv_out)
        self.assertEqual(written_csv, len(self.packets))
        with csv_out.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), len(self.packets))
        self.assertEqual(rows[0]["protocol"], "ARP")


if __name__ == "__main__":
    unittest.main()
