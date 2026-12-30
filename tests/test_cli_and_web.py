"""Integration tests for CLI commands, live monitor snapshot, and Web Dashboard HTTP API."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netreader.cli import main as cli_main
from netreader.monitor import TrafficMonitor
from netreader.pcap import generate_sample_pcap
from netreader.web import create_server


class CliAndWebTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.pcap_path = Path(self._tmp.name) / "demo.pcap"
        generate_sample_pcap(self.pcap_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(args)
        return code, out.getvalue(), err.getvalue()

    def test_cli_sample_read_and_summary(self) -> None:
        out_pcap = Path(self._tmp.name) / "generated.pcap"
        code, stdout, _ = self._run_cli(["sample", "-o", str(out_pcap)])
        self.assertEqual(code, 0)
        self.assertTrue(out_pcap.exists())
        self.assertIn("Generated sample capture", stdout)

        code, stdout, _ = self._run_cli(["read", str(out_pcap), "--proto", "tls", "--no-color", "--summary"])
        self.assertEqual(code, 0)
        self.assertIn("api.github.com", stdout)
        self.assertIn("NETWORK TRAFFIC SUMMARY", stdout)

        code, stdout, _ = self._run_cli(["summary", str(out_pcap), "--json"])
        self.assertEqual(code, 0)
        data = json.loads(stdout)
        self.assertGreaterEqual(data["total_packets"], 25)

    def test_cli_monitor_json(self) -> None:
        code, stdout, _ = self._run_cli(["monitor", "--interval", "0.1", "--iterations", "1", "--json"])
        self.assertEqual(code, 0)
        snap = json.loads(stdout)
        self.assertIn("interfaces", snap)
        self.assertIn("connections", snap)
        self.assertIn("total_rx_rate_bps", snap)

    def test_monitor_sampler_direct(self) -> None:
        mon = TrafficMonitor()
        s1 = mon.sample()
        s2 = mon.sample()
        self.assertIn("interfaces", s1)
        self.assertGreaterEqual(s2["total_rx_rate_bps"], 0.0)

    def test_web_dashboard_api_endpoints(self) -> None:
        server, _state = create_server(host="127.0.0.1", port=0, pcap_path=self.pcap_path)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            # 1. HTML index
            with opener.open(f"{base}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("Network Traffic Reader", html)

            # 2. Status
            with opener.open(f"{base}/api/status", timeout=5) as resp:
                status = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(status["packet_count"], 25)

            # 3. Filtered packets
            with opener.open(f"{base}/api/packets?proto=HTTP&q=health", timeout=5) as resp:
                pkts = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(pkts["total"], 1)
                self.assertIn("/api/v1/health", pkts["packets"][0]["info"])

            # 4. Single packet inspector with hex dump
            with opener.open(f"{base}/api/packet/1", timeout=5) as resp:
                pkt1 = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(pkt1["protocol"], "ARP")
                self.assertIn("0000  ", pkt1["hex_dump"])

            # 5. Summary & Monitor
            with opener.open(f"{base}/api/summary", timeout=5) as resp:
                summary = json.loads(resp.read().decode("utf-8"))
                self.assertIn("protocols", summary)

            with opener.open(f"{base}/api/monitor", timeout=5) as resp:
                monitor = json.loads(resp.read().decode("utf-8"))
                self.assertIn("interfaces", monitor)

            # 6. Upload .pcap via POST /api/upload
            raw_pcap = self.pcap_path.read_bytes()
            req = urllib.request.Request(
                f"{base}/api/upload?name=reupload.pcap",
                data=raw_pcap,
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            with opener.open(req, timeout=5) as resp:
                uploaded = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(uploaded["source"], "reupload.pcap")
                self.assertGreaterEqual(uploaded["packet_count"], 25)

            # 7. Invalid upload returns 400
            bad_req = urllib.request.Request(
                f"{base}/api/upload?name=bad.pcap",
                data=b"not a pcap file at all!!123456",
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(bad_req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
