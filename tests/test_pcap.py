"""Unit tests for PCAP binary reading, writing, endianness, and sample generation."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netreader.decoder import ETHERTYPE_IPV4, LINKTYPE_ETHERNET
from netreader.pcap import (
    PcapFormatError,
    PcapWriter,
    _eth,
    _ipv4,
    _tcp,
    generate_sample_pcap,
    read_pcap,
)


class PcapTests(unittest.TestCase):
    def test_roundtrip_little_big_endian_and_nanosecond(self) -> None:
        frame = _eth("aa:bb:cc:11:22:33", "de:ad:be:ef:00:01", ETHERTYPE_IPV4, _ipv4("10.1.1.1", "10.1.1.2", 6, _tcp(5000, 443, 1, 0, 0x02)))
        with tempfile.TemporaryDirectory() as tmp:
            for endian, ns in (("<", False), (">", False), ("<", True), (">", True)):
                path = Path(tmp) / f"test_{'le' if endian == '<' else 'be'}_{'ns' if ns else 'us'}.pcap"
                with PcapWriter(path, link_type=LINKTYPE_ETHERNET, endian=endian, nanosecond=ns) as w:
                    w.write_packet(frame, timestamp=1735560000.123456)
                packets = read_pcap(path)
                self.assertEqual(len(packets), 1)
                self.assertEqual(packets[0].src_ip, "10.1.1.1")
                self.assertEqual(packets[0].dst_port, 443)
                self.assertAlmostEqual(packets[0].timestamp, 1735560000.123456, places=5)

    def test_invalid_and_pcapng_headers_raise_clear_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "not_a_pcap.bin"
            bad_path.write_bytes(b"NOT_PCAP_DATA" * 4)
            with self.assertRaises(PcapFormatError):
                read_pcap(bad_path)

            ng_path = Path(tmp) / "sample.pcapng"
            ng_path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 32)
            with self.assertRaises(PcapFormatError) as ctx:
                read_pcap(ng_path)
            self.assertIn("PCAPNG", str(ctx.exception))

    def test_generate_sample_pcap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "demo.pcap"
            count = generate_sample_pcap(sample)
            self.assertGreaterEqual(count, 25)
            packets = read_pcap(sample)
            self.assertEqual(len(packets), count)
            protocols = {p.protocol for p in packets}
            self.assertTrue({"ARP", "DNS", "HTTP", "TLS", "ICMP", "TCP", "ICMPv6"}.issubset(protocols))


if __name__ == "__main__":
    unittest.main()
