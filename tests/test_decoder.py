"""Unit tests for the multi-layer packet decoder."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netreader.decoder import (
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    ETHERTYPE_VLAN,
    LINKTYPE_ETHERNET,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_NULL,
    LINKTYPE_RAW,
    decode_packet,
    format_hex_dump,
)
from netreader.pcap import (
    _arp,
    _dns_query,
    _dns_response,
    _eth,
    _icmp,
    _ipv4,
    _ipv6,
    _tcp,
    _tls_client_hello,
    _udp,
)


class DecoderTests(unittest.TestCase):
    def test_decode_arp_request_and_reply(self) -> None:
        raw_req = _eth("aa:bb:cc:11:22:33", "ff:ff:ff:ff:ff:ff", ETHERTYPE_ARP, _arp(1, "aa:bb:cc:11:22:33", "192.168.1.42", "00:00:00:00:00:00", "192.168.1.1"))
        pkt = decode_packet(raw_req, index=1, timestamp=1000.5)
        self.assertEqual(pkt.protocol, "ARP")
        self.assertEqual(pkt.src_ip, "192.168.1.42")
        self.assertEqual(pkt.dst_ip, "192.168.1.1")
        self.assertIn("Who has 192.168.1.1?", pkt.info)

        raw_rep = _eth("de:ad:be:ef:00:01", "aa:bb:cc:11:22:33", ETHERTYPE_ARP, _arp(2, "de:ad:be:ef:00:01", "192.168.1.1", "aa:bb:cc:11:22:33", "192.168.1.42"))
        pkt2 = decode_packet(raw_rep, index=2)
        self.assertEqual(pkt2.details["arp"]["operation"], "Reply")
        self.assertIn("is at de:ad:be:ef:00:01", pkt2.info)

    def test_decode_dns_query_and_compressed_response(self) -> None:
        q_raw = _eth("aa:bb:cc:11:22:33", "de:ad:be:ef:00:01", ETHERTYPE_IPV4, _ipv4("10.0.0.2", "8.8.8.8", 17, _udp(51000, 53, _dns_query(0x1234, "api.github.com"))))
        q_pkt = decode_packet(q_raw)
        self.assertEqual(q_pkt.protocol, "DNS")
        self.assertEqual(q_pkt.details["dns"]["kind"], "query")
        self.assertEqual(q_pkt.details["dns"]["questions"][0]["name"], "api.github.com")

        r_raw = _eth("de:ad:be:ef:00:01", "aa:bb:cc:11:22:33", ETHERTYPE_IPV4, _ipv4("8.8.8.8", "10.0.0.2", 17, _udp(53, 51000, _dns_response(0x1234, "api.github.com", "140.82.121.6"))))
        r_pkt = decode_packet(r_raw)
        self.assertEqual(r_pkt.protocol, "DNS")
        self.assertEqual(r_pkt.details["dns"]["kind"], "response")
        self.assertEqual(r_pkt.details["dns"]["answers"], ["140.82.121.6"])

    def test_decode_http_request_and_response(self) -> None:
        req_payload = b"GET /health HTTP/1.1\r\nHost: service.local\r\nUser-Agent: test\r\n\r\n"
        req_raw = _eth("aa:bb:cc:11:22:33", "de:ad:be:ef:00:01", ETHERTYPE_IPV4, _ipv4("10.0.0.2", "10.0.0.5", 6, _tcp(40000, 80, 10, 20, 0x18, req_payload)))
        req_pkt = decode_packet(req_raw)
        self.assertEqual(req_pkt.protocol, "HTTP")
        self.assertEqual(req_pkt.details["http"]["method"], "GET")
        self.assertEqual(req_pkt.details["http"]["host"], "service.local")
        self.assertIn("GET /health", req_pkt.info)

        resp_payload = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nok"
        resp_raw = _eth("de:ad:be:ef:00:01", "aa:bb:cc:11:22:33", ETHERTYPE_IPV4, _ipv4("10.0.0.5", "10.0.0.2", 6, _tcp(80, 40000, 20, 70, 0x18, resp_payload)))
        resp_pkt = decode_packet(resp_raw)
        self.assertEqual(resp_pkt.protocol, "HTTP")
        self.assertEqual(resp_pkt.details["http"]["status_code"], "200")

    def test_decode_tls_client_hello_sni(self) -> None:
        tls_raw = _eth("aa:bb:cc:11:22:33", "de:ad:be:ef:00:01", ETHERTYPE_IPV4, _ipv4("192.168.1.42", "140.82.121.6", 6, _tcp(51500, 443, 1, 1, 0x18, _tls_client_hello("docs.python.org"))))
        pkt = decode_packet(tls_raw)
        self.assertEqual(pkt.protocol, "TLS")
        self.assertEqual(pkt.details["tls"]["version"], "TLS 1.3")
        self.assertEqual(pkt.details["tls"]["sni"], "docs.python.org")
        self.assertIn("SNI=docs.python.org", pkt.info)

    def test_decode_icmp_and_ipv6(self) -> None:
        icmp_raw = _eth("aa:bb:cc:11:22:33", "de:ad:be:ef:00:01", ETHERTYPE_IPV4, _ipv4("192.168.1.42", "8.8.8.8", 1, _icmp(8, 0, 0x11, 1)))
        icmp_pkt = decode_packet(icmp_raw)
        self.assertEqual(icmp_pkt.protocol, "ICMP")
        self.assertEqual(icmp_pkt.details["icmp"]["type_name"], "Echo Request")

        v6_raw = _eth("aa:bb:cc:11:22:33", "de:ad:be:ef:00:01", ETHERTYPE_IPV6, _ipv6("2001:db8::1", "2001:db8::2", 58, struct.pack("!BBHHH", 128, 0, 0, 1, 1)))
        v6_pkt = decode_packet(v6_raw)
        self.assertEqual(v6_pkt.network_proto, "IPv6")
        self.assertEqual(v6_pkt.protocol, "ICMPv6")
        self.assertEqual(v6_pkt.src_ip, "2001:db8::1")

    def test_link_layer_variants_and_vlan(self) -> None:
        ip_pkt = _ipv4("127.0.0.1", "127.0.0.1", 6, _tcp(12345, 8080, 1, 0, 0x02))

        raw_rec = decode_packet(ip_pkt, link_type=LINKTYPE_RAW)
        self.assertEqual(raw_rec.protocol, "TCP")
        self.assertEqual(raw_rec.tcp_flags, ("SYN",))

        loop_rec = decode_packet(struct.pack("<I", 2) + ip_pkt, link_type=LINKTYPE_NULL)
        self.assertEqual(loop_rec.src_ip, "127.0.0.1")
        self.assertEqual(loop_rec.dst_port, 8080)

        sll_rec = decode_packet(b"\x00" * 14 + struct.pack("!H", ETHERTYPE_IPV4) + ip_pkt, link_type=LINKTYPE_LINUX_SLL)
        self.assertEqual(sll_rec.dst_port, 8080)

        vlan_frame = bytes.fromhex("deadbeef0001aabbcc112233") + struct.pack("!HHH", ETHERTYPE_VLAN, 100, ETHERTYPE_IPV4) + ip_pkt
        vlan_rec = decode_packet(vlan_frame, link_type=LINKTYPE_ETHERNET)
        self.assertEqual(vlan_rec.details["ethernet"]["vlan_id"], 100)
        self.assertEqual(vlan_rec.dst_port, 8080)

    def test_truncated_packets_do_not_crash(self) -> None:
        for bad in (b"", b"\x00\x01\x02", b"\xff" * 14 + b"\x45\x00"):
            rec = decode_packet(bad)
            self.assertIsInstance(rec.info, str)
        self.assertIn("0000  ", format_hex_dump(b"hello world"))


if __name__ == "__main__":
    unittest.main()
