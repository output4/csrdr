import argparse
import base64
import contextlib
import http.client
import io
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

import capture
from analyzer import Analyzer
from library import Library
from protocol import decode_batch, encode_batch, port_number
from server import Hub, make_server
from uploader import Uploader

LOCAL = socket.inet_aton(capture.SimulatedSource.LOCAL)


def packet(ts, size=300, outbound=False, payload=None, port=50000):
    return capture.Packet(ts, outbound, port, "203.0.113.10", 27020, payload or os.urandom(size))


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.build = capture.SimulatedSource()._build

    def test_direction_and_payload(self):
        for outbound in (True, False):
            p = capture.parse_udp(self.build(outbound, 100), LOCAL, 1.0)
            self.assertEqual(
                (p.outbound, p.local_port, p.remote_ip, p.remote_port, len(p.payload)),
                (outbound, 50000, "203.0.113.10", 27020, 100),
            )

    def test_rejects_unsuitable(self):
        good = self.build(True, 100)
        tcp = good[:9] + b"\x06" + good[10:]
        fragment = good[:6] + b"\x00\x10" + good[8:]
        for data in (b"", good[:20], tcp, fragment):
            self.assertIsNone(capture.parse_udp(data, LOCAL, 1.0))
        self.assertIsNone(capture.parse_udp(good, b"\x01\x01\x01\x01", 1.0))


class AnalyzerTests(unittest.TestCase):
    def feed(self, analyzer, start, seconds, size=300):
        for i in range(seconds * 64):
            analyzer.add(packet(start + i / 64, size))

    def test_rates(self):
        a = Analyzer()
        self.feed(a, 1000, 5)
        point = a.snapshot(1005)["primary"]["series"][-1]
        self.assertEqual(point["in_pps"], 64)
        self.assertAlmostEqual(point["in_kbps"], 64 * 300 * 8 / 1000, places=1)
        self.assertAlmostEqual(point["max_gap"], 15.6, places=1)
        self.assertAlmostEqual(point["spread"], 0, places=1)

    def test_gap_and_spike_events(self):
        a = Analyzer()
        self.feed(a, 1000, 20)
        self.assertEqual([e["kind"] for e in a.events], ["flow"])
        self.feed(a, 1020.5, 1)
        self.assertEqual(a.events[0]["kind"], "gap")
        self.feed(a, 1022, 2, size=1000)
        self.assertIn("spike", [e["kind"] for e in a.events])

    def test_entropy_separates_random_from_text(self):
        for payload, encrypted in ((None, True), (b"hello world " * 25, False)):
            a = Analyzer()
            for i in range(320):
                a.add(packet(1000 + i / 64, payload=payload))
            self.assertEqual(a.snapshot(1005)["primary"]["entropy"] > 7.9, encrypted)

    def test_busiest_flow_is_primary(self):
        a = Analyzer()
        for i in range(320):
            a.add(packet(1000 + i / 64))
            if i % 32 == 0:
                a.add(packet(1000 + i / 64, port=50001))
        self.assertEqual(a.snapshot(1005)["primary"]["local_port"], 50000)
        self.assertEqual(len(a.snapshot(1005)["flows"]), 2)


class PcapTests(unittest.TestCase):
    def test_record_then_replay(self):
        build = capture.SimulatedSource()._build
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "t.pcap")
            writer = capture.PcapWriter(path)
            raw = [build(i % 2 == 0, 80 + i) for i in range(10)]
            for i, data in enumerate(raw):
                writer.write(1000 + i / 100, i % 2 == 0, data)
            writer.close()
            seen = []
            capture.ReplaySource(path).run(lambda p, d: seen.append((p.outbound, d)), threading.Event())
        self.assertEqual(seen, [(i % 2 == 0, d) for i, d in enumerate(raw)])


class ProtocolTests(unittest.TestCase):
    HEADER = {"name": "pc", "session": "s", "seq": 1, "sent_at": 5.5, "status": "ок", "dropped": 0}

    def test_round_trip(self):
        packets = [packet(1.25, 10), packet(2.5, 1200, outbound=True)]
        self.assertEqual(decode_batch(encode_batch(self.HEADER, packets)), (self.HEADER, packets))

    def test_damaged_batch_is_value_error(self):
        body = encode_batch(self.HEADER, [packet(1.0, 100)])
        for damaged in (b"", body[:3], body[:20], body[:-1], b"\0\0\0\2{}"):
            with self.assertRaises(ValueError):
                decode_batch(damaged)


class DeliveryTests(unittest.TestCase):
    TOKEN = "secret"

    def start_server(self, port=0):
        hub = Hub()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        server = make_server("127.0.0.1", port, hub, self.TOKEN, Library(folder.name))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return hub, server.server_address[1]

    def uploader(self, port, token=TOKEN, skew=0.0):
        return Uploader(
            f"http://127.0.0.1:{port}", token, "pc", lambda: "тест", lambda: capture.now() + skew
        )

    def run_until(self, uploader, condition):
        stop = threading.Event()
        thread = threading.Thread(target=uploader.run, args=(stop,))
        with contextlib.redirect_stdout(io.StringIO()):
            thread.start()
            deadline = time.monotonic() + 10
            while not condition() and time.monotonic() < deadline:
                time.sleep(0.02)
            stop.set()
            thread.join()
        self.assertTrue(condition())

    def test_delivery_with_wrong_agent_clock(self):
        hub, port = self.start_server()
        up = self.uploader(port, skew=-3600)
        start = int(capture.now()) - 3600 - 5
        for i in range(4 * 64):
            up.add(packet(start + i / 64))
        self.run_until(up, lambda: "pc" in hub.agents)
        state = hub.state()
        self.assertEqual((state["agent"], state["primary"]["in_pkts"]), ("pc", 256))
        self.assertEqual(sum(p["in_pps"] for p in state["primary"]["series"]), 256)

    def test_lost_response_does_not_duplicate(self):
        hub, port = self.start_server()
        up = self.uploader(port)
        batch = [packet(1000.0)]
        self.assertTrue(up._post(batch))
        self.assertTrue(up._post(batch))  # тот же seq
        self.assertEqual(sum(f.in_pkts for f in hub.agents["pc"].analyzer.flows.values()), 1)

    def test_packets_survive_server_outage(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        up = self.uploader(port)
        up.add(packet(1000.0))
        hubs = []
        timer = threading.Timer(0.5, lambda: hubs.append(self.start_server(port)[0]))
        timer.start()
        self.run_until(up, lambda: hubs and "pc" in hubs[0].agents)
        timer.join()
        self.assertEqual(len(hubs[0].agents["pc"].analyzer.flows), 1)

    def test_wrong_token_stops_upload(self):
        hub, port = self.start_server()
        up = self.uploader(port, token="wrong")
        up.add(packet(1000.0))
        self.run_until(up, lambda: up.error)
        self.assertEqual(hub.agents, {})

    def test_server_port_sources(self):
        def address(url, port=None):
            return Uploader(url, "t", "pc", str, float, port).address

        self.assertEqual(address("http://host", 9000), "http://host:9000")
        self.assertEqual(address("http://host:9000"), "http://host:9000")
        self.assertEqual(address("http://host:9000", 9000), "http://host:9000")
        self.assertEqual(address("https://host"), "https://host:443")
        self.assertEqual(address("http://[::1]", 9000), "http://[::1]:9000")
        with self.assertRaises(ValueError):
            address("http://host:9000", 9001)

    def test_port_range(self):
        self.assertEqual(port_number("65535"), 65535)
        for text in ("0", "65536", "-1", "abc", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                port_number(text)

    def test_queue_is_bounded(self):
        up = self.uploader(1)
        payload = bytes(60000)
        for i in range(400):
            up.add(packet(1000 + i, payload=payload))
        self.assertGreater(up.dropped, 0)
        self.assertEqual(up.dropped + len(up._queue), 400)

    def test_dashboard_requires_token(self):
        _, port = self.start_server()
        for credentials, expected in ((None, 401), ("x:wrong", 401), ("x:" + self.TOKEN, 200)):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            headers = {}
            if credentials:
                headers["Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode()
            for path in ("/", "/api/state"):
                connection.request("GET", path, headers=headers)
                response = connection.getresponse()
                response.read()
                self.assertEqual(response.status, expected)
            connection.close()


@unittest.skipUnless(sys.platform == "win32", "только Windows")
class PortLookupTests(unittest.TestCase):
    def test_finds_own_ipv4_and_dual_stack_sockets(self):
        self.assertIn(os.getpid(), capture.find_pids(os.path.basename(sys.executable)))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as v4, socket.socket(
            socket.AF_INET6, socket.SOCK_DGRAM
        ) as v6:
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            v4.bind(("127.0.0.1", 0))
            v6.bind(("::", 0))
            ports = capture.udp_ports({os.getpid()})
            self.assertLessEqual({v4.getsockname()[1], v6.getsockname()[1]}, ports)


if __name__ == "__main__":
    unittest.main()
