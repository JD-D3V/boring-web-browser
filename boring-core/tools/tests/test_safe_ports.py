"""safe_ports.py: test servers stay off the ports Chromium refuses to load."""

import os
import socketserver
import sys
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import safe_ports  # noqa: E402


class FakeSocket:
    def __init__(self, port, log):
        self.port, self.log = port, log

    def getsockname(self):
        return ("127.0.0.1", self.port)

    def close(self):
        self.log.append(self.port)


class RestrictedListTest(unittest.TestCase):
    def test_the_ports_inside_a_low_dynamic_range_are_on_the_list(self):
        for port in (
            1719,
            1720,
            1723,
            2049,
            3659,
            4045,
            4190,
            5060,
            5061,
            6000,
            6566,
            6665,
            6669,
            6697,
            10080,
        ):
            self.assertTrue(safe_ports.is_restricted(port), port)

    def test_ordinary_ports_are_not(self):
        for port in (1024, 1200, 6436, 8080, 9007, 10081, 14829, 49152):
            self.assertFalse(safe_ports.is_restricted(port), port)


class FreePortTest(unittest.TestCase):
    def test_a_restricted_port_from_the_system_is_stepped_over(self):
        closed = []
        handed = iter([10080, 2049, 7001])
        port = safe_ports.free_port(bind=lambda host: FakeSocket(next(handed), closed))
        self.assertEqual(port, 7001)

    def test_the_restricted_ones_are_held_until_a_good_one_is_found(self):
        closed = []
        handed = iter([10080, 2049, 7001])
        safe_ports.free_port(bind=lambda host: FakeSocket(next(handed), closed))
        # The good port is let go first; the bad ones only after it.
        self.assertEqual(closed, [7001, 10080, 2049])

    def test_it_gives_up_when_every_port_is_restricted(self):
        closed = []
        with self.assertRaises(OSError):
            safe_ports.free_port(bind=lambda host: FakeSocket(10080, closed))
        self.assertEqual(len(closed), safe_ports.MAX_TRIES)

    def test_the_real_one_returns_a_usable_port(self):
        port = safe_ports.free_port()
        self.assertFalse(safe_ports.is_restricted(port))
        self.assertGreater(port, 0)


class ServerBindTest(unittest.TestCase):
    def setUp(self):
        self.before = socketserver.TCPServer.server_bind
        safe_ports.install()
        self.addCleanup(setattr, socketserver.TCPServer, "server_bind", self.before)

    def test_install_is_idempotent(self):
        first = socketserver.TCPServer.server_bind
        safe_ports.install()
        self.assertIs(socketserver.TCPServer.server_bind, first)

    def test_an_http_server_on_port_0_gets_a_port_that_is_not_restricted(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        try:
            self.assertFalse(safe_ports.is_restricted(server.server_port))
            self.assertEqual(server.server_port, server.server_address[1])
        finally:
            server.server_close()

    def test_a_restricted_port_from_the_system_is_bound_again(self):
        handed = iter([10080, 6000, 7002])
        real = safe_ports._original_bind

        def fake(server):
            real(server)
            server.server_address = (server.server_address[0], next(handed))

        safe_ports._original_bind = fake
        self.addCleanup(setattr, safe_ports, "_original_bind", real)
        server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        try:
            self.assertEqual(server.server_port, 7002)
        finally:
            server.server_close()

    def test_a_server_given_a_port_number_keeps_it(self):
        calls = []
        real = safe_ports._original_bind

        def fake(server):
            calls.append(server.server_address)
            real(server)
            server.server_address = (server.server_address[0], 10080)

        safe_ports._original_bind = fake
        self.addCleanup(setattr, safe_ports, "_original_bind", real)
        free = safe_ports.free_port()
        server = ThreadingHTTPServer(("127.0.0.1", free), BaseHTTPRequestHandler)
        try:
            self.assertEqual(len(calls), 1)
            self.assertEqual(server.server_port, 10080)
        finally:
            server.server_close()

    def test_drive_installs_it(self):
        drive = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "drive.py"
        )
        with open(drive, encoding="utf-8") as f:
            src = f.read()
        self.assertIn("safe_ports.install()", src)
        self.assertIn("return safe_ports.free_port()", src)


if __name__ == "__main__":
    unittest.main()
