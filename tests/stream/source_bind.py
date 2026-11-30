#!/usr/bin/env python3
"""Socket contract for an explicit TCP upstream source address and port."""
import socket
import socketserver
import unittest

import interop
from interop import (NGINX, ThreadTcp, ThreadUdp, endpoint, eventual, free_port,
                     group, start_process, start_server, tcp, tcp_config, udp_config)


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        host, port = self.client_address
        self.request.sendall(f"{host}:{port}\n".encode())


class DatagramOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        _, transport = self.request
        host, port = self.client_address
        transport.sendto(f"{host}:{port}\n".encode(), self.client_address)


class SourceBindTests(unittest.TestCase):
    setUp = interop.StreamTests.setUp
    serve = interop.StreamTests.serve
    metric_text = interop.StreamTests.metric_text
    udp = interop.StreamTests.udp

    def test_tcp_source_bind(self):
        origin = start_server(self.stack, ThreadTcp, Origin)
        origin_port = origin.server_address[1]
        cauce_port, cauce_source, nginx_port, nginx_source = (free_port() for _ in range(4))
        self.serve(group("bound", endpoint(origin_port)) +
                   tcp_config(cauce_port, "bound", f'source_bind = "127.0.0.1:{cauce_source}"'))
        with tcp(cauce_port) as client, client.makefile("rb") as response:
            self.assertEqual(response.readline(), f"127.0.0.1:{cauce_source}\n".encode())
        if NGINX:
            config = self.tmp / "nginx.conf"
            config.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "nginx.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{ server {{
    listen 127.0.0.1:{nginx_port};
    proxy_bind 127.0.0.1:{nginx_source};
    proxy_pass 127.0.0.1:{origin_port};
}} }}
""")
            log = self.tmp / "nginx.log"
            start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(config),
                                       "-e", "stderr"], log)
            def probe():
                with tcp(nginx_port) as client, client.makefile("rb") as response:
                    self.assertEqual(response.readline(), f"127.0.0.1:{nginx_source}\n".encode())
                return True

            try:
                eventual(probe)
            except AssertionError as error:
                self.fail(f"{error}\n{log.read_text()}")

    def test_udp_source_bind(self):
        origin = start_server(self.stack, ThreadUdp, DatagramOrigin)
        origin_port = origin.server_address[1]
        cauce_port, cauce_source, nginx_port, nginx_source = (
            free_port(kind=socket.SOCK_DGRAM) for _ in range(4)
        )
        self.serve(group("bound", endpoint(origin_port)) +
                   udp_config(cauce_port, "bound", f'source_bind = "127.0.0.1:{cauce_source}"'))
        client = self.udp()
        request = b"identify upstream source"
        client.sendto(request, ("127.0.0.1", cauce_port))
        self.assertEqual(client.recv(64), f"127.0.0.1:{cauce_source}\n".encode())
        second = self.udp()
        second.settimeout(0.2)
        second.sendto(request, ("127.0.0.1", cauce_port))
        with self.assertRaises(socket.timeout):
            second.recv(64)
        client.sendto(request, ("127.0.0.1", cauce_port))
        self.assertEqual(client.recv(64), f"127.0.0.1:{cauce_source}\n".encode())
        if NGINX:
            config = self.tmp / "nginx.conf"
            config.write_text(f"""daemon off;
master_process off;
pid {self.tmp / "nginx.pid"};
error_log stderr notice;
events {{ worker_connections 32; }}
stream {{ server {{
    listen 127.0.0.1:{nginx_port} udp;
    proxy_bind 127.0.0.1:{nginx_source};
    proxy_pass 127.0.0.1:{origin_port};
    proxy_responses 1;
}} }}
""")
            log = self.tmp / "nginx.log"
            start_process(self.stack, [NGINX, "-p", str(self.tmp), "-c", str(config),
                                       "-e", "stderr"], log)
            try:
                eventual(lambda: "nginx/1.30.8" in log.read_text())
            except AssertionError as error:
                self.fail(f"{error}\n{log.read_text()}")
            client.sendto(request, ("127.0.0.1", nginx_port))
            self.assertEqual(client.recv(64), f"127.0.0.1:{nginx_source}\n".encode())


if __name__ == "__main__":
    unittest.main()
