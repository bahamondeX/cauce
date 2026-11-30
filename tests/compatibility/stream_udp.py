"""Loopback diagnostic for the Stream UDP observation adapter."""

import base64
from contextlib import ExitStack
import socket
from socketserver import BaseRequestHandler, UDPServer

from stream.interop import Udp, start_server


def udp_proxy(config, reference_port, resources, rules, *, handler=Udp, responses=1):
    origin = start_server(resources, UDPServer, handler)
    address = f"127.0.0.1:{origin.server_address[1]}"
    with ExitStack() as reservations:
        sockets = [reservations.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                   for _ in range(2 * len(rules))]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        ports = [sock.getsockname()[1] for sock in sockets]

    # The runner probes readiness over TCP. The UDP cases use separate ports.
    reference = [f'server {{ listen 127.0.0.1:{reference_port}; return ""; }}']
    listeners, side_ports = [], []
    for access, cauce, nginx in zip(rules, ports[::2], ports[1::2], strict=True):
        listeners.append({"listen": f"127.0.0.1:{cauce}", "upstream": "echo",
                          "options": {"access": access}})
        directives = " ".join(f"{'allow' if rule['allow'] else 'deny'} {rule['source']};" for rule in access)
        reference.append(f"server {{ listen 127.0.0.1:{nginx} udp; {directives} proxy_pass {address}; "
                         f"proxy_responses {responses}; proxy_timeout 3s; }}")
        side_ports.append({"cauce": cauce, "nginx": nginx})
    config["stream"] = {
        "upstreams": [{"id": "echo", "endpoints": [{"address": address}]}],
        "tcp": [{"listen": config.pop("listen"), "return_text": ""}],
        "udp": listeners,
    }
    return "\n".join(reference), side_ports


def udp_case(name, ports, *payloads):
    packets = [base64.b64encode(packet).decode() for packet in payloads]
    return {
        "name": name,
        "target": name,
        "wire_stream": "udp",
        "connect_ports": ports,
        "timeout_ms": 1000,
        "send_datagrams_base64": packets,
        "expected_datagrams_base64": packets,
    }


def echo(config, reference_port, resources, _folder):
    reference, (ports,) = udp_proxy(config, reference_port, resources, [[]])
    return reference, [udp_case("udp-echo-boundaries", ports, b"one\x00", b"\xffsecond")], []


def access(config, reference_port, resources, _folder):
    reference, (allowed, denied) = udp_proxy(config, reference_port, resources, [
        [{"allow": True, "source": "127.0.0.1"}, {"allow": False, "source": "all"}],
        [{"allow": False, "source": "127.0.0.1"}, {"allow": True, "source": "all"}],
    ])
    return reference, [
        udp_case("allowed-before-denial", allowed, b"allow-before"),
        udp_case("denied-loopback-peer", denied, b"deny") |
        {"expected_datagrams_base64": [], "silence_ms": 250},
        udp_case("allowed-after-denial", allowed, b"allow-after"),
    ], []


def multiple_responses(config, reference_port, resources, _folder):
    request = b"two-replies"
    replies = (b"first\x00", b"\xffsecond")

    class TwoReplies(BaseRequestHandler):
        def handle(self):
            packet, transport = self.request
            if packet == request:
                for reply in replies:
                    transport.sendto(reply, self.client_address)

    reference, (ports,) = udp_proxy(config, reference_port, resources, [[]],
                                    handler=TwoReplies, responses=2)
    case = udp_case("udp-two-replies-to-one-request", ports, request)
    case["expected_datagrams_base64"] = [base64.b64encode(reply).decode() for reply in replies]
    return reference, [case], []
