"""Reviewed Stream TCP Return registration and independent interaction cases."""

import base64
import json
import socketserver
import threading

from memcached import ports


def raw_case(name, body, *, side_ports=None, stimulus=None):
    case = {"name": name, "target": name, "wire_stream": "tcp", "expected_body": body}
    if side_ports:
        case["connect_ports"] = dict(zip(("cauce", "nginx"), side_ports))
    if stimulus:
        case["send_base64"] = base64.b64encode(stimulus).decode()
    return case


def registration(config, reference_port, resources, _folder):
    class Echo(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(self.rfile.read(4096))

    origin = resources.enter_context(socketserver.TCPServer(("127.0.0.1", 0), Echo))
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    resources.callback(origin.shutdown)
    origin_address = f"127.0.0.1:{origin.server_address[1]}"
    main = int(config.pop("listen").rsplit(":", 1)[1])
    available = ports(8)
    socket_pairs = list(zip(available[:4], available[4:]))
    specs = [
        ("literal-response", (main, reference_port), "value", "value", False),
        ("empty-response", socket_pairs[0], "", "", False),
        ("address-expression", socket_pairs[1], "$remote_addr", "127.0.0.1", True),
        ("bounded-long-response", socket_pairs[2], "a" * 2048, "a" * 2048, False),
    ]
    listeners, reference, cases = [], [], []
    for name, side_ports, stimulus, expected, expression in specs:
        local, nginx = side_ports
        handler = "return_expression" if expression else "return_text"
        listeners.append({"listen": f"127.0.0.1:{local}", handler: stimulus})
        reference.append(f"server {{ listen 127.0.0.1:{nginx}; return {json.dumps(stimulus)}; }}")
        cases.append(raw_case(name, expected, side_ports=side_ports))
    local, nginx = socket_pairs[3]
    listeners.append({"listen": f"127.0.0.1:{local}", "upstream": "echo"})
    reference.append(f"server {{ listen 127.0.0.1:{nginx}; proxy_pass {origin_address}; proxy_half_close on; }}")
    cases.append(raw_case("ordinary-proxy-without-return", "ordinary",
                          side_ports=(local, nginx), stimulus=b"ordinary"))
    config["stream"] = {
        "upstreams": [{"id": "echo", "endpoints": [{"address": origin_address}]}],
        "tcp": listeners,
    }
    rejections = [{
        "name": "missing-return-argument",
        "routes": [],
        "proxy_edits": {"stream": {"tcp": [{"listen": f"127.0.0.1:{main}"}]}},
        "reference": f"server {{ listen 127.0.0.1:{reference_port}; return; }}",
        "error": {"nginx": "invalid number of arguments", "cauce": "exactly one upstream"},
    }, {
        "name": "invalid-main-context",
        "routes": [],
        "proxy_edits": {"stream": {"return_text": "unavailable", "tcp": listeners}},
        "reference": f'return "unavailable"; server {{ listen 127.0.0.1:{reference_port}; return ""; }}',
        "error": {"nginx": "directive is not allowed here", "cauce": "invalid YAML configuration field"},
    }]
    return "\n".join(reference), cases, rejections


def interaction(config, reference_port, _resources, _folder):
    local = config.pop("listen")
    config["stream"] = {"tcp": [{
        "listen": local,
        "return_expression": "$remote_addr:$remote_port",
        "options": {
            "proxy_in": {"trusted_peers": ["127.0.0.1/32"]},
            "access": [{"allow": True, "source": "192.0.2.0/24"}, {"allow": False, "source": "all"}],
        },
    }]}
    reference = f"""server {{
        listen 127.0.0.1:{reference_port} proxy_protocol;
        set_real_ip_from 127.0.0.1;
        allow 192.0.2.0/24;
        deny all;
        return "$remote_addr:$remote_port";
    }}"""
    cases = [
        raw_case("allowed-proxy-return", "192.0.2.6:5050",
                 stimulus=b"PROXY TCP4 192.0.2.6 127.0.0.1 5050 12345\r\n"),
        raw_case("denied-proxy-return", "",
                 stimulus=b"PROXY TCP4 198.51.100.6 127.0.0.1 5050 12345\r\n"),
    ]
    return reference, cases, []
