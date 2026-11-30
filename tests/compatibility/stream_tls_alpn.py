"""Loopback diagnostics for downstream Stream TLS ALPN."""

import base64

from memcached import ports
from stream.interop import Echo, ThreadTcp, start_server
from tls_gateway import issue, openssl


def tls_proxy(config, reference_port, resources, folder, listeners, *, inherited=None):
    folder.mkdir(parents=True)
    openssl(folder, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=Stream ALPN fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
            "-keyout", "trusted-key.pem", "-out", "trusted.pem")
    issue(folder, 1, "default", "trusted", "serverAuth", "default.test")
    origin = start_server(resources, ThreadTcp, Echo)
    address = f"127.0.0.1:{origin.server_address[1]}"
    cert, key = folder / "default.pem", folder / "default-key.pem"

    def reference_listener(port, protocols):
        directive = "ssl_alpn " + " ".join(protocols) + ";" if protocols else ""
        return f"""
        server {{
            listen 127.0.0.1:{port} ssl;
            ssl_certificate "{cert}";
            ssl_certificate_key "{key}";
            ssl_protocols TLSv1.3;
            ssl_session_cache off;
            ssl_session_tickets off;
            {directive}
            proxy_pass {address};
        }}
        """

    tls = {"cert_file": str(cert), "key_file": str(key),
           "versions": ["tls1.3"], "session_resumption": False}
    main = int(config.pop("listen").rsplit(":", 1)[1])
    extra = ports(2 * (len(listeners) - 1))
    pairs = [(main, reference_port), *zip(extra[::2], extra[1::2])]
    reference = ["ssl_alpn " + " ".join(inherited) + ";"] if inherited else []
    cauce = []
    for (local, nginx), protocols in zip(pairs, listeners, strict=True):
        listener = {"listen": f"127.0.0.1:{local}", "upstream": "echo", "tls": tls}
        effective = protocols if protocols is not None else inherited
        if effective is not None:
            listener["tls_alpn"] = effective
        cauce.append(listener)
        reference.append(reference_listener(nginx, protocols))
    config["stream"] = {"upstreams": [{"id": "echo", "endpoints": [{"address": address}]}],
                        "tcp": cauce}
    return "\n".join(reference), pairs, reference_listener


def tls_case(folder, name, pair, offered, selected, *, reject=False):
    payload = "" if reject else base64.b64encode(b"alpn-probe").decode()
    local, nginx = pair
    return {"name": name, "wire_stream": "tls", "target": "alpn", "timeout_ms": 2000,
            "connect_ports": {"cauce": local, "nginx": nginx},
            "tls_ca_file": str(folder / "trusted.pem"), "tls_server_name": "default.test",
            "alpn_offered": offered, "expected_alpn": selected,
            "send_base64": payload, "expected_body_base64": payload}


def alpn(config, reference_port, resources, folder):
    reference, (pair,), _ = tls_proxy(config, reference_port, resources, folder,
                                      [["primary.test", "secondary.test"]])
    return reference, [
        tls_case(folder, "server-preference", pair, ["secondary.test", "primary.test"], "primary.test"),
        tls_case(folder, "no-common-protocol", pair, ["unsupported.test"], None, reject=True),
    ], []


def boundaries(config, reference_port, resources, folder):
    largest = "a" * 255
    reference, (default, configured), render = tls_proxy(
        config, reference_port, resources, folder, [None, [largest]])
    invalid = largest + "a"
    stream = config["stream"]
    invalid_listener = stream["tcp"][1] | {"tls_alpn": [invalid]}
    return reference, [
        tls_case(folder, "server-default-no-alpn", default, ["primary.test"], None),
        tls_case(folder, "client-omits-alpn", configured, [], None),
        tls_case(folder, "protocol-id-255-bytes", configured, [largest], largest),
    ], [{
        "name": "protocol-id-256-bytes",
        "routes": [],
        "reference": render(configured[1], [invalid]),
        "proxy_edits": {"stream": stream | {"tcp": [invalid_listener]}},
        "error": {"nginx": "protocol too long", "cauce": "Stream ALPN requires TLS"},
    }]


def inheritance(config, reference_port, resources, folder):
    reference, (inherited, override), _ = tls_proxy(
        config, reference_port, resources, folder, [None, ["override.test"]],
        inherited=["parent.test"])
    return reference, [
        tls_case(folder, "nginx-inherited-cauce-expanded", inherited, ["parent.test"], "parent.test"),
        tls_case(folder, "server-override", override, ["parent.test", "override.test"], "override.test"),
        tls_case(folder, "override-excludes-inherited-protocol", override, ["parent.test"], None, reject=True),
    ], []
