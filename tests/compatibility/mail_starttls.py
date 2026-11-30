"""Local SMTP STARTTLS diagnostic using the Mail listener configuration."""

from socketserver import BaseRequestHandler
from functools import partial

from stream.interop import ThreadTcp, start_server
from tls_gateway import issue, openssl


def smtp(config, reference_port, resources, folder, *, implicit=False, wrong_name=False):
    folder.mkdir(parents=True)
    openssl(folder, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=SMTP STARTTLS fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
            "-keyout", "trusted-key.pem", "-out", "trusted.pem")
    hostname = "smtp.fixture.test"
    issue(folder, 1, "smtp", "trusted", "serverAuth", hostname)
    cert, key = folder / "smtp.pem", folder / "smtp-key.pem"
    connections = []

    class UnusedEndpoint(BaseRequestHandler):
        def handle(self):
            connections.append(self.client_address)

    def check_unused():
        if connections:
            raise RuntimeError("SMTP STARTTLS fixture reached an authentication or backend socket")

    unused = start_server(resources, ThreadTcp, UnusedEndpoint)
    resources.callback(check_unused)
    endpoint = f"127.0.0.1:{unused.server_address[1]}"
    config["mail"] = [{
        "listen": config.pop("listen"), "protocol": "smtp",
        "tls_mode": "implicit" if implicit else "starttls",
        "server_name": hostname, "auth_http": f"http://{endpoint}/auth",
        "auth_mechanisms": ["plain", "login"],
        "backends": [{"address": endpoint}],
        "tls": {"cert_file": str(cert), "key_file": str(key), "versions": ["tls1.3"]},
    }]
    reference = f"""
    server {{
        listen 127.0.0.1:{reference_port}{" ssl" if implicit else ""};
        protocol smtp;
        server_name {hostname};
        auth_http http://{endpoint}/auth;
        smtp_auth plain login;
        starttls {"off" if implicit else "only"};
        ssl_certificate "{cert}";
        ssl_certificate_key "{key}";
        ssl_protocols TLSv1.3;
        xclient off;
    }}
    """
    if wrong_name:
        return reference, [{
            "name": "smtp-starttls-wrong-name-rejected",
            "target": "smtp", "wire_stream": "smtp-starttls-wrong-name", "timeout_ms": 2500,
            "tls_ca_file": str(folder / "trusted.pem"), "tls_server_name": "other.fixture.test",
        }], []
    return reference, [{
        "name": "smtp-implicit-no-starttls" if implicit else "smtp-starttls-ehlo-transition",
        "target": "smtp", "wire_stream": "smtp-implicit-tls" if implicit else "smtp-starttls",
        "timeout_ms": 2500,
        "tls_ca_file": str(folder / "trusted.pem"), "tls_server_name": hostname,
    }], []


smtp_implicit = partial(smtp, implicit=True)

smtp_wrong_name = partial(smtp, wrong_name=True)
