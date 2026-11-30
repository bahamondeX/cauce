"""Separate TCP scope for the Stream allow and deny registrations."""

from functools import partial

from memcached import ports
from stream_return import raw_case


def access(config, reference_port, _resources, _folder, *, allow):
    main = int(config.pop("listen").rsplit(":", 1)[1])
    available = ports(6)
    side_ports = [(main, reference_port), *zip(available[:3], available[3:])]
    verb, other = ("allow", "deny") if allow else ("deny", "allow")
    inherited = [{"allow": allow, "source": "127.0.0.1"},
                 {"allow": not allow, "source": "all"}]
    variants = [
        ("inherited-literal", [], allow),
        ("listener-cidr", [{"allow": allow, "source": "127.0.0.0/8"},
                           {"allow": not allow, "source": "all"}], allow),
        ("listener-all", [{"allow": allow, "source": "all"}], allow),
        ("implicit-allow-on-no-match", [{"allow": allow, "source": "192.0.2.0/24"}], True),
    ]
    listeners, reference, cases = [], [f"{verb} 127.0.0.1; {other} all;"], []
    for (name, rules, allowed), (local, nginx) in zip(variants, side_ports, strict=True):
        listeners.append({"listen": f"127.0.0.1:{local}", "return_text": "served",
                          "options": {"access": rules}})
        directives = " ".join(f"{'allow' if rule['allow'] else 'deny'} {rule['source']};" for rule in rules)
        reference.append(f'server {{ listen 127.0.0.1:{nginx}; {directives} return "served"; }}')
        cases.append(raw_case(name, "served" if allowed else "", side_ports=(local, nginx)))
    config["stream"] = {"access": inherited, "tcp": listeners}
    rejections = [{
        "name": "invalid-source",
        "routes": [],
        "proxy_edits": {"stream": {"access": [{"allow": allow, "source": "invalid"}], "tcp": listeners}},
        "reference": f'{verb} invalid; server {{ listen 127.0.0.1:{reference_port}; return "served"; }}',
        "error": {"nginx": "invalid parameter", "cauce": "invalid YAML configuration field"},
    }]
    return "\n".join(reference), cases, rejections


allow = partial(access, allow=True)
deny = partial(access, allow=False)
