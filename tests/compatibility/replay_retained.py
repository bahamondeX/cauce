#!/usr/bin/env python3
"""Replay the existing exact registration and module fixtures on staged runtimes."""

import argparse
import json
from pathlib import Path
import runpy


ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cauce", type=Path, required=True)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    harness = runpy.run_path(str(ROOT / "scripts/nginx-compatibility.py"))
    contracts = json.loads(harness["MANIFEST"].read_text())
    baseline = ROOT / "compatibility/evidence/milestone-16b2/release-dashboard.json"
    retained = json.loads(baseline.read_text())
    reference = harness["build_version"](args.nginx)
    args.work.mkdir(parents=True, exist_ok=False)

    def replay(module, contract, directory, interaction=False):
        observations = harness["run_module"](
            module, args.nginx, args.cauce, directory, contract, module_interaction=interaction,
        )
        return {
            "passed": harness["passes"](observations),
            "contract_sha256": harness["object_digest"](contract),
            "cases": {case["case"]: case["passed"] for case in observations["cases"]},
            "configuration_rejections": [case["passed"] for case in observations["configuration_rejections"]],
        }

    registrations = {}
    for index, (ident, status) in enumerate(retained["registration_outcomes"].items()):
        if status["status"] == "qualified":
            contract = contracts["registrations"][ident]
            registrations[ident] = replay(contract["module"], contract, args.work / f"registration-{index}")

    modules = {
        module: replay(module, contracts["modules"][module]["interaction_contract"],
                       args.work / f"module-{index}", True)
        for index, module in enumerate(retained["retained_exact_modules"])
    }
    passed = all(item["passed"] for item in (*registrations.values(), *modules.values()))
    print(json.dumps({
        "kind": "retained qualification fixture replay",
        "passed": passed,
        "reference": reference,
        "cauce_sha256": harness["digest"](args.cauce),
        "nginx_sha256": harness["digest"](args.nginx),
        "registrations": registrations,
        "module_interactions": modules,
    }, indent=2, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
