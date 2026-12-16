"""Build a compact ATT&CK technique reference from a STIX bundle.

The full MITRE bundle is tens of megabytes and changes monthly, so it is not
kept in Git. This script extracts just the technique identifiers, names, and
tactics that Sentinel needs for alert enrichment and the dashboard matrix.

Usage:
    python scripts/build_attack_data.py
    python scripts/build_attack_data.py --source ~/enterprise-attack.json
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

DEFAULT_SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
DEFAULT_OUTPUT = (
    Path(__file__).resolve().parent.parent / "data" / "attack_techniques.json"
)


def load_bundle(source: str) -> dict:
    if source.startswith(("http://", "https://")):
        with urllib.request.urlopen(source) as response:
            return json.load(response)
    return json.loads(Path(source).expanduser().read_text())


def technique_id(attack_pattern: dict) -> str | None:
    for reference in attack_pattern.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


def extract_techniques(bundle: dict) -> list[dict]:
    techniques = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        identifier = technique_id(obj)
        if identifier is None:
            continue

        techniques.append(
            {
                "id": identifier,
                "name": obj["name"],
                "tactics": [
                    phase["phase_name"]
                    for phase in obj.get("kill_chain_phases", [])
                    if phase.get("kill_chain_name") == "mitre-attack"
                ],
                "url": (
                    "https://attack.mitre.org/techniques/"
                    f"{identifier.replace('.', '/')}/"
                ),
            }
        )
    return sorted(techniques, key=lambda technique: technique["id"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source", default=DEFAULT_SOURCE, help="STIX bundle path or URL"
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    techniques = extract_techniques(load_bundle(args.source))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(techniques, indent=2) + "\n")

    print(f"wrote {len(techniques)} techniques to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
