"""Emit one provider-neutral batch prompt for a SOC handoff prompt version."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
PROMPTS = {"baseline": "baseline_v1.md", "structured": "structured_v1.md"}


def emit(version: str) -> str:
    if version not in PROMPTS:
        raise ValueError(f"Unknown prompt version: {version}")
    instructions = (HERE / "prompts" / PROMPTS[version]).read_text(encoding="utf-8").strip()
    ontology = json.loads((HERE / "ontology.json").read_text(encoding="utf-8"))
    scenarios = json.loads((HERE / "scenarios.json").read_text(encoding="utf-8"))
    cases = scenarios["cases"]
    case_ids = [case["case_id"] for case in cases]
    contract = {
        "version": version,
        "responses": [
            {
                "case_id": "one of " + ", ".join(case_ids),
                "decision": "one decision code from vocabulary",
                "claims": [{"code": "one claim code from vocabulary", "evidence_ids": ["exact supporting IDs from this case"]}],
                "unknowns": ["zero or more unknown codes from vocabulary"],
                "next_action": "one action code from vocabulary",
            }
        ],
    }
    return "\n\n".join(
        [
            instructions,
            "## Shared vocabulary\n" + json.dumps(ontology, indent=2, sort_keys=True),
            "## Output contract\nReturn exactly one JSON object with one response for every case. Do not include a Markdown fence. Use the literal version value shown here. The single object inside `responses` below is a shape example; produce one for each case. Use only evidence IDs from the same case. Claim codes without fully supporting IDs must be omitted.\n" + json.dumps(contract, indent=2),
            "## Synthetic case evidence\n" + json.dumps(scenarios, indent=2),
        ]
    ) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?", choices=PROMPTS)
    parser.add_argument("--version", dest="named_version", choices=PROMPTS)
    args = parser.parse_args()
    version = args.named_version or args.version
    if version is None:
        parser.error("choose baseline or structured")
    print(emit(version), end="")


if __name__ == "__main__":
    main()
