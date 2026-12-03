"""Run every published case check with the same Python interpreter."""
from pathlib import Path
import subprocess
import sys

CASES = Path(__file__).resolve().parent / "cases"
EXPECTED = [
    "01-detection-engineering", "02-incident-forensics", "03-cloud-identity",
    "04-vulnerability-management", "05-secure-delivery", "06-network-investigation",
    "07-threat-intelligence", "08-risk-and-recovery",
]


def main():
    for name in EXPECTED:
        case = CASES / name
        print(f"\nChecking {name}", flush=True)
        subprocess.run([sys.executable, "-B", "verify.py"], cwd=case, check=True)
    extended = [CASES / "08-risk-and-recovery" / "cloud", CASES / "08-risk-and-recovery" / "board",
                CASES.parent / "programmes" / "11-landing-zone-gate",
                CASES.parent / "programmes" / "18-ai-security-assurance",
                CASES.parent / "programmes" / "19-prompt-engineering"]
    for project in extended:
        print(f"\nChecking {project.relative_to(CASES.parent)}", flush=True)
        subprocess.run([sys.executable, "-B", "verify.py"], cwd=project, check=True)
    subprocess.run([sys.executable, "-B", "audit_runs.py"], cwd=extended[-1], check=True)
    print(f"\nVerified {len(EXPECTED)} analyst cases, the cloud and board exercises, and the three senior programme prototypes.")


if __name__ == "__main__":
    main()
