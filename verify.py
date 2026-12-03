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
    print(f"\nVerified all {len(EXPECTED)} cases.")


if __name__ == "__main__":
    main()
