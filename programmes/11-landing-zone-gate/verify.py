import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent


def check(candidate, status, decision, *args):
    p = subprocess.run([sys.executable, str(ROOT/"gate.py"), str(candidate), *args], text=True, capture_output=True)
    report = json.loads(p.stdout)
    if p.returncode != status or report["decision"] != decision:
        raise RuntimeError((p.returncode, report))
    return report


def main():
    base, transition, regression = (ROOT/"templates"/f"{name}.json" for name in ("last-approved","transition","regression"))
    scenario = ["--ticket","CAB-104","--as-of","2026-12-03"]
    check(base, 0, "PASS", *scenario)
    check(transition, 3, "CONDITIONAL", *scenario)
    check(transition, 1, "HOLD", "--ticket","CAB-104","--as-of","2026-12-15")
    check(transition, 1, "HOLD", "--ticket","CAB-999","--as-of","2026-12-03")
    assert any("PUBLIC_ACCESS" in b for b in check(regression, 1, "HOLD", *scenario)["blockers"])
    with TemporaryDirectory() as d:
        temp = Path(d)/"test.json"
        temp.write_bytes(transition.read_bytes()+b" ")
        check(temp, 1, "HOLD", *scenario)
        obj=json.loads(base.read_text())
        obj["Resources"]["LogArchive"]["DeletionPolicy"]="Delete"
        temp.write_text(json.dumps(obj))
        check(temp, 1, "HOLD", *scenario)
        check(base, 2, "HOLD", "--baseline", str(temp))
        obj["Resources"]={}
        temp.write_text(json.dumps(obj))
        check(temp, 1, "HOLD", *scenario)
        temp.write_text('{"Resources": {}, "Resources": {}}')
        check(temp, 2, "HOLD", *scenario)
    print("Verified baseline, scope, retention, public access, evidence integrity and exception boundaries.")


if __name__ == "__main__":
    main()
