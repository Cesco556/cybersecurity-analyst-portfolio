"""Check captured response/prompt integrity and reproduce the published scores offline."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    rows = []
    for batch in ("baseline", "structured", "pinned-baseline", "pinned-structured"):
        folder = HERE/"runs"/batch
        version = batch.split("-")[-1]
        meta = json.loads((folder/"run.json").read_text())
        prompt = subprocess.check_output([sys.executable, str(HERE/"emit.py"), version])
        if (meta["prompt_version"] != version or meta["prompt_sha256"] != digest(prompt)
                or meta["response_sha256"] != digest((folder/"response.txt").read_bytes())
                or meta["tool_calls"] != 0):
            raise ValueError(f"Capture metadata mismatch for {batch}")
        report = subprocess.check_output([sys.executable, str(HERE/"score.py"), "--version", version,
                                          "--json", str(folder/"response.txt")])
        score = json.loads(report)
        rows.append({"arm":batch, **score["metrics"]})
    summary = json.dumps(rows, indent=2)+"\n"
    if len(sys.argv) > 1 and sys.argv[1] == "--print":
        print(summary, end="")
    elif summary != (HERE/"runs"/"scores.json").read_text():
        raise ValueError("Stored scores changed")
    else:
        print("Replayed four recorded responses and verified the stored scores.")


if __name__ == "__main__":
    main()
