"""Run one blind evaluation arm. Only the emitted synthetic prompt goes to the CLI."""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("version", choices=("baseline", "structured"))
    p.add_argument("out", type=Path, help="New directory for this arm")
    p.add_argument("--model", help="Optional model identifier, if enabled for your account")
    args = p.parse_args()
    if args.out.exists():
        p.error("Choose a new evidence directory for each arm")
    prompt = subprocess.check_output([sys.executable, str(ROOT/"emit.py"), args.version])
    cli = subprocess.check_output(["codex","--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="handoff-eval-") as tmp:
        reply = Path(tmp)/"reply.txt"
        cmd = ["codex","exec","--ignore-user-config","--ignore-rules","--ephemeral",
               "--skip-git-repo-check","--sandbox","read-only","-c",'model_reasoning_effort="low"',
               "--json","-o",str(reply)]
        if args.model:
            cmd.extend(["-m", args.model])
        start = time.monotonic()
        run = subprocess.run(cmd+["-"], input=prompt, capture_output=True, cwd=tmp, timeout=360)
        elapsed = round(time.monotonic()-start, 2)
        if run.returncode or not reply.exists():
            raise SystemExit("Inference failed. Check CLI login and model access.")
        events = [json.loads(line) for line in run.stdout.splitlines() if line.strip()]
        item_types = {e["item"]["type"] for e in events if "item" in e}
        if item_types - {"agent_message","reasoning"}:
            raise SystemExit(f"Discarding run containing tool or other external events: {sorted(item_types)}")
        response = reply.read_bytes()
        usage = next((e.get("usage") for e in events if e.get("type")=="turn.completed"), None)
    args.out.mkdir(parents=True)
    (args.out/"response.txt").write_bytes(response)
    record = {"prompt_version":args.version,"executed_at_utc":datetime.now(timezone.utc).isoformat(),
              "cli":cli,"model_requested":args.model or "account default; resolved model ID unavailable",
              "reasoning_effort_requested":"low","prompt_sha256":sha(prompt),"response_sha256":sha(response),
              "elapsed_seconds":elapsed,"reported_usage":usage,"tool_calls":0,"item_types":sorted(item_types)}
    (args.out/"run.json").write_text(json.dumps(record,indent=2)+"\n")
    print(f"{args.version}: captured one blind response in {elapsed}s")


if __name__ == "__main__":
    main()
