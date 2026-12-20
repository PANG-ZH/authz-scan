"""Benchmark authz-scan against upstream VAmPI (vulnerable API lab).

Usage:
    python benchmark/run_vampi.py --vampi /path/to/VAmPI

VAmPI is third-party (https://github.com/erev0s/VAmPI) and is not vendored in
this repository. Each mode (vulnerable=1 / vulnerable=0) runs in a fresh
subprocess with a fresh SQLite database, because VAmPI reads the `vulnerable`
env var at import time.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent

BOLA_TEMPLATE = "/books/v1/{book_title}"


def run_case(vampi: str, mode: str, port: int, out_dir: Path) -> dict:
    vampi_path = Path(vampi).resolve()
    db = vampi_path / "database" / "database.db"
    if db.exists():
        db.unlink()
    report = out_dir / f"vampi-{mode}-report.json"
    if report.exists():
        report.unlink()

    env = dict(os.environ)
    env["vulnerable"] = "1" if mode == "vuln" else "0"
    env["tokentimetolive"] = "600"
    env["PYTHONPATH"] = str(PROJECT) + os.pathsep + env.get("PYTHONPATH", "")

    script = f"""
import sys, json, time, threading
sys.path.insert(0, r"{vampi_path}")
sys.path.insert(0, r"{PROJECT}")
import os
os.chdir(r"{vampi_path}")
from config import vuln_app
threading.Thread(target=lambda: vuln_app.run(host="127.0.0.1", port={port}, use_reloader=False, threaded=True), daemon=True).start()
time.sleep(2.5)
import requests
B = "http://127.0.0.1:{port}"
requests.get(B + "/createdb", timeout=15)
s = requests.Session()
tokens = {{}}
for user, pwd in [("name1", "pass1"), ("name2", "pass2"), ("admin", "pass1")]:
    r = s.post(B + "/users/v1/login", json={{"username": user, "password": pwd}}, timeout=10)
    tokens[user] = r.json()["auth_token"]
accounts = [
    {{"name": "name1", "role": "user", "headers": {{"Authorization": "Bearer " + tokens["name1"]}}}},
    {{"name": "name2", "role": "user", "headers": {{"Authorization": "Bearer " + tokens["name2"]}}}},
    {{"name": "admin", "role": "admin", "headers": {{"Authorization": "Bearer " + tokens["admin"]}}}},
]
acc_path = r"{out_dir / 'vampi-accounts.json'}"
if "{mode}" == "vuln":
    json.dump(accounts, open(acc_path, "w"))
from authzscan.cli import main as scan_main
rc = scan_main([
    "--target", B,
    "--spec", r"{vampi_path / 'openapi_specs' / 'openapi3.yml'}",
    "--accounts-file", acc_path,
    "--path-filter", "/books/v1",
    "--insecure", "--rate", "50",
    "--out", r"{report}",
])
print("CASE_DONE", rc)
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    if proc.returncode != 0:
        print("stderr:", proc.stderr[-1500:])
    data = json.loads(report.read_text(encoding="utf-8"))
    return data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vampi", required=True, help="Path to a VAmPI checkout")
    ap.add_argument("--port-vuln", type=int, default=5021)
    ap.add_argument("--port-secure", type=int, default=5022)
    args = ap.parse_args()

    vuln = run_case(args.vampi, "vuln", args.port_vuln, ROOT)
    secure = run_case(args.vampi, "secure", args.port_secure, ROOT)

    vf = vuln.get("findings", [])
    bola = [f for f in vf if f["kind"] == "BOLA" and f["path_template"] == BOLA_TEMPLATE]
    bolt_resources = sorted({f["path_concrete"] for f in bola})
    sf = secure.get("findings", [])

    summary = {
        "vuln_summary": vuln.get("summary"),
        "secure_summary": secure.get("summary"),
        "vampi_vuln_bola_findings": len(bola),
        "vampi_vuln_bola_resources": bolt_resources,
        "vampi_secure_findings": len(sf),
        "vampi_secure_findings_detail": sf,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    (ROOT / "results-vampi.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
