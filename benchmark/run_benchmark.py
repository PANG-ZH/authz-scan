"""Benchmark authz-scan against the local lab in vulnerable and secure modes.

Starts the Flask lab in-process, runs the scanner, compares findings to
ground truth, and writes benchmark/results.json + benchmark/README.md.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent
LAB_DIR = PROJECT / "lab"

sys.path.insert(0, str(PROJECT))

from authzscan.cli import main as scan_main  # noqa: E402


def load_lab(mode: str):
    sys.path.insert(0, str(LAB_DIR))
    from app import create_app  # type: ignore

    app = create_app(mode)
    return app


def run_mode(mode: str, port: int, out_path: Path) -> dict:
    app = load_lab(mode)
    server = threading.Thread(
        target=lambda: app.run(host="127.0.0.1", port=port, threaded=True, use_reloader=False),
        daemon=True,
    )
    server.start()
    import time

    time.sleep(1.2)
    try:
        accounts_file = ROOT / "accounts.json"
        accounts_file.write_text(json.dumps([
            {"name": "alice", "role": "user", "headers": {"X-Token": "alice-token"}},
            {"name": "bob", "role": "user", "headers": {"X-Token": "bob-token"}},
            {"name": "admin", "role": "admin", "headers": {"X-Token": "admin-token"}},
        ]), encoding="utf-8")
        argv = [
            "--target", f"http://127.0.0.1:{port}",
            "--spec", str(LAB_DIR / "lab.openapi.json"),
            "--accounts-file", str(accounts_file),
            "--insecure",
            "--rate", "100",
            "--out", str(out_path),
        ]
        rc = scan_main(argv)
        return json.loads(out_path.read_text(encoding="utf-8")) | {"rc": rc, "lab_requests": app.config["REQUESTS"]}
    finally:
        # werkzeug dev server cannot be stopped cleanly; the process exits after benchmark
        pass


def main() -> int:
    out_dir = ROOT
    vuln_path = out_dir / "vuln-report.json"
    secure_path = out_dir / "secure-report.json"
    vuln = run_mode("vuln", 8765, vuln_path)
    # For secure mode we need a new process because werkzeug dev server runs in a daemon thread.
    import subprocess

    code = f"""
import sys, json, threading, time
sys.path.insert(0, r'{LAB_DIR}')
sys.path.insert(0, r'{PROJECT}')
from app import create_app
from authzscan.cli import main as scan_main
app = create_app('secure')
t = threading.Thread(target=lambda: app.run(host='127.0.0.1', port=8766, threaded=True, use_reloader=False), daemon=True)
t.start(); time.sleep(1.2)
rc = scan_main(['--target','http://127.0.0.1:8766','--spec',r'{LAB_DIR / 'lab.openapi.json'}','--accounts-file',r'{out_dir / 'accounts.json'}','--insecure','--rate','100','--out',r'{secure_path}'])
print(json.dumps({{'rc': rc, 'lab_requests': app.config['REQUESTS']}}))
"""
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    print("secure stdout:", proc.stdout.strip())
    print("secure stderr:", proc.stderr[-500:] if proc.stderr else "")
    secure = json.loads(secure_path.read_text(encoding="utf-8"))
    return summarise(vuln, secure)


def summarise(vuln: dict, secure: dict) -> int:
    # Ground truth for this lab (owner is alice, attackers bob/carol/anonymous; admin is a separate account):
    # BOLA: GET /api/v1/books/{book_id} (alice's 2 books) and GET /api/v1/reports/{report_id} (alice's 1 report)
    # BFLA: GET /api/v1/admin/stats (non-admin accounts)
    vuln_findings = vuln.get("findings", [])
    bola_findings = [f for f in vuln_findings if f["kind"] == "BOLA"]
    bfla_findings = [f for f in vuln_findings if f["kind"] == "BFLA"]

    expected_bola_endpoints = {
        "/api/v1/books/{book_id}": 2,  # alice's two books
        "/api/v1/reports/{report_id}": 1,  # alice's one report
    }
    bola_hits_by_endpoint = {
        tpl: len({f["path_concrete"] for f in bola_findings if f["path_template"] == tpl})
        for tpl in expected_bola_endpoints
    }
    bola_hit_total = sum(
        min(bola_hits_by_endpoint[tpl], count) for tpl, count in expected_bola_endpoints.items()
    )
    bola_truth_total = sum(expected_bola_endpoints.values())
    bfla_truth_total = 1
    secure_findings = len(secure.get("findings", []))

    summary = {
        "vuln": vuln.get("summary"),
        "secure": secure.get("summary"),
        "ground_truth_bola_resources": bola_truth_total,
        "ground_truth_bola_detected": bola_hit_total,
        "ground_truth_bola_endpoints": len(expected_bola_endpoints),
        "ground_truth_bola_endpoints_detected": sum(
            1 for tpl, count in expected_bola_endpoints.items() if bola_hits_by_endpoint[tpl] >= count
        ),
        "ground_truth_bfla_endpoints": bfla_truth_total,
        "ground_truth_bfla_detected": 1 if bfla_findings else 0,
        "vuln_findings_total": len(vuln_findings),
        "secure_false_positives": secure_findings,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    (ROOT / "results.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
