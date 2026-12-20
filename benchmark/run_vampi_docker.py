"""Benchmark authz-scan against VAmPI running as Docker containers.

Starts from two already-running instances:
  --vuln-url    e.g. http://127.0.0.1:5031  (VAmPI with vulnerable=1)
  --secure-url  e.g. http://127.0.0.1:5032  (VAmPI with vulnerable=0)

Both containers must have had GET /createdb called before running.
The scanner's own report is also checked against the containers' /books/v1
listing for a ground-truth count of BOLA resources.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent
sys.path.insert(0, str(PROJECT))

from authzscan.cli import main as scan_main  # noqa: E402

SPEC = ROOT.parent / "lab" / "vampi.openapi.yml"
BOLA_TEMPLATE = "/books/v1/{book_title}"


def login(base: str, user: str, password: str) -> str:
    r = requests.post(base + "/users/v1/login", json={"username": user, "password": password}, timeout=10)
    r.raise_for_status()
    return r.json()["auth_token"]


def list_books(base: str, token: str):
    r = requests.get(base + "/books/v1", headers={"Authorization": "Bearer " + token}, timeout=10)
    r.raise_for_status()
    return r.json().get("Books", [])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vuln-url", default="http://127.0.0.1:5031")
    ap.add_argument("--secure-url", default="http://127.0.0.1:5032")
    ap.add_argument("--spec", default=str(SPEC))
    args = ap.parse_args()

    tokens = {}
    for user, pwd in (("name1", "pass1"), ("name2", "pass2"), ("admin", "pass1")):
        tokens[user] = login(args.vuln_url, user, pwd)
    accounts = [
        {"name": "name1", "role": "user", "headers": {"Authorization": "Bearer " + tokens["name1"]}},
        {"name": "name2", "role": "user", "headers": {"Authorization": "Bearer " + tokens["name2"]}},
        {"name": "admin", "role": "admin", "headers": {"Authorization": "Bearer " + tokens["admin"]}},
    ]
    accounts_path = ROOT / "vampi-docker-accounts.json"
    accounts_path.write_text(json.dumps(accounts), encoding="utf-8")

    books = list_books(args.vuln_url, tokens["name1"])
    by_user: dict[str, list[str]] = {}
    for b in books:
        by_user.setdefault(b["user"], []).append(b["book_title"])

    vuln_report = ROOT / "vampi-docker-vuln-report.json"
    scan_main([
        "--target", args.vuln_url,
        "--spec", args.spec,
        "--accounts-file", str(accounts_path),
        "--path-filter", "/books/v1",
        "--insecure", "--rate", "50",
        "--out", str(vuln_report),
    ])
    secure_accounts = [
        {"name": "name1", "role": "user", "headers": {"Authorization": "Bearer " + login(args.secure_url, "name1", "pass1")}},
        {"name": "name2", "role": "user", "headers": {"Authorization": "Bearer " + login(args.secure_url, "name2", "pass2")}},
        {"name": "admin", "role": "admin", "headers": {"Authorization": "Bearer " + login(args.secure_url, "admin", "pass1")}},
    ]
    secure_accounts_path = ROOT / "vampi-docker-secure-accounts.json"
    secure_accounts_path.write_text(json.dumps(secure_accounts), encoding="utf-8")
    secure_report = ROOT / "vampi-docker-secure-report.json"
    scan_main([
        "--target", args.secure_url,
        "--spec", args.spec,
        "--accounts-file", str(secure_accounts_path),
        "--path-filter", "/books/v1",
        "--insecure", "--rate", "50",
        "--out", str(secure_report),
    ])

    vuln = json.loads(vuln_report.read_text(encoding="utf-8"))
    secure = json.loads(secure_report.read_text(encoding="utf-8"))
    vf = vuln.get("findings", [])
    bola = [f for f in vf if f["kind"] == "BOLA" and f["path_template"] == BOLA_TEMPLATE]
    detected_books = sorted({f["path_concrete"].rsplit("/", 1)[-1] for f in bola})
    # In VAmPI every listed book is readable by any authenticated user (BOLA);
    # the 3 seeded books belong to name1, name2, and admin respectively.
    all_books = sorted(b for titles in by_user.values() for b in titles)
    truth = sorted(set(all_books) & set(detected_books))
    missing = sorted(set(all_books) - set(detected_books))
    extra = sorted(set(detected_books) - set(all_books))
    summary = {
        "vampi_docker_version": requests.get(args.vuln_url + "/", timeout=10).json().get("vulnerable"),
        "books_by_user": by_user,
        "vuln_summary": vuln.get("summary"),
        "secure_summary": secure.get("summary"),
        "ground_truth_bola_books": len(all_books),
        "detected_bola_books": len(truth),
        "missing_bola_books": missing,
        "extra_bola_books": extra,
        "vuln_findings": vf,
        "secure_false_positives": len(secure.get("findings", [])),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    (ROOT / "results-vampi-docker.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
