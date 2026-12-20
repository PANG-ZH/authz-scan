"""Command-line entry point."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .client import HttpClient
from .engine import AuthzEngine
from .models import Account
from .report import write_report
from .resources import AccountPool, collect_from_traffic
from .spec import base_path, extract_operations, load_spec
from .traffic import load_traffic

AUTH_HEADER_NAMES = ("authorization", "cookie", "x-api-key", "x-auth-token", "token")
PATH_HINT_SEGMENTS = ("/",)  # all operations with path params are considered


def parse_account(spec: str) -> Account:
    """Parse account config: NAME=HEADER:VALUE[;HEADER:VALUE]"""
    if "=" not in spec:
        raise argparse.ArgumentTypeError("Account must look like NAME=Header:Value[;Header:Value]")
    name, raw = spec.split("=", 1)
    headers: Dict[str, str] = {}
    if raw.strip():
        for part in raw.split(";"):
            if ":" in part:
                key, value = part.split(":", 1)
                headers[key.strip()] = value.strip()
    return Account(name=name.strip(), headers=headers, role="user")


def parse_account_file(path: str | Path) -> List[Account]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    accounts: List[Account] = []
    for item in data:
        accounts.append(
            Account(
                name=item["name"],
                headers=item.get("headers") or {},
                role=item.get("role", "user"),
            )
        )
    return accounts


def resolve_accounts(args: argparse.Namespace) -> List[Account]:
    accounts: List[Account] = []
    for raw in args.account or []:
        accounts.append(parse_account(raw))
    if args.accounts_file:
        accounts.extend(parse_account_file(args.accounts_file))
    # de-dupe by name
    seen = {}
    for a in accounts:
        seen[a.name] = a
    return list(seen.values())


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="authz-scan",
        description="BOLA/BFLA differential authorization tester for your own APIs or lab targets.",
    )
    p.add_argument("--target", required=True, help="Base URL, e.g. http://127.0.0.1:8000")
    p.add_argument("--spec", required=True, help="OpenAPI 3 / Swagger 2 spec (JSON or YAML)")
    p.add_argument("--account", action="append", metavar="NAME=Header:Value[;Header:Value]",
                   help="Account header config, repeatable")
    p.add_argument("--accounts-file", help="JSON file with [{name, role, headers}] entries")
    p.add_argument("--traffic", action="append", help="HAR / Burp XML / raw request to seed resource values")
    p.add_argument("--owner", help="Account name that owns seeded resources (default: first non-admin)")
    p.add_argument("--method", action="append", help="Filter by HTTP method (repeatable)")
    p.add_argument("--path-filter", help="Only test templates containing this substring")
    p.add_argument("--out", default="authz-report.json", help="Report path (.json or .html)")
    p.add_argument("--rate", type=float, default=10.0, help="Max requests per second (default 10)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--allow-unsafe", action="store_true",
                   help="Also replay non-GET methods (off by default to avoid mutating data)")
    p.add_argument("--no-anonymous", action="store_true", help="Skip anonymous replay")
    p.add_argument("--threshold-high", type=float, default=0.7)
    p.add_argument("--threshold-medium", type=float, default=0.25)
    p.add_argument("--insecure", action="store_true", help="Skip TLS verification (default for http)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    spec = load_spec(args.spec)
    prefix = base_path(spec)
    operations = extract_operations(spec)
    if args.method:
        wanted = {m.upper() for m in args.method}
        operations = [o for o in operations if o.method in wanted]
    if args.path_filter:
        operations = [o for o in operations if args.path_filter in o.path_template]

    templates = [o.path_template for o in operations]
    accounts = resolve_accounts(args)
    if not accounts:
        parser.error("Provide at least one --account or --accounts-file")

    pools: Dict[str, AccountPool] = {
        a.name: AccountPool(name=a.name, role=a.role, headers=a.headers) for a in accounts
    }
    owner_name = args.owner or next((a.name for a in accounts if a.role != "admin"), accounts[0].name)
    if owner_name not in pools:
        parser.error(f"--owner {owner_name} is not a known account")

    if args.traffic:
        for path in args.traffic:
            records = load_traffic(path)
            collect_from_traffic(owner_name, records, templates, pools[owner_name])

    # Attach pools to account records via engine lookup.
    client = HttpClient(
        base_url=args.target.rstrip("/") + prefix,
        timeout=args.timeout,
        rate=args.rate,
        verify_tls=not args.insecure,
    )
    engine = AuthzEngine(
        client=client,
        accounts=accounts,
        scanned_pools=pools,
        include_anonymous=not args.no_anonymous,
        allow_unsafe_methods=args.allow_unsafe,
        similarity_threshold=args.threshold_high,
        medium_threshold=args.threshold_medium,
        templates=templates,
    )
    stats = engine.scan_operations(operations)
    write_report(args.out, stats)

    print(f"operations: {stats.operations_total}, tested: {stats.candidates_tested}, "
          f"requests: {stats.requests_sent}, findings: {len(stats.findings)}")
    print(f"report written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
