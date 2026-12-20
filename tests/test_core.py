"""Small self-contained test runner (no pytest dependency)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from authzscan.engine import AuthzEngine, resolve_path  # noqa: E402
from authzscan.responses import normalized_similarity, strip_noise  # noqa: E402
from authzscan.spec import extract_operations, load_spec  # noqa: E402
from authzscan.traffic import load_raw_request  # noqa: E402

LAB_SPEC = ROOT / "lab" / "lab.openapi.json"


def test_spec_extraction():
    spec = load_spec(LAB_SPEC)
    ops = extract_operations(spec)
    templates = {o.path_template for o in ops}
    assert "/api/v1/books/{book_id}" in templates
    book_op = next(o for o in ops if o.path_template == "/api/v1/books/{book_id}")
    assert book_op.path_params == ["book_id"]
    assert book_op.method == "GET"
    admin_op = next(o for o in ops if o.path_template == "/api/v1/admin/stats")
    assert admin_op.required_role == "admin"
    public_op = next(o for o in ops if o.path_template == "/api/v1/public/books")
    assert public_op.public is True


def test_resolve_path_non_numeric_ids():
    assert resolve_path("/books/{title}", {"title": "Hacking APIs"}) == "/books/Hacking%20APIs"
    assert resolve_path("/users/{username}", {"username": "alice"}) == "/users/alice"
    assert resolve_path("/books/{book_id}", {}) is None
    assert resolve_path("/books/{book_id}", {"book_id": "{book_id}"}) is None


def test_dynamic_noise_is_ignored():
    a = {"id": 1, "name": "alice", "created_at": "2026-12-20T10:00:00Z", "request_id": "abc"}
    b = {"id": 1, "name": "alice", "created_at": "2026-12-21T11:22:33Z", "request_id": "xyz"}
    assert normalized_similarity(__import__("json").dumps(a), __import__("json").dumps(b)) == 1.0
    assert strip_noise({"timestamp": 1, "kept": 2}) == {"kept": 2}


def test_classification_bola_and_bfla():
    from authzscan.client import HttpResponse

    class DummyClient:
        requests_sent = 0

        def __init__(self, responses):
            self.responses = responses

        def send(self, method, path, headers=None, body=None):
            token = (headers or {}).get("X-Token")
            return self.responses[(method, path, token)]

    # BOLA: same body for alice/bob -> high; different shape -> None
    op = extract_operations(load_spec(LAB_SPEC))[1]
    account = __import__("authzscan.models", fromlist=["Account"]).Account
    accounts = [account("alice", {"X-Token": "alice"}), account("bob", {"X-Token": "bob"})]
    from authzscan.resources import AccountPool

    pools = {a.name: AccountPool(name=a.name) for a in accounts}
    pools["alice"].add("/api/v1/books/{book_id}", "bk-alice-1001")

    body = '{"id":"bk-alice-1001","owner":"alice","secret":"x"}'
    responses = {
        ("GET", "/api/v1/books/bk-alice-1001", "alice"): HttpResponse(200, body, {}, "u"),
        ("GET", "/api/v1/books/bk-alice-1001", "bob"): HttpResponse(200, body, {}, "u"),
        ("GET", "/api/v1/books/bk-alice-1001", None): HttpResponse(401, "{}", {}, "u"),
    }
    engine = AuthzEngine(DummyClient(responses), accounts, pools, templates=[op.path_template])
    stats = engine.scan_operations([op])
    assert any(f.kind == "BOLA" and f.confidence == "high" and f.tested_as == "bob" for f in stats.findings)

    # Secure mode: bob gets 403 -> no finding
    responses[("GET", "/api/v1/books/bk-alice-1001", "bob")] = HttpResponse(403, "{}", {}, "u")
    engine = AuthzEngine(DummyClient(responses), accounts, pools, templates=[op.path_template])
    stats = engine.scan_operations([op])
    assert not any(f.kind == "BOLA" for f in stats.findings)


def test_raw_request_import(tmp_path=None):
    sample = ROOT / "tests" / "sample.har"
    if sample.exists():
        return
    raw = "GET /api/v1/books/bk-alice-1001 HTTP/1.1\nHost: localhost\nX-Token: alice-token\n\n"
    path = (tmp_path or ROOT / "tests") / "raw_sample.txt"
    path.write_text(raw, encoding="utf-8", newline="\n")
    records = load_raw_request(path)
    assert records[0].method == "GET"
    assert records[0].path == "/api/v1/books/bk-alice-1001"
    assert records[0].headers["X-Token"] == "alice-token"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"PASS {t.__name__}")
    print(f"all {len(tests)} tests passed")
