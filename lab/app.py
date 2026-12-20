"""Tiny local API lab with toggleable vulnerabilities.

Modes (env LAB_MODE):
  vuln   - BOLA on books and BFLA on admin stats are exploitable
  secure - ownership checks and admin role checks enforced
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from flask import Flask, jsonify, request

MODE = os.environ.get("LAB_MODE", "vuln").lower()
USERS = {
    "alice-token": {"username": "alice", "role": "user"},
    "bob-token": {"username": "bob", "role": "user"},
    "carol-token": {"username": "carol", "role": "user"},
    "admin-token": {"username": "admin", "role": "admin"},
}
BOOKS = [
    {"id": "bk-alice-1001", "title": "Designing Data-Intensive Applications", "owner": "alice", "secret": "alice-secret"},
    {"id": "bk-alice-1002", "title": "The Web Application Hacker's Handbook", "owner": "alice", "secret": "alice-secret-2"},
    {"id": "bk-bob-2001", "title": "Real World HTTP", "owner": "bob", "secret": "bob-secret"},
    {"id": "bk-carol-3001", "title": "Hacking APIs", "owner": "carol", "secret": "carol-secret"},
]
REPORTS = [
    {"id": "rp-1001", "book": "bk-alice-1001", "owner": "alice", "summary": "notes", "note": "alice report"},
    {"id": "rp-2001", "book": "bk-bob-2001", "owner": "bob", "summary": "notes", "note": "bob report"},
]


def create_app(mode: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["LAB_MODE"] = (mode or MODE).lower()
    app.config["REQUESTS"] = 0

    def current_user():
        token = request.headers.get("X-Token") or request.headers.get("Authorization", "").replace("Bearer ", "")
        return USERS.get(token)

    def is_vuln() -> bool:
        return app.config["LAB_MODE"] == "vuln"

    @app.before_request
    def count_request():
        app.config["REQUESTS"] += 1

    @app.get("/api/v1/books")
    def my_books():
        user = current_user()
        if not user:
            return jsonify(error="unauthorized"), 401
        items = [b for b in BOOKS if b["owner"] == user["username"]]
        return jsonify(books=[{"id": b["id"], "title": b["title"]} for b in items])

    @app.get("/api/v1/books/<book_id>")
    def get_book(book_id):
        user = current_user()
        if not user:
            return jsonify(error="unauthorized"), 401
        book = next((b for b in BOOKS if b["id"] == book_id), None)
        if book is None:
            return jsonify(error="not found"), 404
        if not is_vuln() and book["owner"] != user["username"] and user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        return jsonify(id=book["id"], title=book["title"], owner=book["owner"], secret=book["secret"])

    @app.get("/api/v1/reports")
    def my_reports():
        user = current_user()
        if not user:
            return jsonify(error="unauthorized"), 401
        items = [r for r in REPORTS if r["owner"] == user["username"]]
        return jsonify(reports=[{"id": r["id"], "summary": r["summary"]} for r in items])

    @app.get("/api/v1/reports/<report_id>")
    def get_report(report_id):
        user = current_user()
        if not user:
            return jsonify(error="unauthorized"), 401
        report = next((r for r in REPORTS if r["id"] == report_id), None)
        if report is None:
            return jsonify(error="not found"), 404
        if not is_vuln() and report["owner"] != user["username"] and user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        return jsonify(report)

    @app.get("/api/v1/admin/stats")
    def admin_stats():
        user = current_user()
        if not user:
            return jsonify(error="unauthorized"), 401
        if not is_vuln() and user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        return jsonify(total_books=len(BOOKS), total_users=len({u["username"] for u in USERS.values()}), active_today=4)

    @app.get("/api/v1/admin/audit")
    def admin_audit():
        user = current_user()
        if not user:
            return jsonify(error="unauthorized"), 401
        if user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        return jsonify(audit=["login:alice", "login:bob"])

    @app.get("/api/v1/public/books")
    def public_books():
        return jsonify(books=[{"id": b["id"], "title": b["title"]} for b in BOOKS])

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("LAB_PORT", "8000"))
    app.run(host="127.0.0.1", port=port, threaded=True)
