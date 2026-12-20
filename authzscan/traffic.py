"""Traffic import: HAR, Burp-style XML items, and raw request text."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional
from xml.etree import ElementTree as ET

from .models import RequestRecord

HOST_AND_PATH = re.compile(r"https?://[^/\s]+(/[^\s?#]*)?")
STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")


def _headers_to_dict(entries: List[Dict]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for entry in entries:
        name = entry.get("name")
        if name:
            out[str(name)] = str(entry.get("value", ""))
    return out


def load_har(path: str | Path) -> List[RequestRecord]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    records: List[RequestRecord] = []
    entries = (data.get("log") or {}).get("entries") or []
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url", ""))
        m = HOST_AND_PATH.search(url)
        if not m:
            continue
        path = m.group(1) or "/"
        if path.lower().endswith(STATIC_EXT):
            continue
        method = str(req.get("method", "GET")).upper()
        records.append(
            RequestRecord(
                method=method,
                path=path,
                headers=_headers_to_dict(req.get("headers") or []),
                body=(req.get("postData") or {}).get("text") or None,
                status=resp.get("status"),
                response_body=(resp.get("content") or {}).get("text") or None,
            )
        )
    return records


def _parse_headers_from_raw(lines: List[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for line in lines:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip()] = value.strip()
    return headers


def load_burp_xml(path: str | Path) -> List[RequestRecord]:
    tree = ET.parse(str(path))
    root = tree.getroot()
    records: List[RequestRecord] = []
    for item in root.findall(".//items/item"):
        url = (item.findtext("url") or "").strip()
        method = (item.findtext("method") or "GET").strip().upper()
        raw = item.findtext("request") or ""
        response_raw = item.findtext("response") or ""
        m = HOST_AND_PATH.search(url)
        if not m:
            continue
        path = m.group(1) or "/"
        lines = raw.splitlines()
        headers = _parse_headers_from_raw(lines[1:])
        body = None
        if "\r\n\r\n" in raw:
            body = raw.split("\r\n\r\n", 1)[1] or None
        elif "\n\n" in raw:
            body = raw.split("\n\n", 1)[1] or None
        status = None
        if response_raw:
            first = response_raw.splitlines()[0] if response_raw.splitlines() else ""
            parts = first.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
        records.append(
            RequestRecord(
                method=method,
                path=path,
                headers=headers,
                body=body,
                status=status,
            )
        )
    return records


def load_raw_request(path: str | Path) -> List[RequestRecord]:
    raw = Path(path).read_text(encoding="utf-8", errors="replace")
    lines = raw.splitlines()
    if not lines:
        return []
    head = lines[0].split()
    if len(head) < 2:
        raise ValueError("First line must be like: GET /api/users/1 HTTP/1.1")
    method, target = head[0].upper(), head[1]
    headers: Dict[str, str] = {}
    idx = 1
    while idx < len(lines) and lines[idx].strip():
        if ":" in lines[idx]:
            name, value = lines[idx].split(":", 1)
            headers[name.strip()] = value.strip()
        idx += 1
    body = "\n".join(lines[idx + 1 :]).strip() or None
    path = target
    if target.startswith("http://") or target.startswith("https://"):
        m = HOST_AND_PATH.search(target)
        path = (m.group(1) if m else None) or "/"
    return [RequestRecord(method=method, path=path, headers=headers, body=body)]


def load_traffic(path: str | Path) -> List[RequestRecord]:
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix == ".har":
        return load_har(p)
    if suffix == ".xml":
        return load_burp_xml(p)
    if suffix in (".txt", ".http", ".req"):
        return load_raw_request(p)
    if suffix == ".json":
        return load_har(p)
    raise ValueError(f"Unsupported traffic file type: {suffix}")
