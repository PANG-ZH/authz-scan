"""Response normalization, dynamic-noise filtering, and similarity scoring."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set

UTC_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
DEFAULT_NOISE_KEYS = {
    "timestamp",
    "time",
    "date",
    "now",
    "requestid",
    "request_id",
    "traceid",
    "trace_id",
    "spanid",
    "correlationid",
    "nonce",
}


def _norm_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _stable_value(value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        return not UTC_TIMESTAMP.search(value)
    if isinstance(value, (list, tuple)):
        return all(_stable_value(v) for v in value)
    return False


def strip_noise(obj: Any, noise_keys: Optional[Set[str]] = None) -> Any:
    """Recursively remove fields whose values are dynamic noise.

    Keys are compared case-insensitively, with '-' and '_' normalized.
    """
    noise = {_norm_key(k) for k in (noise_keys or DEFAULT_NOISE_KEYS)}
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            nk = _norm_key(str(k))
            if nk in noise:
                continue
            if isinstance(v, str) and UTC_TIMESTAMP.fullmatch(v.strip()):
                continue
            out[str(k)] = strip_noise(v, noise)
        return out
    if isinstance(obj, list):
        return [strip_noise(v, noise) for v in obj]
    return obj


def flatten_fields(obj: Any, prefix: str = "") -> Set[str]:
    fields: Set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            fields.add(key)
            fields |= flatten_fields(v, key)
    elif isinstance(obj, list):
        for item in obj:
            fields |= flatten_fields(item, prefix + "[]")
    return fields


def _as_text(body: Optional[str]) -> str:
    return body or ""


def parse_body(body: Optional[str]) -> Any:
    if not body:
        return None
    text = body.strip()
    if text and text[0] in "{[":
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    return None


def normalized_similarity(body_a: Optional[str], body_b: Optional[str]) -> float:
    """Return a 0..1 similarity score that ignores dynamic noise fields."""
    a, b = parse_body(body_a), parse_body(body_b)
    if a is not None and b is not None:
        a = strip_noise(a)
        b = strip_noise(b)
        if a == b:
            return 1.0
        fa, fb = flatten_fields(a), flatten_fields(b)
        if not fa and not fb:
            return 1.0
        union = fa | fb
        return len(fa & fb) / len(union) if union else 1.0
    ta = UTC_TIMESTAMP.sub("<TS>", _as_text(body_a).strip())
    tb = UTC_TIMESTAMP.sub("<TS>", _as_text(body_b).strip())
    if ta == tb:
        return 1.0
    if not ta and not tb:
        return 1.0
    sa, sb = set(ta.split()), set(tb.split())
    union = sa | sb
    return len(sa & sb) / len(union) if union else 1.0


def looks_like_explicit_error(status: int) -> bool:
    return status in (401, 403, 404, 405, 407)


def looks_like_sensitive_success(status: int) -> bool:
    return 200 <= status < 300
