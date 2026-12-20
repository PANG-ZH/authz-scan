"""Resource value pools: collect per-account identifiers from traffic/spec."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set
from urllib.parse import urlsplit

from .models import Operation, RequestRecord
from .spec import PATH_RE, match_path_template

# Path segments containing these words are not treated as resource identifiers.
NON_RESOURCE_HINTS = (
    "api",
    "v1",
    "v2",
    "v3",
    "auth",
    "login",
    "logout",
    "register",
    "signin",
    "signup",
    "admin",
    "users",
    "user",
    "books",
    "book",
    "items",
    "orders",
    "profile",
    "search",
    "list",
    "me",
    "createdb",
    "health",
    "docs",
)  # fmt: skip

# Keys in JSON responses that commonly hold resource identifiers.
ID_KEY_HINTS = (
    "id",
    "uuid",
    "guid",
    "pk",
    "slug",
    "username",
    "book_title",
)


@dataclass
class AccountPool:
    name: str
    role: str = "user"
    headers: Dict[str, str] = field(default_factory=dict)
    # template -> set of concrete resource values owned by this account
    values_by_template: Dict[str, Set[str]] = field(default_factory=dict)
    # param-agnostic pool of id-looking values discovered in responses
    loose_values: Set[str] = field(default_factory=set)

    def add(self, template: str, value: str) -> None:
        if value:
            self.values_by_template.setdefault(template, set()).add(value)

    def values_for(self, template: str, param: str) -> List[str]:
        vals = sorted(self.values_by_template.get(template, set()))
        if vals:
            return vals
        # Fallback: a global pool, filtered by how the param looks.
        if param.lower() in ("id", "uuid", "guid", "pk"):
            return sorted(self.loose_values)
        return []


def _walk_ids(obj, out: Set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower()
            if any(h in lk for h in ID_KEY_HINTS) and isinstance(v, (str, int)) and str(v).strip():
                # A field named user_id/owner_id usually references *another* object,
                # so its value is useful as a cross-owner test value too.
                if len(str(v)) <= 128:
                    out.add(str(v))
            _walk_ids(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _walk_ids(item, out)


def collect_from_traffic(
    account: str,
    records: Iterable[RequestRecord],
    templates: List[str],
    pool: AccountPool,
) -> int:
    """Attach concrete resource values found in traffic to an account pool."""
    matched = 0
    for rec in records:
        path = rec.path.split("?", 1)[0]
        tpl = match_path_template(path, templates)
        if not tpl:
            continue
        matched += 1
        tpl_parts = tpl.split("/")
        path_parts = path.split("/")
        if len(tpl_parts) == len(path_parts):
            for t_part, p_part in zip(tpl_parts, path_parts):
                if t_part.startswith("{") and t_part.endswith("}"):
                    pool.add(tpl, p_part)
        for v in extract_ids_from_body(rec.response_body):
            pool.add(tpl, v)
            pool.loose_values.add(v)
    return matched


def extract_ids_from_body(body: Optional[str]) -> Set[str]:
    from .responses import parse_body

    data = parse_body(body)
    out: Set[str] = set()
    if data is not None:
        _walk_ids(data, out)
    return out


def param_source_for_spec(samples: Dict[str, str], param: str) -> Optional[str]:
    """Pick a concrete value for a path parameter using spec examples."""
    if not samples:
        return None
    if samples.get(param):
        return str(samples[param])
    # Fall back to the first non-empty sample value.
    for value in samples.values():
        if value:
            return str(value)
    return None


def split_url_path(url: str) -> str:
    parts = urlsplit(url)
    return parts.path or "/"
