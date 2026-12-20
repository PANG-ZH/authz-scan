"""BOLA/BFLA differential replay engine."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

from .client import HttpClient, HttpResponse
from .models import Account, Operation, ScanStats, Finding
from .responses import normalized_similarity, parse_body
from .resources import AccountPool, extract_ids_from_body
from .spec import PATH_RE

# Endpoints that typically require elevated privileges.
ADMIN_HINTS = ("admin", "manage", "internal", "debug", "config", "system", "root")


def resolve_path(template: str, values: Dict[str, str]) -> Optional[str]:
    """Fill path parameters. Returns None if any parameter is unresolved."""
    path = template
    for param in PATH_RE.findall(template):
        value = values.get(param)
        if value is None or value == "" or value == "{" + param + "}":
            return None
        path = path.replace("{" + param + "}", quote(str(value), safe=""))
    if PATH_RE.search(path):
        return None
    return path


def is_admin_like(op: Operation) -> bool:
    if op.required_role:
        return op.required_role.lower() in ("admin", "administrator", "superadmin", "root")
    low = op.path_template.lower()
    return any(h in low for h in ADMIN_HINTS)


@dataclass
class ReplayResult:
    response: HttpResponse
    identity: str


class AuthzEngine:
    def __init__(
        self,
        client: HttpClient,
        accounts: List[Account],
        scanned_pools: Dict[str, AccountPool],
        include_anonymous: bool = True,
        allow_unsafe_methods: bool = False,
        similarity_threshold: float = 0.7,
        medium_threshold: float = 0.25,
        templates: Optional[List[str]] = None,
    ) -> None:
        self.client = client
        self.accounts = {a.name: a for a in accounts}
        self.pools = scanned_pools
        self.include_anonymous = include_anonymous
        self.allow_unsafe_methods = allow_unsafe_methods
        self.similarity_threshold = similarity_threshold
        self.medium_threshold = medium_threshold
        self.templates = templates or []
        self.stats = ScanStats()
        self._seen: set[Tuple[str, str, str, str]] = set()

    # ---------- request helpers ----------
    def _headers_for(self, account: Optional[Account]) -> Dict[str, str]:
        if account is None:
            return {}
        return dict(account.headers)

    def _replay(
        self,
        op: Operation,
        path: str,
        as_account: Optional[Account],
    ) -> HttpResponse:
        return self.client.send(
            op.method,
            path,
            headers=self._headers_for(as_account),
            body=None,
        )

    # ---------- seeding from collection responses ----------
    def _seed_from_collection(self, op: Operation, owner: Optional[Account]) -> int:
        """Replay a collection endpoint as owner and harvest resource IDs.

        If each returned item names its owner (``owner`` / ``user`` /
        ``username`` field matching a known account), the value is filed under
        that account instead of the account that performed the listing.
        """
        if owner is None or op.public:
            return 0
        resp = self._replay(op, op.path_template, owner)
        self.stats.candidates_tested += 1
        if not (200 <= resp.status < 200 + 100):
            return 0
        depth = op.path_template.rstrip("/").count("/")
        children = [
            t
            for t in self.templates
            if t.startswith(op.path_template.rstrip("/") + "/{")
            and t.rstrip("/").count("/") == depth + 1
        ]
        if not children:
            return 0
        data = parse_body(resp.body)
        items: List[object] = []
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            for value in data.values():
                if isinstance(value, list):
                    items.extend(value)
        if items and any(isinstance(i, dict) for i in items):
            added = 0
            for item in items:
                if not isinstance(item, dict):
                    continue
                ids = extract_ids_from_body(__import__("json").dumps(item))
                item_owner = None
                for key in ("owner", "user", "username", "owner_name", "created_by"):
                    if isinstance(item.get(key), str) and item[key] in self.pools:
                        item_owner = item[key]
                        break
                pool = self.pools.get(item_owner or owner.name)
                if pool is None:
                    continue
                for tpl in children:
                    for value in ids:
                        before = len(pool.values_by_template.get(tpl, set()))
                        pool.add(tpl, value)
                        if len(pool.values_by_template.get(tpl, set())) > before:
                            added += 1
            if added:
                return added
        # Fallback: flat ID extraction, owned by the lister.
        ids = extract_ids_from_body(resp.body)
        if not ids:
            return 0
        pooled = self.pools.get(owner.name)
        if pooled is None:
            return 0
        added = 0
        for tpl in children:
            for value in ids:
                before = len(pooled.values_by_template.get(tpl, set()))
                pooled.add(tpl, value)
                if len(pooled.values_by_template.get(tpl, set())) > before:
                    added += 1
        return added

    def _owner_for_value(self, template: str, value: str) -> Optional[str]:
        """Find the account whose pool holds this template parameter value."""
        for name, pool in self.pools.items():
            if value in pool.values_by_template.get(template, set()):
                return name
        return None

    def _owner_for_combo(self, op: Operation, combo: Dict[str, str]) -> Optional[str]:
        owners = set()
        for param, value in combo.items():
            owner = self._owner_for_value(op.path_template, value)
            if owner:
                owners.add(owner)
        if len(owners) == 1:
            return next(iter(owners))
        return None

    def _candidate_values(self, op: Operation) -> Dict[str, List[str]]:
        values: Dict[str, List[str]] = {}
        for param in op.path_params:
            vals: List[str] = []
            for pool in self.pools.values():
                vals.extend(pool.values_for(op.path_template, param))
            seen = set()
            ordered = []
            for v in vals:
                if v and v not in seen:
                    seen.add(v)
                    ordered.append(v)
            values[param] = ordered
        return values

    # ---------- verdicts ----------
    def _same_json_shape(self, owner: HttpResponse, other: HttpResponse) -> bool:
        a, b = parse_body(owner.body), parse_body(other.body)
        if isinstance(a, dict) and isinstance(b, dict):
            return set(a.keys()) == set(b.keys()) and bool(a)
        return False

    def _classify_bola(
        self, owner_resp: Optional[HttpResponse], attack_resp: HttpResponse
    ) -> Optional[str]:
        status = attack_resp.status
        if not (200 <= status < 300):
            return None
        # Require the seeding identity to actually be able to read the resource.
        # Otherwise the value came from someone else's collection (e.g. a listing
        # endpoint that returns all users' records) and a 2xx is just the real
        # owner reading their own object — not a finding.
        if owner_resp is None or not (200 <= owner_resp.status < 300):
            return None
        sim = normalized_similarity(owner_resp.body, attack_resp.body)
        if sim >= self.similarity_threshold or self._same_json_shape(owner_resp, attack_resp):
            return "high"
        if sim >= self.medium_threshold:
            return "medium"
        return None

    def _classify_bfla(
        self, admin_resp: Optional[HttpResponse], attack_resp: HttpResponse
    ) -> Optional[str]:
        status = attack_resp.status
        if not (200 <= status < 300):
            return None
        if admin_resp is not None and 200 <= admin_resp.status < 300:
            sim = normalized_similarity(admin_resp.body, attack_resp.body)
            if sim >= self.medium_threshold or self._same_json_shape(admin_resp, attack_resp):
                return "high"
            return "medium" if status == 200 else None
        return "medium"

    def _add_finding(
        self,
        kind: str,
        op: Operation,
        concrete: str,
        tested_as: str,
        owner: str,
        confidence: str,
        resp: HttpResponse,
        reason: str,
    ) -> None:
        key = (kind, op.method, concrete, tested_as)
        if key in self._seen:
            return
        self._seen.add(key)
        self.stats.findings.append(
            Finding(
                kind=kind,
                method=op.method,
                path_template=op.path_template,
                path_concrete=concrete,
                tested_as=tested_as,
                owner=owner,
                confidence=confidence,
                status=resp.status,
                url=resp.url,
                evidence=(resp.body or "")[:300],
                reason=reason,
            )
        )

    def _admin_tests(self, op: Operation, concrete: str, admins, users) -> None:
        admin_resp: Optional[HttpResponse] = None
        if admins:
            admin_resp = self._replay(op, concrete, admins[0])
            self.stats.candidates_tested += 1
        for attacker in users:
            attack = self._replay(op, concrete, attacker)
            self.stats.candidates_tested += 1
            conf = self._classify_bfla(admin_resp, attack)
            if conf:
                self._add_finding(
                    "BFLA", op, concrete, attacker.name,
                    admins[0].name if admins else "admin",
                    conf, attack,
                    f"非管理员 {attacker.name} 访问管理接口返回 {attack.status}",
                )

    # ---------- main loop ----------
    def scan_operations(self, operations: List[Operation]) -> ScanStats:
        self.stats.operations_total = len(operations)
        users = [a for a in self.accounts.values() if a.role.lower() != "admin"]
        admins = [a for a in self.accounts.values() if a.role.lower() == "admin"]
        owner = users[0] if users else (admins[0] if admins else None)

        # Pass 1: seed resource values from collection endpoints.
        for op in operations:
            if op.method == "GET" and not op.has_path_params and not is_admin_like(op) and not op.public:
                self._seed_from_collection(op, owner)

        for op in operations:
            if op.public:
                continue

            # Admin endpoints without path parameters: BFLA only.
            if not op.has_path_params:
                if is_admin_like(op) and (op.is_read_only or self.allow_unsafe_methods):
                    self._admin_tests(op, op.path_template, admins, users)
                continue

            if not op.is_read_only and not self.allow_unsafe_methods:
                self.stats.skipped_unsafe += 1
                continue

            candidates = self._candidate_values(op)
            if not candidates or any(not v for v in candidates.values()):
                self.stats.skipped_no_seed += 1
                continue

            combos = self._combos(candidates, limit=50)
            for combo in combos:
                concrete = resolve_path(op.path_template, combo)
                if not concrete:
                    self.stats.skipped_no_seed += 1
                    continue

                # Evaluate against the resource's real owner when the seed came
                # from a per-user listing; otherwise fall back to the first user.
                identified_owner = self._owner_for_combo(op, combo)
                resource_owner = (
                    self.accounts.get(identified_owner) if identified_owner else owner
                )
                if identified_owner and identified_owner != (owner.name if owner else None):
                    # Seed value belongs to another known account (e.g. reported
                    # directly in a shared listing). It is only useful to test if
                    # that account can read it and another account can also do so.
                    pass
                owner_resp: Optional[HttpResponse] = None
                if resource_owner is not None:
                    owner_resp = self._replay(op, concrete, resource_owner)
                    self.stats.candidates_tested += 1

                # BOLA: other users / anonymous replay the same resource.
                for attacker in users:
                    if resource_owner is not None and attacker.name == resource_owner.name:
                        continue
                    attack = self._replay(op, concrete, attacker)
                    self.stats.candidates_tested += 1
                    conf = self._classify_bola(owner_resp, attack)
                    if conf:
                        self._add_finding(
                            "BOLA", op, concrete, attacker.name,
                            resource_owner.name if resource_owner else "",
                            conf, attack,
                            f"账号 {attacker.name} 访问资源 {concrete} 返回 {attack.status}",
                        )

                if self.include_anonymous:
                    anon = self._replay(op, concrete, None)
                    self.stats.candidates_tested += 1
                    conf = self._classify_bola(owner_resp, anon)
                    if conf:
                        self._add_finding(
                            "BOLA", op, concrete, "anonymous",
                            resource_owner.name if resource_owner else "",
                            conf, anon,
                            f"匿名访问资源 {concrete} 返回 {anon.status}",
                        )

                if is_admin_like(op):
                    self._admin_tests(op, concrete, admins, users)
        self.stats.requests_sent = self.client.requests_sent
        return self.stats

    @staticmethod
    def _combos(candidates: Dict[str, List[str]], limit: int = 50) -> List[Dict[str, str]]:
        combos: List[Dict[str, str]] = [{}]
        for param, values in candidates.items():
            if not values:
                return []
            next_combos: List[Dict[str, str]] = []
            for base in combos:
                for v in values:
                    item = dict(base)
                    item[param] = v
                    next_combos.append(item)
                    if len(next_combos) >= limit:
                        break
                if len(next_combos) >= limit:
                    break
            combos = next_combos
            if len(combos) >= limit:
                break
        return combos
