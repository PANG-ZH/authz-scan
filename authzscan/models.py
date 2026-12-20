"""Core data models for authz-scan."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Account:
    """An authenticated (or anonymous) identity used for differential replay."""

    name: str
    headers: Dict[str, str] = field(default_factory=dict)
    role: str = "user"
    # Values observed while replaying requests as this account.
    own_resources: List[str] = field(default_factory=list)


@dataclass
class ParamSpec:
    name: str
    location: str = "path"  # path | query | header | cookie
    example: Optional[str] = None
    schema_type: Optional[str] = None


@dataclass
class Operation:
    method: str
    path_template: str
    operation_id: str = ""
    params: List[ParamSpec] = field(default_factory=list)
    required_role: Optional[str] = None
    # Names of path parameters, in order.
    path_params: List[str] = field(default_factory=list)
    # Values suggested by the spec (examples / enum).
    sample_values: Dict[str, str] = field(default_factory=dict)
    # Specs can mark intentionally public endpoints with x-public: true.
    public: bool = False

    @property
    def is_read_only(self) -> bool:
        return self.method.upper() in ("GET", "HEAD", "OPTIONS")

    @property
    def has_path_params(self) -> bool:
        return bool(self.path_params)


@dataclass
class RequestRecord:
    """A concrete request captured from traffic import or probing."""

    method: str
    path: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    status: Optional[int] = None
    response_body: Optional[str] = None


@dataclass
class Evidence:
    identity: str
    status: int
    body_excerpt: str = ""
    url: str = ""


@dataclass
class Finding:
    kind: str  # BOLA | BFLA
    method: str
    path_template: str
    path_concrete: str
    tested_as: str
    owner: str
    confidence: str  # high | medium | low
    status: int
    url: str
    evidence: str = ""
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "method": self.method,
            "path_template": self.path_template,
            "path_concrete": self.path_concrete,
            "tested_as": self.tested_as,
            "owner": self.owner,
            "confidence": self.confidence,
            "status": self.status,
            "url": self.url,
            "reason": self.reason,
            "evidence": self.evidence,
        }


@dataclass
class ScanStats:
    requests_sent: int = 0
    operations_total: int = 0
    candidates_tested: int = 0
    skipped_unsafe: int = 0
    skipped_no_seed: int = 0
    findings: List[Finding] = field(default_factory=list)
