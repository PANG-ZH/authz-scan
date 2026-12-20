"""Thin HTTP client with rate limiting and request accounting."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional

try:
    import requests  # type: ignore
except ImportError:  # pragma: no cover
    requests = None  # type: ignore


@dataclass
class HttpResponse:
    status: int
    body: str
    headers: Dict[str, str]
    url: str
    elapsed_ms: int = 0


class HttpClient:
    def __init__(
        self,
        base_url: str,
        timeout: float = 10.0,
        rate: float = 20.0,
        verify_tls: bool = False,
    ) -> None:
        if requests is None:
            raise RuntimeError("Install requests: pip install requests")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.min_interval = 1.0 / rate if rate > 0 else 0.0
        self.verify_tls = verify_tls
        self._last = 0.0
        self.requests_sent = 0
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "authz-scan/0.1 (authorized testing)"})

    def _throttle(self) -> None:
        if self.min_interval <= 0:
            return
        elapsed = time.monotonic() - self._last
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last = time.monotonic()

    def send(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> HttpResponse:
        url = path if path.startswith("http") else self.base_url + path
        self._throttle()
        started = time.monotonic()
        self.requests_sent += 1
        req_headers = dict(self.session.headers)
        if body is not None:
            req_headers.setdefault("Content-Type", "application/json")
        resp = self.session.request(
            method=method.upper(),
            url=url,
            headers=headers or {},
            data=body.encode("utf-8") if isinstance(body, str) else body,
            timeout=self.timeout,
            verify=self.verify_tls,
            allow_redirects=False,
        )
        elapsed = int((time.monotonic() - started) * 1000)
        return HttpResponse(
            status=resp.status_code,
            body=resp.text,
            headers={k: v for k, v in resp.headers.items()},
            url=resp.url,
            elapsed_ms=elapsed,
        )
