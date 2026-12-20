"""OpenAPI 3.x / Swagger 2.0 loader and operation extraction."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import Operation, ParamSpec

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
PATH_RE = re.compile(r"\{([^{}]+)\}")


def _load_yaml_like(text: str) -> Dict[str, Any]:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover - depends on env
        raise SystemExit(
            "Spec looks like YAML but PyYAML is not installed. "
            "Install pyyaml or pass JSON."
        ) from exc
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("Spec root must be an object")
    return data


def load_spec(path: str | Path) -> Dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    return _load_yaml_like(text)


def _resolve_ref(spec: Dict[str, Any], node: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve local $ref pointers (one level of chaining)."""
    seen = set()
    while isinstance(node, dict) and "$ref" in node:
        ref = node["$ref"]
        if not ref.startswith("#/") or ref in seen:
            break
        seen.add(ref)
        target: Any = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                return node
            target = target[part]
        node = target
    return node if isinstance(node, dict) else {}


def _example_value(param: Dict[str, Any]) -> Optional[str]:
    if "example" in param:
        return str(param["example"])
    schema = param.get("schema") or {}
    if isinstance(schema, dict):
        if "example" in schema:
            return str(schema["example"])
        if "default" in schema:
            return str(schema["default"])
        enum = schema.get("enum")
        if enum:
            return str(enum[0])
    return None


def _extract_operations_v3(spec: Dict[str, Any]) -> List[Operation]:
    ops: List[Operation] = []
    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        path_item = _resolve_ref(spec, path_item)
        shared_params = [p for p in (path_item.get("parameters") or []) if isinstance(p, dict)]
        for method in HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            params: List[ParamSpec] = []
            samples: Dict[str, str] = {}
            for raw in list(shared_params) + list(op.get("parameters") or []):
                if not isinstance(raw, dict):
                    continue
                raw = _resolve_ref(spec, raw)
                name = raw.get("name")
                if not name:
                    continue
                loc = raw.get("in", "query")
                ex = _example_value(raw)
                params.append(ParamSpec(name=name, location=loc, example=ex))
                if loc == "path" and ex is not None:
                    samples[name] = ex
            path_params = PATH_RE.findall(path)
            for name in path_params:
                if name not in samples:
                    # Try to pull the sample from a declared parameter.
                    for p in params:
                        if p.name == name and p.example:
                            samples[name] = p.example
            role = op.get("x-required-role")
            ops.append(
                Operation(
                    method=method.upper(),
                    path_template=path,
                    operation_id=str(op.get("operationId", "")),
                    params=params,
                    required_role=str(role) if role else None,
                    path_params=path_params,
                    sample_values=samples,
                    public=bool(op.get("x-public", False)),
                )
            )
    return ops


def _extract_operations_v2(spec: Dict[str, Any]) -> List[Operation]:
    ops: List[Operation] = []
    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        shared_params = [p for p in (path_item.get("parameters") or []) if isinstance(p, dict)]
        for method in HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            params: List[ParamSpec] = []
            samples: Dict[str, str] = {}
            for raw in list(shared_params) + list(op.get("parameters") or []):
                if not isinstance(raw, dict):
                    continue
                name = raw.get("name")
                if not name:
                    continue
                loc = raw.get("in", "query")
                ex = _example_value(raw)
                params.append(ParamSpec(name=name, location=loc, example=ex))
                if loc == "path" and ex is not None:
                    samples[name] = ex
            path_params = PATH_RE.findall(path)
            role = op.get("x-required-role")
            ops.append(
                Operation(
                    method=method.upper(),
                    path_template=path,
                    operation_id=str(op.get("operationId", "")),
                    params=params,
                    required_role=str(role) if role else None,
                    path_params=path_params,
                    sample_values=samples,
                    public=bool(op.get("x-public", False)),
                )
            )
    return ops


def extract_operations(spec: Dict[str, Any]) -> List[Operation]:
    if str(spec.get("openapi", "")).startswith("3"):
        return _extract_operations_v3(spec)
    if "swagger" in spec:
        return _extract_operations_v2(spec)
    # Heuristic: has components -> treat as v3.
    return _extract_operations_v3(spec)


def base_path(spec: Dict[str, Any]) -> str:
    if "basePath" in spec:
        return str(spec["basePath"]).rstrip("/")
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url", ""))
        if url.startswith("/"):
            return url.rstrip("/")
    return ""


def match_path_template(path: str, templates: List[str]) -> Optional[str]:
    """Find a template that matches a concrete path, preferring exact matches."""
    path = path.split("?", 1)[0]
    for tpl in templates:
        if tpl == path:
            return tpl
    for tpl in templates:
        if not PATH_RE.search(tpl):
            continue
        parts = PATH_RE.split(tpl)
        pattern = ""
        for i, part in enumerate(parts):
            if i % 2 == 0:
                pattern += re.escape(part)
            else:
                pattern += r"[^/]+"
        if re.fullmatch(pattern, path):
            return tpl
    return None
