"""Report renderers: JSON and self-contained HTML."""
from __future__ import annotations

import json
from html import escape
from pathlib import Path
from typing import List

from .models import Finding, ScanStats


def render_json(stats: ScanStats) -> str:
    payload = {
        "summary": {
            "operations_total": stats.operations_total,
            "candidates_tested": stats.candidates_tested,
            "requests_sent": stats.requests_sent,
            "skipped_unsafe": stats.skipped_unsafe,
            "skipped_no_seed": stats.skipped_no_seed,
            "findings_total": len(stats.findings),
            "findings_by_kind": {
                "BOLA": sum(1 for f in stats.findings if f.kind == "BOLA"),
                "BFLA": sum(1 for f in stats.findings if f.kind == "BFLA"),
            },
        },
        "findings": [f.to_dict() for f in stats.findings],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_html(stats: ScanStats, title: str = "authz-scan report") -> str:
    rows: List[str] = []
    for f in stats.findings:
        badge = "high" if f.confidence == "high" else ("medium" if f.confidence == "medium" else "low")
        rows.append(
            "<tr>"
            f"<td><span class='badge {badge}'>{escape(f.confidence)}</span></td>"
            f"<td><span class='kind'>{escape(f.kind)}</span></td>"
            f"<td>{escape(f.method)}</td>"
            f"<td><code>{escape(f.path_template)}</code></td>"
            f"<td><code>{escape(f.path_concrete)}</code></td>"
            f"<td>{escape(f.tested_as)}</td>"
            f"<td>{escape(str(f.status))}</td>"
            f"<td>{escape(f.reason)}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else (
        "<tr><td colspan='8' class='empty'>未发现越权证据</td></tr>"
    )
    by_kind = {
        "BOLA": sum(1 for f in stats.findings if f.kind == "BOLA"),
        "BFLA": sum(1 for f in stats.findings if f.kind == "BFLA"),
    }
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{escape(title)}</title>
<style>
  :root {{ --ink:#1c1c1e; --muted:#6b7280; --line:#e5e7eb; --accent:#0f766e; }}
  body {{ font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; color:var(--ink);
         margin: 32px auto; max-width: 1180px; padding: 0 20px; }}
  h1 {{ font-size: 22px; margin: 0 0 4px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-bottom: 20px; }}
  .cards {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:22px; }}
  .card {{ border:1px solid var(--line); border-radius:10px; padding:12px 16px; min-width:120px; }}
  .card .n {{ font-size:22px; font-weight:600; }}
  .card .l {{ font-size:12px; color:var(--muted); }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ border-bottom:1px solid var(--line); padding:8px 6px; text-align:left; vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; white-space:nowrap; }}
  code {{ font-size:12px; word-break:break-all; }}
  .badge {{ display:inline-block; padding:1px 8px; border-radius:99px; font-size:11px; }}
  .badge.high {{ background:#dcfce7; color:#166534; }}
  .badge.medium {{ background:#fef3c7; color:#92400e; }}
  .badge.low {{ background:#e5e7eb; color:#374151; }}
  .kind {{ font-weight:600; color:var(--accent); }}
  .empty {{ color:var(--muted); text-align:center; padding:24px; }}
  footer {{ margin-top:24px; color:var(--muted); font-size:12px; }}
</style>
</head>
<body>
<h1>{escape(title)}</h1>
<div class="sub">BOLA / BFLA differential replay · 仅用于已授权测试目标与本地靶场</div>
<div class="cards">
  <div class="card"><div class="n">{len(stats.findings)}</div><div class="l">发现</div></div>
  <div class="card"><div class="n">{by_kind['BOLA']}</div><div class="l">BOLA（对象级越权）</div></div>
  <div class="card"><div class="n">{by_kind['BFLA']}</div><div class="l">BFLA（功能级越权）</div></div>
  <div class="card"><div class="n">{stats.candidates_tested}</div><div class="l">检测请求组合</div></div>
  <div class="card"><div class="n">{stats.requests_sent}</div><div class="l">实际发送请求</div></div>
</div>
<table>
<thead><tr><th>置信度</th><th>类型</th><th>方法</th><th>路径模板</th><th>实际路径</th><th>测试身份</th><th>状态码</th><th>说明</th></tr></thead>
<tbody>
{table_body}
</tbody>
</table>
<footer>authz-scan · 仅对被授权目标使用</footer>
</body>
</html>
"""


def write_report(path: str | Path, stats: ScanStats) -> None:
    p = Path(path)
    if p.suffix.lower() == ".html":
        p.write_text(render_html(stats), encoding="utf-8")
    else:
        p.write_text(render_json(stats), encoding="utf-8")
