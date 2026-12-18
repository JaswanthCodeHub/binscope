"""Self-contained interactive HTML5 dashboard reporter (offline, zero-CDN, XSS-safe)."""

from __future__ import annotations

import html
import json

from binscope.models import ArtifactReport, DiffReport

_BASE_CSS = """
:root {
  --bg: #0f172a; --panel: #1e293b; --border: #334155; --text: #e2e8f0;
  --muted: #94a3b8; --accent: #38bdf8; --crit: #ef4444; --high: #f97316;
  --med: #eab308; --low: #22c55e; --info: #64748b;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.5; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 24px; }
.header { display: flex; justify-content: space-between; align-items: center;
  flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
.title h1 { margin: 0; font-size: 1.5rem; }
.sub { color: var(--muted); font-size: 0.9rem; font-family: ui-monospace, monospace; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin: 20px 0; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
.card .k { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
.card .v { font-size: 1.25rem; font-weight: 700; margin-top: 4px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
.sev-critical { background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid var(--crit); }
.sev-high { background: rgba(249,115,22,.2); color: #fdba74; border: 1px solid var(--high); }
.sev-medium { background: rgba(234,179,8,.2); color: #fde047; border: 1px solid var(--med); }
.sev-low { background: rgba(34,197,94,.2); color: #86efac; border: 1px solid var(--low); }
.sev-info { background: rgba(100,116,139,.25); color: #cbd5e1; border: 1px solid var(--info); }
.section { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 18px; }
.section h2 { margin-top: 0; font-size: 1.1rem; color: var(--accent); }
input.search { width: 100%; padding: 8px 12px; margin-bottom: 12px; border-radius: 6px;
  border: 1px solid var(--border); background: #0f172a; color: var(--text); }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
code { font-family: ui-monospace, Consolas, monospace; font-size: 0.82rem; color: #bae6fd; }
.bar-bg { background: #0f172a; height: 10px; border-radius: 5px; width: 140px; overflow: hidden; display: inline-block; }
.bar-fill { height: 100%; background: var(--accent); }
.bar-high { background: var(--high); }
"""

_FILTER_JS = """
function filterTable(inputId, tableId) {
  const q = document.getElementById(inputId).value.toLowerCase();
  const rows = document.getElementById(tableId).querySelectorAll('tbody tr');
  rows.forEach(r => {
    r.style.display = r.innerText.toLowerCase().includes(q) ? '' : 'none';
  });
}
"""


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _posture_badge(label: str, val: bool | str | None) -> str:
    if val is True:
        cls, txt = "sev-low", "ENABLED"
    elif val is False:
        cls, txt = "sev-high", "DISABLED"
    elif isinstance(val, str):
        cls = "sev-low" if val == "full" else ("sev-medium" if val == "partial" else "sev-high")
        txt = val.upper()
    else:
        cls, txt = "sev-info", "N/A"
    return f"<span class='badge {cls}'>{_esc(label)}: {_esc(txt)}</span>"


def render_scan_html(report: ArtifactReport) -> str:
    findings_rows = []
    for f in report.findings:
        sev_cls = f"sev-{_esc(f.severity)}"
        ev_html = "<br>".join(
            f"<code>{_esc(e.location)}</code> — {_esc(e.detail)}" for e in f.evidence[:4]
        )
        findings_rows.append(
            f"<tr><td><span class='badge {sev_cls}'>{_esc(f.severity.upper())}</span></td>"
            f"<td><code>{_esc(f.rule_id)}</code></td>"
            f"<td><strong>{_esc(f.title)}</strong><div class='sub'>{_esc(f.description)}</div></td>"
            f"<td>{ev_html or '-'}</td></tr>"
        )

    sec_rows = []
    for s in report.sections:
        pct = min(100, int((s.entropy / 8.0) * 100))
        bar_cls = "bar-fill bar-high" if s.entropy >= 7.25 else "bar-fill"
        sec_rows.append(
            f"<tr><td><code>{_esc(s.name)}</code></td>"
            f"<td>{s.raw_size:,} B</td>"
            f"<td><code>{','.join(s.flags) or '-'}</code></td>"
            f"<td><div class='bar-bg'><div class='{bar_cls}' style='width:{pct}%'></div></div> {s.entropy:.2f}</td></tr>"
        )

    ind_rows = []
    for i in report.indicators[:150]:
        loc = f"{i.context_file} @ {hex(i.offset)}" if i.context_file else hex(i.offset)
        ind_rows.append(
            f"<tr><td><code>{_esc(i.kind)}</code></td>"
            f"<td><code>{_esc(i.value)}</code></td>"
            f"<td><code>{_esc(loc)}</code></td></tr>"
        )

    imp_rows = []
    for imp in report.imports[:200]:
        imp_rows.append(
            f"<tr><td><code>{_esc(imp.library)}</code></td><td><code>{_esc(imp.symbol)}</code></td></tr>"
        )

    meta_rows = []
    for key, val in report.format_details.items():
        if key in {"file_paths", "js_capabilities"}:
            continue
        meta_rows.append(f"<tr><td><code>{_esc(key)}</code></td><td><code>{_esc(val)}</code></td></tr>")

    vuln_rows = []
    for v in report.vulnerabilities:
        vuln_rows.append(
            f"<tr><td><span class='badge sev-{_esc(v.severity)}'>{_esc(v.severity.upper())}</span></td>"
            f"<td><code>{_esc(v.cve_id)}</code></td>"
            f"<td><code>{_esc(v.component)}@{_esc(v.installed_version)}</code></td>"
            f"<td><code>{_esc(v.fixed_version or 'N/A')}</code></td>"
            f"<td>{_esc(v.summary)}</td></tr>"
        )

    posture_html = " ".join(
        [
            _posture_badge("ASLR", report.hardening.aslr),
            _posture_badge("DEP/NX", report.hardening.dep_nx),
            _posture_badge("PIE", report.hardening.pie),
            _posture_badge("RELRO", report.hardening.relro),
            _posture_badge("Canary", report.hardening.stack_canary),
            _posture_badge("CFG", report.hardening.cfg),
            _posture_badge("Signed", report.hardening.signed),
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BinScope Report — {_esc(report.target_name)}</title>
<style>{_BASE_CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="title">
      <h1>BinScope Artifact Audit: <code>{_esc(report.target_name)}</code></h1>
      <div class="sub">SHA-256: {_esc(report.sha256)}</div>
    </div>
    <div><span class="badge sev-{_esc(report.max_severity())}">Risk Score: {report.risk_score}/100</span></div>
  </div>

  <div class="grid">
    <div class="card"><div class="k">Format</div><div class="v">{_esc(report.artifact_type.upper())}</div></div>
    <div class="card"><div class="k">Architecture</div><div class="v">{_esc(report.architecture)}</div></div>
    <div class="card"><div class="k">File Size</div><div class="v">{report.file_size:,} B</div></div>
    <div class="card"><div class="k">Entropy</div><div class="v">{report.overall_entropy:.2f} / 8.0</div></div>
    <div class="card"><div class="k">Findings</div><div class="v">{len(report.findings)}</div></div>
  </div>

  <div class="section">
    <h2>Hardening Posture &amp; Signature Verification</h2>
    <div>{posture_html}</div>
    <p class="sub" style="margin-top:10px">Signature Status: <strong>{_esc(report.signature.status.upper())}</strong> ({_esc(report.signature.scheme)}) — {_esc(report.signature.details)}</p>
  </div>

  <div class="section">
    <h2>Vulnerabilities ({len(report.vulnerabilities)})</h2>
    <table>
      <thead><tr><th>Severity</th><th>CVE</th><th>Component</th><th>Fixed In</th><th>Summary</th></tr></thead>
      <tbody>{''.join(vuln_rows) or '<tr><td colspan="5">No matched CVEs.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Format &amp; Binary Metadata</h2>
    <table>
      <thead><tr><th>Field</th><th>Value</th></tr></thead>
      <tbody>{''.join(meta_rows) or '<tr><td colspan="2">No extra metadata.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Security &amp; Capability Findings ({len(report.findings)})</h2>
    <input id="fSearch" class="search" placeholder="Filter findings..." oninput="filterTable('fSearch','fTable')">
    <table id="fTable">
      <thead><tr><th>Severity</th><th>Rule</th><th>Description</th><th>Evidence</th></tr></thead>
      <tbody>{''.join(findings_rows) or '<tr><td colspan="4">No findings detected.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Sections & Entropy ({len(report.sections)})</h2>
    <table>
      <thead><tr><th>Name</th><th>Raw Size</th><th>Flags</th><th>Entropy</th></tr></thead>
      <tbody>{''.join(sec_rows) or '<tr><td colspan="4">No section table.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Indicators & IOCs ({len(report.indicators)})</h2>
    <input id="iSearch" class="search" placeholder="Filter URLs, IPs, commands, secrets..." oninput="filterTable('iSearch','iTable')">
    <table id="iTable">
      <thead><tr><th>Kind</th><th>Value</th><th>Location</th></tr></thead>
      <tbody>{''.join(ind_rows) or '<tr><td colspan="3">No indicators extracted.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Imports & Dependencies ({len(report.imports)})</h2>
    <input id="mSearch" class="search" placeholder="Filter imported libraries or symbols..." oninput="filterTable('mSearch','mTable')">
    <table id="mTable">
      <thead><tr><th>Library</th><th>Symbol</th></tr></thead>
      <tbody>{''.join(imp_rows) or '<tr><td colspan="2">No imports extracted.</td></tr>'}</tbody>
    </table>
  </div>
</div>
<script>{_FILTER_JS}</script>
</body>
</html>
"""


def render_diff_html(diff: DiffReport) -> str:
    reg_items = "".join(f"<li><span class='badge sev-high'>REGRESSION</span> {_esc(r)}</li>" for r in diff.hardening_regressions)
    imp_items = "".join(f"<li><span class='badge sev-low'>IMPROVED</span> {_esc(i)}</li>" for i in diff.hardening_improvements)
    new_f_rows = "".join(
        f"<tr><td><span class='badge sev-{_esc(f['severity'])}'>{_esc(f['severity'].upper())}</span></td>"
        f"<td><code>{_esc(f['rule_id'])}</code></td><td>{_esc(f['title'])}</td></tr>"
        for f in diff.added_findings
    )
    new_ind_rows = "".join(
        f"<tr><td><code>{_esc(i['kind'])}</code></td><td><code>{_esc(i['value'])}</code></td></tr>"
        for i in diff.added_indicators
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BinScope Diff — {_esc(diff.baseline_name)} vs {_esc(diff.target_name)}</title>
<style>{_BASE_CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="title">
      <h1>BinScope Release Diff: <code>{_esc(diff.baseline_name)}</code> &rarr; <code>{_esc(diff.target_name)}</code></h1>
      <div class="sub">{_esc(diff.baseline_sha256[:12])} &rarr; {_esc(diff.target_sha256[:12])}</div>
    </div>
    <div><span class="badge {'sev-high' if diff.risk_score_delta > 0 else 'sev-low'}">Risk Delta: {diff.risk_score_delta:+d}</span></div>
  </div>
  <div class="grid">
    <div class="card"><div class="k">Size Delta</div><div class="v">{diff.size_delta:+,} B</div></div>
    <div class="card"><div class="k">New Findings</div><div class="v">{len(diff.added_findings)}</div></div>
    <div class="card"><div class="k">New Imports</div><div class="v">{len(diff.added_imports)}</div></div>
    <div class="card"><div class="k">New Indicators</div><div class="v">{len(diff.added_indicators)}</div></div>
  </div>
  <div class="section">
    <h2>Hardening Changes</h2>
    <ul>{reg_items}{imp_items or ('<li>No hardening regressions detected.</li>' if not reg_items else '')}</ul>
  </div>
  <div class="section">
    <h2>New Findings ({len(diff.added_findings)})</h2>
    <table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th></tr></thead>
    <tbody>{new_f_rows or '<tr><td colspan="3">None</td></tr>'}</tbody></table>
  </div>
  <div class="section">
    <h2>New Indicators ({len(diff.added_indicators)})</h2>
    <table><thead><tr><th>Kind</th><th>Value</th></tr></thead>
    <tbody>{new_ind_rows or '<tr><td colspan="2">None</td></tr>'}</tbody></table>
  </div>
</div>
</body>
</html>
"""
