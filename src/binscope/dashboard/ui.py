"""Self-contained 20-page Professional Light-First Cybersecurity Dashboard & Desktop UI."""

from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BinScope Security Platform</title>
<style>
:root {
  --bg: #f8fafc; --surface: #ffffff; --panel: #ffffff; --border: #cbd5e1;
  --text: #0f172a; --muted: #475569; --accent: #0369a1; --accent-soft: #e0f2fe;
  --crit: #dc2626; --high: #ea580c; --med: #ca8a04; --low: #16a34a; --info: #475569;
  --crit-bg: #fef2f2; --high-bg: #fff7ed; --med-bg: #fefce8; --low-bg: #f0fdf4; --info-bg: #f1f5f9;
}
html[data-theme="dark"] {
  --bg: #0b1120; --surface: #111827; --panel: #1e293b; --border: #334155;
  --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8; --accent-soft: rgba(56,189,248,0.14);
  --crit-bg: rgba(239,68,68,0.18); --high-bg: rgba(249,115,22,0.18); --med-bg: rgba(234,179,8,0.18);
  --low-bg: rgba(34,197,94,0.18); --info-bg: rgba(100,116,139,0.22);
}
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); font-size: 14px; line-height: 1.5; }
.layout { display: grid; grid-template-columns: 260px 1fr; min-height: 100vh; }
.sidebar { background: var(--surface); border-right: 1px solid var(--border); padding: 14px 10px; display: flex; flex-direction: column; gap: 2px; overflow-y: auto; max-height: 100vh; position: sticky; top: 0; }
.brand { font-size: 1.15rem; font-weight: 800; padding: 8px 10px 12px; color: var(--accent); border-bottom: 1px solid var(--border); margin-bottom: 6px; display: flex; justify-content: space-between; align-items: center; }
.nav-group { font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 8px 10px 3px; }
.nav-btn { width: 100%; text-align: left; background: transparent; border: none; color: var(--muted); padding: 7px 10px; border-radius: 6px; cursor: pointer; font-size: 0.85rem; font-weight: 500; }
.nav-btn:hover { background: var(--accent-soft); color: var(--text); }
.nav-btn.active { background: var(--accent-soft); border-left: 3px solid var(--accent); color: var(--accent); font-weight: 700; }
.main { padding: 22px 26px; max-width: 1320px; width: 100%; }
.topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; gap: 12px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 12px; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 16px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 14px; }
.kpi-label { font-size: 0.74rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.05em; font-weight: 600; }
.kpi-val { font-size: 1.55rem; font-weight: 800; margin-top: 2px; }
.btn { background: var(--accent); color: #ffffff; border: none; border-radius: 6px; padding: 8px 14px; font-weight: 600; cursor: pointer; font-size: 0.86rem; }
html[data-theme="dark"] .btn { color: #0f172a; }
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn-sec { background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 12px; cursor: pointer; font-size: 0.84rem; font-weight: 500; }
.btn-danger { background: var(--crit); color: #ffffff; border: none; border-radius: 6px; padding: 7px 12px; cursor: pointer; font-size: 0.84rem; font-weight: 600; }
.row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
input, select, textarea { width: 100%; padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface); color: var(--text); margin-bottom: 10px; font-family: inherit; font-size: 0.88rem; }
label { display: block; font-size: 0.82rem; font-weight: 600; color: var(--muted); margin-bottom: 4px; }
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
th, td { text-align: left; padding: 8px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; background: var(--bg); }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }
.sev-critical { background: var(--crit-bg); color: var(--crit); border: 1px solid var(--crit); }
.sev-high { background: var(--high-bg); color: var(--high); border: 1px solid var(--high); }
.sev-medium { background: var(--med-bg); color: var(--med); border: 1px solid var(--med); }
.sev-low { background: var(--low-bg); color: var(--low); border: 1px solid var(--low); }
.sev-info { background: var(--info-bg); color: var(--info); border: 1px solid var(--info); }
.dropzone { border: 2px dashed var(--border); border-radius: 8px; padding: 22px; text-align: center; background: var(--bg); margin-bottom: 12px; cursor: pointer; transition: border-color 0.15s; }
.dropzone.dragover { border-color: var(--accent); background: var(--accent-soft); }
.page { display: none; }
.page.active { display: block; }
code, pre { font-family: ui-monospace, Consolas, monospace; font-size: 0.82rem; }
pre.logbox { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; max-height: 280px; overflow: auto; white-space: pre-wrap; color: var(--text); }
.bar-row { display: flex; align-items: center; gap: 10px; margin-bottom: 7px; font-size: 0.83rem; }
.bar-track { flex: 1; height: 10px; background: var(--bg); border: 1px solid var(--border); border-radius: 999px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; }
.ai-shell { display: grid; grid-template-columns: 240px 1fr; gap: 14px; min-height: 520px; }
.ai-msgs { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: var(--bg); min-height: 360px; max-height: 470px; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; }
.msg-user { align-self: flex-end; max-width: 82%; background: var(--accent); color: #fff; padding: 9px 12px; border-radius: 10px; }
html[data-theme="dark"] .msg-user { color: #0f172a; }
.msg-ai { align-self: flex-start; max-width: 94%; background: var(--surface); border: 1px solid var(--border); padding: 12px 15px; border-radius: 10px; }
.md-body p { margin: 4px 0; }
.md-body h3, .md-body h4 { margin: 8px 0 4px; font-size: 0.92rem; color: var(--text); }
.md-body ul { margin: 4px 0 8px 18px; padding: 0; }
.md-body li { margin: 3px 0; }
.md-body code { background: var(--bg); padding: 1px 5px; border-radius: 4px; border: 1px solid var(--border); font-size: 0.8rem; }
.md-body pre { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 8px; overflow-x: auto; margin: 6px 0; }
.msg-meta { font-size: 0.72rem; color: var(--muted); margin-top: 6px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
@media (max-width: 900px) { .layout, .ai-shell, .grid-2 { grid-template-columns: 1fr; } .sidebar { position: static; max-height: none; flex-direction: row; flex-wrap: wrap; } }
</style>
</head>
<body>
<div class="layout">
  <aside class="sidebar" aria-label="Primary Navigation">
    <div class="brand"><span>BinScope</span><span id="modeTag" class="badge sev-info">Offline</span></div>
    <div class="nav-group">Scanning & Triage</div>
    <button class="nav-btn active" data-page="overview">1. Security Overview</button>
    <button class="nav-btn" data-page="binary-scan">2. Quick Scan</button>
    <button class="nav-btn" data-page="advanced-scan">3. Advanced Scan</button>
    <button class="nav-btn" data-page="dir-scan">4. Directory Scanner</button>
    <div class="nav-group">Deep Intelligence</div>
    <button class="nav-btn" data-page="structure">5. Binary Explorer</button>
    <button class="nav-btn" data-page="diff">6. Release Comparison</button>
    <button class="nav-btn" data-page="vulns">7. Vulnerability Intelligence</button>
    <button class="nav-btn" data-page="dependencies">8. Dependency Explorer</button>
    <button class="nav-btn" data-page="sbom">9. SBOM Explorer</button>
    <button class="nav-btn" data-page="signatures">10. Signature Verification</button>
    <div class="nav-group">Rules & Governance</div>
    <button class="nav-btn" data-page="yara">11. YARA Rule Manager</button>
    <button class="nav-btn" data-page="policies">12. Security Policy Manager</button>
    <button class="nav-btn" data-page="history">13. Scan History</button>
    <button class="nav-btn" data-page="reports">14. Security Reports</button>
    <div class="nav-group">AI & Platform</div>
    <button class="nav-btn" data-page="ai-assistant">15. Groq AI Assistant</button>
    <button class="nav-btn" data-page="plugins">16. Plugin Manager</button>
    <button class="nav-btn" data-page="database">17. Database Updates</button>
    <button class="nav-btn" data-page="settings">18. Application Settings</button>
    <button class="nav-btn" data-page="diagnostics">19. System Diagnostics</button>
    <button class="nav-btn" data-page="about">20. About & Docs</button>
  </aside>

  <main class="main">
    <div class="topbar">
      <div>
        <h1 id="pageTitle" style="margin:0;font-size:1.3rem;">Security Overview</h1>
        <small style="color:var(--muted)">Local-first binary & supply-chain security intelligence · Zero automatic binary uploads</small>
      </div>
      <div class="row" style="margin:0;">
        <button class="btn-sec" id="themeBtn">Switch Theme</button>
        <button class="btn-sec" id="refreshBtn">Refresh Data</button>
      </div>
    </div>

    <!-- 1. Security Overview -->
    <section id="page-overview" class="page active">
      <div class="kpi-grid" id="overviewKpis"></div>
      <div class="grid-2">
        <div class="card"><h3>Severity Distribution</h3><div id="sevChart"></div></div>
        <div class="card"><h3>Quick Actions</h3>
          <div class="row">
            <button class="btn" data-jump="binary-scan">New Quick Scan</button>
            <button class="btn-sec" data-jump="diff">Compare Releases</button>
            <button class="btn-sec" data-jump="ai-assistant">Ask AI Assistant</button>
          </div>
          <div id="overviewAiBadge" style="color:var(--muted);font-size:0.84rem;"></div>
        </div>
      </div>
      <div class="card"><h3>Recent Scans</h3><div id="recentTable"></div></div>
    </section>

    <!-- 2. Quick Scan -->
    <section id="page-binary-scan" class="page">
      <div class="card">
        <h3>Quick Binary & Package Scan</h3>
        <div class="dropzone" id="quickDropZone">
          <strong>Drag & drop an artifact here</strong> (.exe, .dll, .so, .dylib, .apk, .aab, .dex, .asar, .jar, .wasm, .tar.gz, .deb, .whl, .zip)<br>
          <small style="color:var(--muted)">Processed strictly locally in memory — never uploaded externally.</small>
        </div>
        <input type="file" id="scanFileInput">
        <div class="row">
          <input type="text" id="scanPathInput" placeholder="Local path (loopback mode): C:\\path\\to\\app.exe" style="flex:1;margin:0;">
          <button class="btn-sec" id="pickFileBtn" type="button">Browse...</button>
          <button class="btn" id="runScanBtn" type="button">Run Quick Scan</button>
        </div>
        <pre class="logbox" id="scanStatus">Ready.</pre>
      </div>
      <div class="card" id="latestScanCard" style="display:none;"><h3>Latest Scan Summary</h3><div id="latestScanBody"></div></div>
    </section>

    <!-- 3. Advanced Scan -->
    <section id="page-advanced-scan" class="page">
      <div class="card">
        <h3>Advanced Scan Configuration</h3>
        <label>Target File Upload</label>
        <input type="file" id="advFileInput">
        <label>Or Local Path</label>
        <input type="text" id="advPathInput" placeholder="Optional local file path">
        <div class="row">
          <div style="flex:1;"><label>Resource Profile</label>
            <select id="advProfile"><option value="balanced">Balanced</option><option value="low">Low Memory</option><option value="fast">Fast Parallel</option></select>
          </div>
          <div style="flex:1;"><label>Selected Action</label>
            <button class="btn" id="runAdvScanBtn" type="button" style="width:100%;">Execute Configured Scan</button>
          </div>
        </div>
        <pre class="logbox" id="advScanOut">Select a target artifact to execute analysis.</pre>
      </div>
    </section>

    <!-- 4. Directory Scanner -->
    <section id="page-dir-scan" class="page">
      <div class="card">
        <h3>Batch Directory & Release Folder Audit</h3>
        <div class="row">
          <input type="text" id="dirPathInput" placeholder="Directory path e.g. ./dist or C:\\Builds\\v1.2" style="flex:1;margin:0;">
          <button class="btn-sec" id="pickFolderBtn" type="button">Browse Folder...</button>
        </div>
        <div class="row">
          <select id="dirProfileSelect" style="width:200px;margin:0;">
            <option value="balanced">Balanced Profile</option>
            <option value="low">Low Memory Profile</option>
            <option value="fast">Fast Parallel Profile</option>
          </select>
          <button class="btn" id="runDirScanBtn" type="button">Scan Release Directory</button>
        </div>
        <pre class="logbox" id="dirScanStatus">Ready.</pre>
      </div>
    </section>

    <!-- 5. Binary Explorer -->
    <section id="page-structure" class="page">
      <div class="card">
        <h3>Binary Structure Explorer</h3>
        <label>Select Stored Artifact</label>
        <select id="structReportSelect"></select>
        <div id="structContent"></div>
      </div>
    </section>

    <!-- 6. Release Comparison -->
    <section id="page-diff" class="page">
      <div class="card">
        <h3>Release Security Regression Comparison</h3>
        <div class="grid-2">
          <div><label>Baseline Release</label><select id="diffBaseSelect"></select></div>
          <div><label>New Target Release</label><select id="diffTargetSelect"></select></div>
        </div>
        <button class="btn" id="runDiffBtn" type="button">Compare Selected Releases</button>
        <div id="diffOut" style="margin-top:14px;"></div>
      </div>
    </section>

    <!-- 7. Vulnerability Intelligence -->
    <section id="page-vulns" class="page">
      <div class="card">
        <h3>Vulnerability Intelligence Center</h3>
        <div class="row">
          <input type="text" id="vulnSearchInput" placeholder="Search CVE ID, package name, or PURL..." style="flex:1;margin:0;">
          <select id="vulnSevFilter" style="width:170px;margin:0;">
            <option value="">All Severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
          </select>
        </div>
        <div id="vulnsContent"></div>
      </div>
    </section>

    <!-- 8. Dependency Explorer -->
    <section id="page-dependencies" class="page">
      <div class="card">
        <h3>Extracted Software Components & Dependencies</h3>
        <label>Select Artifact Report</label>
        <select id="depsReportSelect"></select>
        <div id="depsContent"></div>
      </div>
    </section>

    <!-- 9. SBOM Explorer -->
    <section id="page-sbom" class="page">
      <div class="card">
        <h3>SBOM Explorer (CycloneDX v1.5 & SPDX v2.3)</h3>
        <div class="row">
          <select id="sbomReportSelect" style="flex:1;margin:0;"></select>
          <select id="sbomFmtSelect" style="width:180px;margin:0;"><option value="cyclonedx">CycloneDX 1.5</option><option value="spdx">SPDX 2.3</option></select>
          <button class="btn" id="loadSbomBtn" type="button">Preview SBOM</button>
        </div>
        <pre class="logbox" id="sbomPreview">Select a scan and click Preview SBOM.</pre>
      </div>
    </section>

    <!-- 10. Signature Verification -->
    <section id="page-signatures" class="page">
      <div class="card">
        <h3>Cryptographic Signature & Trust Status</h3>
        <div id="sigsContent"></div>
      </div>
    </section>

    <!-- 11. YARA Rule Manager -->
    <section id="page-yara" class="page">
      <div class="card">
        <h3>Offline YARA Rule Validator & Tester</h3>
        <textarea id="yaraSourceInput" rows="10">rule Example_Check : triage {
  meta:
    severity = "medium"
    confidence = "high"
    description = "Detects suspicious diagnostic endpoint marker"
  strings:
    $s1 = "diagnostic-beacon" ascii nocase
  condition:
    $s1 and filesize < 10485760
}</textarea>
        <button class="btn" id="validateYaraBtn" type="button">Validate YARA Rules</button>
        <pre class="logbox" id="yaraValidationOut"></pre>
      </div>
    </section>

    <!-- 12. Security Policy Manager -->
    <section id="page-policies" class="page">
      <div class="card">
        <h3>Release Security Policy Evaluator</h3>
        <label>Select Artifact to Test</label>
        <select id="polReportSelect"></select>
        <label>Optional Baseline (for regression check)</label>
        <select id="polBaseSelect"><option value="">(Single Artifact Check)</option></select>
        <label>Policy YAML Ruleset</label>
        <textarea id="polYamlInput" rows="7">max_risk_score: 65
block_critical_cves: true
block_severities:
  - critical
warn_unsigned: true
block_on_regression: true</textarea>
        <button class="btn" id="evalPolicyBtn" type="button">Evaluate Policy Gate</button>
        <pre class="logbox" id="policyOut"></pre>
      </div>
    </section>

    <!-- 13. Scan History -->
    <section id="page-history" class="page">
      <div class="card">
        <h3>Stored Scan History</h3>
        <div class="row">
          <input type="text" id="historySearch" placeholder="Filter by filename, format, or SHA-256..." style="flex:1;margin:0;">
          <button class="btn-sec" id="purgeRetentionBtn" type="button">Purge Expired Scans</button>
        </div>
        <div id="historyContent"></div>
      </div>
    </section>

    <!-- 14. Security Reports -->
    <section id="page-reports" class="page">
      <div class="card">
        <h3>Export Verified Reports (SARIF, HTML, Markdown, CycloneDX, SPDX, CSV, JSON)</h3>
        <div id="reportsExportList"></div>
      </div>
    </section>

    <!-- 15. Groq AI Security Assistant -->
    <section id="page-ai-assistant" class="page">
      <div class="card">
        <div class="row" style="justify-content:space-between;">
          <div>
            <strong>AI Security Assistant</strong>
            <span id="aiModeStatusPill" class="badge sev-info" style="margin-left:8px;">Offline Security Explanation Engine</span>
          </div>
          <div class="row" style="margin:0;">
            <select id="aiReportContextSelect" style="width:auto;min-width:190px;max-width:260px;margin:0;"><option value="">(No Scan Selected)</option></select>
            <select id="aiModelSelect" style="width:auto;min-width:230px;max-width:300px;margin:0;"><option value="auto">Auto (Groq Router)</option><option value="offline">Offline Security Explanation Engine</option></select>
          </div>
        </div>
        <div class="ai-shell">
          <div class="card" style="margin:0;padding:10px;">
            <button class="btn" id="newChatBtn" type="button" style="width:100%;margin-bottom:8px;">+ New Conversation</button>
            <div id="convList" style="display:flex;flex-direction:column;gap:4px;"></div>
          </div>
          <div>
            <div class="ai-msgs" id="aiMessages"></div>
            <div class="row" style="margin-top:8px;">
              <button class="btn-sec" data-prompt="Summarize all security findings, risk score, and immediate remediation steps.">Explain Findings</button>
              <button class="btn-sec" data-prompt="Analyze matched CVEs and check if any are CISA-KEV or false positives.">Analyze CVEs</button>
              <button class="btn-sec" data-prompt="Explain signature status and security mitigations (ASLR, DEP, PIE, RELRO).">Signature & Hardening</button>
              <button class="btn-sec" id="previewAiPayloadBtn" type="button">Privacy Payload Preview</button>
            </div>
            <div class="row" style="margin-top:4px;">
              <textarea id="aiQuestionInput" rows="2" placeholder="Ask about scanned binaries, findings, CVEs, or remediations (raw binaries are never uploaded)..." style="flex:1;margin:0;"></textarea>
              <button class="btn" id="sendAiBtn" type="button">Send</button>
              <button class="btn-sec" id="stopAiBtn" type="button" disabled>Stop</button>
            </div>
            <div class="row" style="margin-top:6px;">
              <button class="btn-sec" id="retryAiBtn" type="button">Retry Last</button>
              <button class="btn-sec" id="exportChatMdBtn" type="button">Export Chat (.md)</button>
              <button class="btn-danger" id="deleteConvBtn" type="button">Delete Chat</button>
            </div>
            <pre class="logbox" id="aiPreviewBox" style="display:none;margin-top:8px;"></pre>
          </div>
        </div>
      </div>
    </section>

    <!-- 16. Plugin Manager -->
    <section id="page-plugins" class="page">
      <div class="card">
        <div class="row" style="justify-content:space-between;">
          <h3>Plugin Manager & Core Modules</h3>
          <button class="btn-sec" id="reloadPluginsBtn" type="button">Refresh Plugins</button>
        </div>
        <p style="color:var(--muted);">Third-party plugins are disabled by default, SHA-256 checksum verified before execution, permission-scoped, and strictly barred from adding non-Groq AI providers. Isolation is an in-process opt-in boundary (only enable audited plugins).</p>
        <div id="userPluginsBox" style="margin-bottom:14px;">Loading installed plugins...</div>
        <h4>Core Security Engines</h4>
        <table>
          <thead><tr><th>Module</th><th>Role</th><th>Execution Policy</th><th>Status</th></tr></thead>
          <tbody>
            <tr><td><code>binscope.analyzers</code></td><td>PE, ELF, Mach-O, APK/AAB/DEX, ASAR, JAR, WASM, TAR/DEB/OCI</td><td>Static buffer only (no execution)</td><td><span class="badge sev-low">Active</span></td></tr>
            <tr><td><code>binscope.verify</code></td><td>Authenticode, codesign, APK v1/v2, Sigstore, SHA256SUMS</td><td>Offline cryptographic verification</td><td><span class="badge sev-low">Active</span></td></tr>
            <tr><td><code>binscope.ai.groq</code></td><td>Groq-Only AI Router + Offline Explanation Engine</td><td>Strict Groq-Only / Explicit Opt-In</td><td><span class="badge sev-low">Active</span></td></tr>
            <tr><td><code>binscope.mcp_server</code></td><td>Read-only stdio JSON-RPC 2.0 MCP Server</td><td>Workspace-scoped static queries</td><td><span class="badge sev-low">Active</span></td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 17. Database Updates -->
    <section id="page-database" class="page">
      <div class="card">
        <h3>Offline Vulnerability Database Manager</h3>
        <pre class="logbox" id="vulndbStatusBox">Loading database provenance...</pre>
        <label>Merge Custom Offline Advisory JSON Feed</label>
        <textarea id="vulndbFeedInput" rows="5" placeholder='{"advisories":[{"cve_id":"CVE-2026-0001","ecosystem":"pypi","package":"example","affected_range":"<1.2.0","fixed_version":"1.2.0","severity":"high","summary":"Example local feed advisory"}]}'></textarea>
        <div class="row">
          <button class="btn" id="mergeFeedBtn" type="button">Merge Local JSON Feed</button>
          <button class="btn-sec" id="syncOsvKevBtn" type="button">Sync Opt-In CISA KEV</button>
          <button class="btn-danger" id="rollbackDbBtn" type="button">Rollback Previous Snapshot</button>
        </div>
      </div>
    </section>

    <!-- 18. Application Settings -->
    <section id="page-settings" class="page">
      <div class="grid-2">
        <div class="card">
          <h3>General & Scan Retention</h3>
          <label>Interface Theme</label>
          <select id="setTheme"><option value="light">Professional Light (Default)</option><option value="dark">Dark Mode</option></select>
          <label>Retention Window (Days)</label>
          <input type="number" id="setRetention" value="30" min="0" max="3650">
          <label>Default Performance Profile</label>
          <select id="setProfile"><option value="low">Low Memory</option><option value="balanced">Balanced</option><option value="fast">Fast Parallel</option></select>
          <div class="row" style="margin-top:6px;">
            <input type="checkbox" id="setAiOptIn" style="width:auto;margin:0;">
            <label for="setAiOptIn" style="margin:0;">Enable explicit opt-in sending sanitized scan metadata to Groq API</label>
          </div>
          <label style="margin-top:10px;">Preferred Groq Model</label>
          <select id="setGroqModel"><option value="auto">Auto (Task-Based Router)</option></select>
          <button class="btn" id="saveSettingsBtn" type="button">Save Preferences</button>
          <pre class="logbox" id="settingsStatus"></pre>
        </div>
        <div class="card">
          <h3>Groq API Key Management (Groq-Only Policy)</h3>
          <p style="color:var(--muted);font-size:0.83rem;">Stored in your OS Credential Manager / Keychain / Secret Service (never saved to plaintext config files). OpenAI, GPT/GPT-OSS, xAI/Grok, Gemini, Claude, and Ollama are blocked by policy.</p>
          <div id="groqKeyStatusBox" style="margin-bottom:10px;"></div>
          <label>Groq API Key (<code>gsk_...</code>)</label>
          <input type="password" id="groqKeyInput" placeholder="Enter Groq API key (leave empty if using GROQ_API_KEY env)">
          <div class="row">
            <button class="btn" id="saveGroqKeyBtn" type="button">Save Key Securely</button>
            <button class="btn-sec" id="refreshGroqModelsBtn" type="button">Test & Refresh Models</button>
            <button class="btn-danger" id="deleteGroqKeyBtn" type="button">Delete Key</button>
          </div>
          <pre class="logbox" id="groqCatalogBox">Click "Test & Refresh Models" to discover approved models on your Groq account.</pre>
        </div>
      </div>
    </section>

    <!-- 19. System Diagnostics -->
    <section id="page-diagnostics" class="page">
      <div class="card">
        <h3>Runtime System Diagnostics</h3>
        <button class="btn-sec" id="reloadDiagBtn" type="button" style="margin-bottom:10px;">Refresh Diagnostics</button>
        <pre class="logbox" id="diagnosticsBox">Loading...</pre>
      </div>
    </section>

    <!-- 20. About and Documentation -->
    <section id="page-about" class="page">
      <div class="card">
        <h3>About BinScope Security Platform</h3>
        <p><strong>BinScope</strong> is an open-source, offline-first binary security analysis, software supply-chain auditing, and release regression platform licensed under MIT.</p>
        <ul>
          <li><strong>Offline Core:</strong> Parsing, YARA rules, CVE matching, SBOM generation, and release comparison run 100% locally without uploading binary artifacts.</li>
          <li><strong>Groq-Only AI Policy:</strong> External AI explanations exclusively support eligible open-weight models on Groq (Llama, Qwen, Mistral) with automatic failover to the deterministic <em>Offline Security Explanation Engine</em>.</li>
          <li><strong>Security Transparency:</strong> High entropy and imported OS APIs represent triage evidence, not proof of malware.</li>
        </ul>
      </div>
    </section>
  </main>
</div>

<script>
let allReports = [];
let activeConvId = null;
let lastPrompt = "";
let activeAbortCtrl = null;
const el = (id) => document.getElementById(id);

function setTextSafe(node, text) { node.textContent = text == null ? "" : String(text); }
function makeEl(tag, text, cls) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = String(text);
  return n;
}
function sevBadge(sev) {
  const s = String(sev || "info").toLowerCase();
  return makeEl("span", s.toUpperCase(), "badge sev-" + (["critical","high","medium","low","info"].includes(s) ? s : "info"));
}

async function api(path, opts) {
  const options = Object.assign({ headers: {} }, opts || {});
  if (options.method === "POST" && !options.headers["Content-Type"]) {
    options.headers["Content-Type"] = "application/json";
  }
  const r = await fetch(path, options);
  const txt = await r.text();
  let data = {};
  try { data = JSON.parse(txt); } catch(_) { data = { raw: txt }; }
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function showPage(pid, title) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.page === pid));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + pid));
  if (title) setTextSafe(el("pageTitle"), title.replace(/^\\d+\\.\\s*/, ""));
}

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    showPage(btn.dataset.page, btn.textContent);
    if (btn.dataset.page === "diagnostics") loadDiagnostics();
    if (btn.dataset.page === "database") loadVulnDbStatus();
    if (btn.dataset.page === "plugins") loadPlugins();
    if (btn.dataset.page === "ai-assistant") refreshAiStatus();
  });
});
document.querySelectorAll("[data-jump]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const targetBtn = document.querySelector(`.nav-btn[data-page="${btn.dataset.jump}"]`);
    if (targetBtn) targetBtn.click();
  });
});

async function loadAll() {
  const [repsRes, setRes, aiSt] = await Promise.all([
    api("/api/reports"),
    api("/api/settings"),
    api("/api/ai/status"),
  ]);
  allReports = repsRes.reports || [];
  const theme = setRes.theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", theme);
  el("setTheme").value = theme;
  el("setRetention").value = setRes.retention_days || "30";
  el("setProfile").value = setRes.default_profile || "balanced";
  el("setAiOptIn").checked = setRes.ai_external_opt_in === "true";

  const optInReady = aiSt.external_opt_in && aiSt.credentials && aiSt.credentials.configured;
  setTextSafe(el("modeTag"), optInReady ? "Groq AI Ready" : "Offline Local");
  el("modeTag").className = "badge " + (optInReady ? "sev-low" : "sev-info");
  setTextSafe(el("overviewAiBadge"), optInReady
    ? "Groq AI connected (" + aiSt.credentials.masked_key + ") via explicit opt-in."
    : "AI operating via local Offline Security Explanation Engine (configure Groq key + opt-in in Settings to enable Groq).");

  renderOverview();
  populateSelects();
  renderHistory();
  renderReportsExport();
  renderVulns();
  renderSignatures();
  updateAiUiStatus(aiSt);
}

function renderOverview() {
  const kpi = el("overviewKpis");
  kpi.replaceChildren();
  const total = allReports.length;
  const crit = allReports.filter((r) => r.max_severity === "critical").length;
  const high = allReports.filter((r) => r.max_severity === "high").length;
  const vulns = allReports.reduce((a, r) => a + (r.vuln_count || 0), 0);
  const avgRisk = total ? Math.round(allReports.reduce((a, r) => a + (r.risk_score || 0), 0) / total) : 0;
  for (const [lbl, val] of [["Scanned Artifacts", total], ["Average Risk", avgRisk + "/100"], ["Critical/High", crit + high], ["Matched CVEs", vulns]]) {
    const c = makeEl("div", undefined, "card");
    c.appendChild(makeEl("div", lbl, "kpi-label"));
    c.appendChild(makeEl("div", String(val), "kpi-val"));
    kpi.appendChild(c);
  }

  const chart = el("sevChart");
  chart.replaceChildren();
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  allReports.forEach((r) => { const s = r.max_severity || "info"; counts[s] = (counts[s] || 0) + 1; });
  const maxC = Math.max(1, ...Object.values(counts));
  const colors = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--info)" };
  for (const s of ["critical", "high", "medium", "low", "info"]) {
    const row = makeEl("div", undefined, "bar-row");
    const lbl = makeEl("span", s.toUpperCase(), undefined);
    lbl.style.width = "82px"; lbl.style.fontWeight = "600";
    const track = makeEl("div", undefined, "bar-track");
    const fill = makeEl("div", undefined, "bar-fill");
    fill.style.width = Math.round((counts[s] / maxC) * 100) + "%";
    fill.style.background = colors[s];
    track.appendChild(fill);
    row.append(lbl, track, makeEl("span", String(counts[s])));
    chart.appendChild(row);
  }

  const rec = el("recentTable");
  rec.replaceChildren();
  if (!allReports.length) { rec.appendChild(makeEl("p", "No artifacts scanned yet. Open Quick Scan to inspect your first binary.")); return; }
  const tbl = makeEl("table");
  tbl.innerHTML = "<thead><tr><th>Target</th><th>Format</th><th>Risk</th><th>Max Severity</th><th>Signature</th></tr></thead>";
  const tb = makeEl("tbody");
  allReports.slice(0, 8).forEach((r) => {
    const tr = makeEl("tr");
    tr.append(makeEl("td", r.target_name), makeEl("td", String(r.artifact_type || "").toUpperCase()), makeEl("td", r.risk_score + "/100"));
    const st = makeEl("td"); st.appendChild(sevBadge(r.max_severity));
    tr.append(st, makeEl("td", r.signature_status));
    tb.appendChild(tr);
  });
  tbl.appendChild(tb);
  rec.appendChild(tbl);
}

function populateSelects() {
  for (const sid of ["structReportSelect", "diffBaseSelect", "diffTargetSelect", "depsReportSelect", "sbomReportSelect", "polReportSelect", "polBaseSelect", "aiReportContextSelect"]) {
    const sel = el(sid);
    const keep = sel.value;
    sel.replaceChildren();
    if (sid === "polBaseSelect" || sid === "aiReportContextSelect") {
      sel.appendChild(makeEl("option", sid === "polBaseSelect" ? "(Single Artifact Check)" : "(No Scan Selected)", ""));
    }
    allReports.forEach((r) => {
      const opt = makeEl("option", `#${r.id} ${r.target_name} (${String(r.artifact_type).toUpperCase()}, risk ${r.risk_score})`);
      opt.value = String(r.id);
      sel.appendChild(opt);
    });
    if (keep && Array.from(sel.options).some((o) => o.value === keep)) sel.value = keep;
  }
  if (allReports.length >= 2) {
    el("diffBaseSelect").value = String(allReports[1].id);
    el("diffTargetSelect").value = String(allReports[0].id);
  }
  if (allReports.length) {
    loadStructure(el("structReportSelect").value);
    loadDeps(el("depsReportSelect").value);
  }
}

async function scanUploadedFile(fileObj, statusEl) {
  setTextSafe(statusEl, "Reading & analyzing " + fileObj.name + " locally...");
  const buf = await fileObj.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
  }
  const b64 = btoa(bin);
  const res = await api("/api/scan", { method: "POST", body: JSON.stringify({ filename: fileObj.name, content_base64: b64 }) });
  setTextSafe(statusEl, `Completed: #${res.id} ${res.report.target_name} | Risk ${res.report.risk_score}/100 | Findings=${res.report.findings.length}`);
  await loadAll();
  return res;
}

const dropZone = el("quickDropZone");
["dragenter", "dragover"].forEach((ev) => dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.add("dragover"); }));
["dragleave", "drop"].forEach((ev) => dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.remove("dragover"); }));
dropZone.addEventListener("drop", async (e) => {
  const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (f) {
    try {
      const res = await scanUploadedFile(f, el("scanStatus"));
      showLatestScan(res.report);
    } catch (err) { setTextSafe(el("scanStatus"), "Error: " + err.message); }
  }
});
dropZone.addEventListener("click", () => el("scanFileInput").click());

function showLatestScan(rep) {
  el("latestScanCard").style.display = "block";
  const body = el("latestScanBody");
  body.replaceChildren();
  body.appendChild(makeEl("p", `${rep.target_name} (${String(rep.artifact_type).toUpperCase()} / ${rep.architecture}) — Risk ${rep.risk_score}/100 — SHA256 ${rep.sha256.slice(0, 16)}...`));
  const ul = makeEl("ul");
  (rep.findings || []).forEach((f) => {
    const li = makeEl("li");
    li.append(sevBadge(f.severity), makeEl("span", ` ${f.rule_id} [${f.risk_category || "finding"}]: ${f.title}`));
    ul.appendChild(li);
  });
  body.appendChild(ul);
}

el("runScanBtn").addEventListener("click", async () => {
  try {
    const file = el("scanFileInput").files[0];
    const p = el("scanPathInput").value.trim();
    let res;
    if (file) res = await scanUploadedFile(file, el("scanStatus"));
    else if (p) {
      setTextSafe(el("scanStatus"), "Scanning local path...");
      res = await api("/api/scan", { method: "POST", body: JSON.stringify({ path: p }) });
      setTextSafe(el("scanStatus"), `Completed: #${res.id} ${res.report.target_name} | Risk ${res.report.risk_score}/100`);
      await loadAll();
    } else { setTextSafe(el("scanStatus"), "Select a file or enter a local path."); return; }
    showLatestScan(res.report);
  } catch (err) { setTextSafe(el("scanStatus"), "Error: " + err.message); }
});

el("runAdvScanBtn").addEventListener("click", async () => {
  try {
    const file = el("advFileInput").files[0];
    const p = el("advPathInput").value.trim();
    if (file) await scanUploadedFile(file, el("advScanOut"));
    else if (p) {
      const res = await api("/api/scan", { method: "POST", body: JSON.stringify({ path: p }) });
      setTextSafe(el("advScanOut"), JSON.stringify({ id: res.id, type: res.report.artifact_type, risk: res.report.risk_score, findings: res.report.findings.length }, null, 2));
      await loadAll();
    } else setTextSafe(el("advScanOut"), "Provide an uploaded file or local path.");
  } catch (err) { setTextSafe(el("advScanOut"), "Error: " + err.message); }
});

el("pickFileBtn").addEventListener("click", async () => {
  try {
    const r = await api("/api/desktop/pick-file", { method: "POST", body: "{}" });
    if (r.path) el("scanPathInput").value = r.path;
  } catch (_) { el("scanFileInput").click(); }
});
el("pickFolderBtn").addEventListener("click", async () => {
  try {
    const r = await api("/api/desktop/pick-folder", { method: "POST", body: "{}" });
    if (r.path) el("dirPathInput").value = r.path;
  } catch (err) { setTextSafe(el("dirScanStatus"), err.message); }
});

el("runDirScanBtn").addEventListener("click", async () => {
  try {
    setTextSafe(el("dirScanStatus"), "Scanning directory locally...");
    const res = await api("/api/scan-dir", { method: "POST", body: JSON.stringify({ directory: el("dirPathInput").value.trim(), profile: el("dirProfileSelect").value }) });
    setTextSafe(el("dirScanStatus"), `Scanned ${res.count} artifact(s) successfully.`);
    await loadAll();
  } catch (err) { setTextSafe(el("dirScanStatus"), "Error: " + err.message); }
});

async function loadStructure(id) {
  const cont = el("structContent"); cont.replaceChildren();
  if (!id) return;
  const rec = await api("/api/reports/" + id);
  const rep = rec.report;
  cont.appendChild(makeEl("p", `SHA-256: ${rep.sha256} | SHA-512: ${(rep.sha512 || "-").slice(0, 32)}... | Entropy: ${rep.overall_entropy}`));
  const tbl = makeEl("table");
  tbl.innerHTML = "<thead><tr><th>Section</th><th>Flags</th><th>Size</th><th>Entropy</th></tr></thead>";
  const tb = makeEl("tbody");
  (rep.sections || []).forEach((s) => {
    const tr = makeEl("tr");
    tr.append(makeEl("td", s.name), makeEl("td", (s.flags || []).join(",")), makeEl("td", String(s.raw_size)), makeEl("td", String(s.entropy)));
    tb.appendChild(tr);
  });
  tbl.appendChild(tb);
  cont.appendChild(tbl);
  const impHead = makeEl("h4", `Imports (${(rep.imports || []).length}) & Exports (${(rep.exports || []).length})`);
  cont.appendChild(impHead);
  cont.appendChild(makeEl("pre", (rep.imports || []).slice(0, 30).map((i) => `${i.library}!${i.symbol}`).join("\\n"), "logbox"));
}
el("structReportSelect").addEventListener("change", (e) => loadStructure(e.target.value));

async function loadDeps(id) {
  const cont = el("depsContent"); cont.replaceChildren();
  if (!id) return;
  const rec = await api("/api/reports/" + id);
  const comps = rec.report.components || [];
  if (!comps.length) { cont.appendChild(makeEl("p", "No software package components extracted for this artifact.")); return; }
  const tbl = makeEl("table");
  tbl.innerHTML = "<thead><tr><th>Ecosystem</th><th>Name</th><th>Version</th><th>PURL</th><th>Confidence</th></tr></thead>";
  const tb = makeEl("tbody");
  comps.forEach((c) => {
    const tr = makeEl("tr");
    tr.append(makeEl("td", c.ecosystem), makeEl("td", c.name), makeEl("td", c.version || "-"), makeEl("td", c.purl || "-"), makeEl("td", String(c.confidence)));
    tb.appendChild(tr);
  });
  tbl.appendChild(tb);
  cont.appendChild(tbl);
}
el("depsReportSelect").addEventListener("change", (e) => loadDeps(e.target.value));

el("runDiffBtn").addEventListener("click", async () => {
  const out = el("diffOut"); out.replaceChildren();
  try {
    const d = await api("/api/diff", { method: "POST", body: JSON.stringify({ baseline_id: Number(el("diffBaseSelect").value), target_id: Number(el("diffTargetSelect").value) }) });
    out.appendChild(makeEl("h4", `${d.baseline_name} -> ${d.target_name} (Risk Delta: ${d.risk_score_delta >= 0 ? "+" : ""}${d.risk_score_delta})`));
    out.appendChild(makeEl("p", `Hardening Regressions: ${(d.hardening_regressions || []).length} | Added Findings: ${(d.added_findings || []).length} | Added CVEs: ${(d.added_vulnerabilities || []).length}`));
    const pre = makeEl("pre", JSON.stringify({ hardening_regressions: d.hardening_regressions, sbom_diff: d.sbom_diff, added_indicators: (d.added_indicators || []).slice(0, 10) }, null, 2), "logbox");
    out.appendChild(pre);
  } catch (err) { out.appendChild(makeEl("p", "Error: " + err.message)); }
});

async function renderVulns() {
  const box = el("vulnsContent"); box.replaceChildren();
  const q = el("vulnSearchInput").value.trim().toLowerCase();
  const sevF = el("vulnSevFilter").value.toLowerCase();
  const rows = [];
  for (const r of allReports.slice(0, 15)) {
    if (!r.vuln_count) continue;
    const rec = await api("/api/reports/" + r.id);
    (rec.report.vulnerabilities || []).forEach((v) => rows.push({ target: r.target_name, ...v }));
  }
  const filtered = rows.filter((v) => (!sevF || v.severity === sevF) && (!q || JSON.stringify(v).toLowerCase().includes(q)));
  if (!filtered.length) { box.appendChild(makeEl("p", "No matched vulnerabilities for the active filter.")); return; }
  const tbl = makeEl("table");
  tbl.innerHTML = "<thead><tr><th>CVE</th><th>Severity</th><th>Component</th><th>Installed</th><th>Fixed</th><th>KEV</th></tr></thead>";
  const tb = makeEl("tbody");
  filtered.forEach((v) => {
    const tr = makeEl("tr");
    const tdS = makeEl("td"); tdS.appendChild(sevBadge(v.severity));
    tr.append(makeEl("td", v.cve_id), tdS, makeEl("td", v.component), makeEl("td", v.installed_version), makeEl("td", v.fixed_version || "-"), makeEl("td", v.kev ? "YES (KEV)" : "No"));
    tb.appendChild(tr);
  });
  tbl.appendChild(tb);
  box.appendChild(tbl);
}
el("vulnSearchInput").addEventListener("input", renderVulns);
el("vulnSevFilter").addEventListener("change", renderVulns);

el("loadSbomBtn").addEventListener("click", async () => {
  const id = el("sbomReportSelect").value;
  if (!id) return;
  const txt = await fetch(`/api/reports/${id}/export?format=${el("sbomFmtSelect").value}`).then((r) => r.text());
  setTextSafe(el("sbomPreview"), txt);
});

async function renderSignatures() {
  const box = el("sigsContent"); box.replaceChildren();
  const tbl = makeEl("table");
  tbl.innerHTML = "<thead><tr><th>Target</th><th>Status</th><th>Scheme</th><th>Signer</th><th>Trust Verified</th></tr></thead>";
  const tb = makeEl("tbody");
  for (const r of allReports.slice(0, 20)) {
    const rec = await api("/api/reports/" + r.id);
    const sig = rec.report.signature || {};
    const tr = makeEl("tr");
    tr.append(makeEl("td", r.target_name), makeEl("td", sig.status || r.signature_status), makeEl("td", sig.scheme || "-"), makeEl("td", sig.signer || "-"), makeEl("td", String(Boolean(sig.trust_verified))));
    tb.appendChild(tr);
  }
  tbl.appendChild(tb);
  box.appendChild(tbl);
}

el("validateYaraBtn").addEventListener("click", async () => {
  try {
    const r = await api("/api/yara/validate", { method: "POST", body: JSON.stringify({ source: el("yaraSourceInput").value }) });
    setTextSafe(el("yaraValidationOut"), JSON.stringify(r, null, 2));
  } catch (err) { setTextSafe(el("yaraValidationOut"), "Validation Error: " + err.message); }
});

el("evalPolicyBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/policy/evaluate", {
      method: "POST",
      body: JSON.stringify({
        report_id: Number(el("polReportSelect").value),
        baseline_id: el("polBaseSelect").value ? Number(el("polBaseSelect").value) : null,
        policy_yaml: el("polYamlInput").value,
      }),
    });
    setTextSafe(el("policyOut"), JSON.stringify(res, null, 2));
  } catch (err) { setTextSafe(el("policyOut"), "Policy Error: " + err.message); }
});

function renderHistory() {
  const box = el("historyContent"); box.replaceChildren();
  const q = el("historySearch").value.trim().toLowerCase();
  const rows = allReports.filter((r) => !q || (r.target_name + r.artifact_type + r.sha256).toLowerCase().includes(q));
  const tbl = makeEl("table");
  tbl.innerHTML = "<thead><tr><th>ID</th><th>Timestamp</th><th>Target</th><th>Format</th><th>Risk</th><th>Actions</th></tr></thead>";
  const tb = makeEl("tbody");
  rows.forEach((r) => {
    const tr = makeEl("tr");
    tr.append(makeEl("td", "#" + r.id), makeEl("td", String(r.created_at).slice(0, 19)), makeEl("td", r.target_name), makeEl("td", String(r.artifact_type).toUpperCase()), makeEl("td", r.risk_score + "/100"));
    const act = makeEl("td");
    const del = makeEl("button", "Delete", "btn-danger");
    del.addEventListener("click", async () => { await api("/api/reports/" + r.id, { method: "DELETE" }); await loadAll(); });
    act.appendChild(del);
    tr.appendChild(act);
    tb.appendChild(tr);
  });
  tbl.appendChild(tb);
  box.appendChild(tbl);
}
el("historySearch").addEventListener("input", renderHistory);
el("purgeRetentionBtn").addEventListener("click", async () => { await api("/api/retention/purge", { method: "POST", body: "{}" }); await loadAll(); });

function renderReportsExport() {
  const box = el("reportsExportList"); box.replaceChildren();
  allReports.forEach((r) => {
    const row = makeEl("div", undefined, "card");
    row.appendChild(makeEl("strong", `#${r.id} ${r.target_name} `));
    const links = makeEl("div", undefined, "row"); links.style.marginTop = "8px";
    for (const fmt of ["json", "sarif", "html", "pdf", "markdown", "cyclonedx", "spdx", "csv"]) {
      const a = makeEl("a", fmt.toUpperCase(), "btn-sec");
      a.href = `/api/reports/${r.id}/export?format=${fmt}`;
      a.style.textDecoration = "none";
      links.appendChild(a);
    }
    row.appendChild(links);
    box.appendChild(row);
  });
}

// --- Groq AI Assistant UI ---
function updateAiUiStatus(st) {
  const modelSel = el("aiModelSelect");
  const setSel = el("setGroqModel");
  const eligible = st.eligible_models || [];
  const rejected = st.rejected_models || [];
  modelSel.replaceChildren();
  modelSel.appendChild(makeEl("option", "Auto (Task-Based Groq Router)", "auto"));
  eligible.forEach((m) => modelSel.appendChild(makeEl("option", `${m.id} (${(m.tiers || []).join("/")})`, m.id)));
  modelSel.appendChild(makeEl("option", "Offline Security Explanation Engine", "offline"));

  setSel.replaceChildren();
  setSel.appendChild(makeEl("option", "Auto (Task-Based Router)", "auto"));
  eligible.forEach((m) => setSel.appendChild(makeEl("option", m.id, m.id)));
  if (st.selected_model && Array.from(setSel.options).some((o) => o.value === st.selected_model)) setSel.value = st.selected_model;

  const box = el("groqKeyStatusBox");
  box.replaceChildren();
  const c = st.credentials || {};
  box.appendChild(c.configured ? sevBadge("low") : sevBadge("medium"));
  box.appendChild(makeEl("span", c.configured ? ` Key Configured (${c.masked_key}) via ${c.backend}` : " No Groq API key stored (using Offline Engine)"));

  if (eligible.length || rejected.length) {
    setTextSafe(el("groqCatalogBox"), JSON.stringify({ eligible_count: eligible.length, rejected_count: rejected.length, eligible_models: eligible.map((x) => x.id), rejected_reasons: rejected.map((x) => `${x.id}: ${x.reason}`) }, null, 2));
  }
}

async function refreshAiStatus() {
  const [st, convRes] = await Promise.all([api("/api/ai/status"), api("/api/ai/conversations")]);
  updateAiUiStatus(st);
  const pill = el("aiModeStatusPill");
  const ready = st.external_opt_in && st.credentials && st.credentials.configured;
  setTextSafe(pill, ready ? "Groq AI Ready (" + st.credentials.masked_key + ")" : "Offline Security Explanation Engine");
  pill.className = "badge " + (ready ? "sev-low" : "sev-info");

  const clist = el("convList"); clist.replaceChildren();
  const convs = convRes.conversations || [];
  convs.forEach((cv) => {
    const b = makeEl("button", cv.title, "nav-btn" + (cv.id === activeConvId ? " active" : ""));
    b.addEventListener("click", () => loadConversation(cv.id));
    clist.appendChild(b);
  });
  if (!activeConvId && convs.length && !el("aiMessages").children.length) {
    await loadConversation(convs[0].id);
  }
}

async function loadConversation(cid) {
  activeConvId = cid;
  const conv = await api("/api/ai/conversations/" + cid);
  const box = el("aiMessages"); box.replaceChildren();
  (conv.messages || []).forEach((m) => appendChatBubble(m.role, m.content, m.mode || m.model, m.evidence_ids || [], false));
  box.scrollTop = 0;
  await refreshAiStatus();
}

function appendInlineFormatted(parent, text) {
  const regex = /(`[^`]+`|\\*\\*[^*]+\\*\\*|\\*[^*]+\\*)/g;
  let last = 0;
  let m;
  while ((m = regex.exec(text)) !== null) {
    if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    const tok = m[0];
    if (tok.startsWith("`")) {
      parent.appendChild(makeEl("code", tok.slice(1, -1)));
    } else if (tok.startsWith("**")) {
      parent.appendChild(makeEl("strong", tok.slice(2, -2)));
    } else {
      parent.appendChild(makeEl("em", tok.slice(1, -1)));
    }
    last = regex.lastIndex;
  }
  if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
}

function renderMarkdownSafe(targetNode, markdownText) {
  targetNode.replaceChildren();
  targetNode.className = "md-body";
  const lines = String(markdownText || "").split(/\\r?\\n/);
  let listEl = null;
  let inCode = false;
  let codeBuf = [];
  const flushList = () => { if (listEl) { targetNode.appendChild(listEl); listEl = null; } };
  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      flushList();
      if (!inCode) { inCode = true; codeBuf = []; }
      else {
        const pre = document.createElement("pre");
        pre.appendChild(makeEl("code", codeBuf.join("\\n")));
        targetNode.appendChild(pre);
        inCode = false;
      }
      continue;
    }
    if (inCode) { codeBuf.push(line); continue; }
    const trim = line.trim();
    if (!trim) { flushList(); continue; }
    if (trim.startsWith("### ")) {
      flushList();
      const h = makeEl("h4"); appendInlineFormatted(h, trim.slice(4)); targetNode.appendChild(h);
    } else if (trim.startsWith("## ") || trim.startsWith("# ")) {
      flushList();
      const h = makeEl("h3"); appendInlineFormatted(h, trim.replace(/^#+\\s*/, "")); targetNode.appendChild(h);
    } else if (trim.startsWith("- ") || trim.startsWith("* ")) {
      if (!listEl) listEl = document.createElement("ul");
      const li = document.createElement("li");
      appendInlineFormatted(li, trim.slice(2));
      listEl.appendChild(li);
    } else {
      flushList();
      const p = document.createElement("p");
      appendInlineFormatted(p, trim);
      targetNode.appendChild(p);
    }
  }
  flushList();
  if (inCode && codeBuf.length) {
    const pre = document.createElement("pre");
    pre.appendChild(makeEl("code", codeBuf.join("\\n")));
    targetNode.appendChild(pre);
  }
}

function appendChatBubble(role, content, modeLabel, evIds, autoScroll = true) {
  const box = el("aiMessages");
  const div = makeEl("div", undefined, role === "user" ? "msg-user" : "msg-ai");
  const body = document.createElement("div");
  if (role === "user") {
    body.textContent = content;
    body.style.whiteSpace = "pre-wrap";
  } else {
    renderMarkdownSafe(body, content);
  }
  div.appendChild(body);
  if (role !== "user") {
    const meta = makeEl("div", undefined, "msg-meta");
    meta.appendChild(makeEl("span", modeLabel || "Offline"));
    if (evIds && evIds.length) meta.appendChild(makeEl("span", "Evidence: " + evIds.join(", ")));
    const cp = makeEl("button", "Copy", "btn-sec");
    cp.style.padding = "2px 7px"; cp.style.fontSize = "0.72rem";
    cp.addEventListener("click", () => navigator.clipboard && navigator.clipboard.writeText(content));
    meta.appendChild(cp);
    div.appendChild(meta);
  }
  box.appendChild(div);
  if (autoScroll) box.scrollTop = box.scrollHeight;
  return div;
}

async function sendAiQuestion(qText) {
  const q = qText.trim();
  if (!q) return;
  lastPrompt = q;
  appendChatBubble("user", q);
  el("aiQuestionInput").value = "";
  const liveBubble = appendChatBubble("assistant", "Analyzing scan evidence...", "Pending", []);
  const contentNode = liveBubble.firstChild;

  const modelVal = el("aiModelSelect").value;
  const payload = {
    question: q,
    conversation_id: activeConvId,
    report_id: el("aiReportContextSelect").value ? Number(el("aiReportContextSelect").value) : null,
    provider: modelVal === "offline" ? "offline" : "groq",
    model: modelVal === "offline" ? "auto" : modelVal,
  };

  activeAbortCtrl = new AbortController();
  el("sendAiBtn").disabled = true;
  el("stopAiBtn").disabled = false;
  try {
    const resp = await fetch("/api/ai/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: activeAbortCtrl.signal,
    });
    const res = await resp.json();
    if (!resp.ok) throw new Error(res.error || "AI request failed");
    activeConvId = res.conversation_id;
    renderMarkdownSafe(contentNode, res.answer);
    el("aiMessages").scrollTop = el("aiMessages").scrollHeight;
    setTextSafe(liveBubble.querySelector(".msg-meta span"), res.mode + (res.evidence_ids && res.evidence_ids.length ? " | Evidence: " + res.evidence_ids.join(", ") : ""));
    await refreshAiStatus();
  } catch (err) {
    setTextSafe(contentNode, "Notice: " + err.message);
  } finally {
    el("sendAiBtn").disabled = false;
    el("stopAiBtn").disabled = true;
    activeAbortCtrl = null;
  }
}

el("sendAiBtn").addEventListener("click", () => sendAiQuestion(el("aiQuestionInput").value));
el("stopAiBtn").addEventListener("click", () => activeAbortCtrl && activeAbortCtrl.abort());
el("retryAiBtn").addEventListener("click", () => lastPrompt && sendAiQuestion(lastPrompt));
document.querySelectorAll("[data-prompt]").forEach((b) => b.addEventListener("click", () => sendAiQuestion(b.dataset.prompt)));
el("newChatBtn").addEventListener("click", () => { activeConvId = null; el("aiMessages").replaceChildren(); refreshAiStatus(); });
el("deleteConvBtn").addEventListener("click", async () => {
  if (!activeConvId) return;
  await api("/api/ai/conversations/" + activeConvId, { method: "DELETE" });
  activeConvId = null;
  el("aiMessages").replaceChildren();
  await refreshAiStatus();
});
el("exportChatMdBtn").addEventListener("click", () => {
  if (activeConvId) window.open(`/api/ai/conversations/${activeConvId}/export?format=markdown`, "_blank");
});
el("previewAiPayloadBtn").addEventListener("click", async () => {
  const pre = el("aiPreviewBox");
  const q = el("aiQuestionInput").value.trim() || "Summarize findings.";
  const pv = await api("/api/ai/preview", { method: "POST", body: JSON.stringify({ question: q, report_id: el("aiReportContextSelect").value ? Number(el("aiReportContextSelect").value) : null }) });
  pre.style.display = "block";
  setTextSafe(pre, JSON.stringify(pv, null, 2));
});

// --- VulnDB, Settings & Diagnostics ---
async function loadVulnDbStatus() {
  const st = await api("/api/vulndb/status");
  setTextSafe(el("vulndbStatusBox"), JSON.stringify(st, null, 2));
}
el("mergeFeedBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/vulndb/update", { method: "POST", body: JSON.stringify({ feed_json: el("vulndbFeedInput").value }) });
    setTextSafe(el("vulndbStatusBox"), JSON.stringify(res, null, 2));
  } catch (err) { setTextSafe(el("vulndbStatusBox"), "Update Error: " + err.message); }
});
el("syncOsvKevBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/vulndb/update", { method: "POST", body: JSON.stringify({ include_kev: true }) });
    setTextSafe(el("vulndbStatusBox"), JSON.stringify(res, null, 2));
  } catch (err) { setTextSafe(el("vulndbStatusBox"), "KEV Sync Error: " + err.message); }
});
el("rollbackDbBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/vulndb/rollback", { method: "POST", body: "{}" });
    setTextSafe(el("vulndbStatusBox"), JSON.stringify(res, null, 2));
  } catch (err) { setTextSafe(el("vulndbStatusBox"), "Rollback Error: " + err.message); }
});

el("saveSettingsBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({
        theme: el("setTheme").value,
        retention_days: el("setRetention").value,
        default_profile: el("setProfile").value,
        ai_external_opt_in: el("setAiOptIn").checked ? "true" : "false",
        groq_selected_model: el("setGroqModel").value,
      }),
    });
    setTextSafe(el("settingsStatus"), "Saved: " + JSON.stringify(res));
    await loadAll();
  } catch (err) { setTextSafe(el("settingsStatus"), "Error: " + err.message); }
});

el("saveGroqKeyBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/ai/groq/key", { method: "POST", body: JSON.stringify({ action: "save", api_key: el("groqKeyInput").value }) });
    el("groqKeyInput").value = "";
    setTextSafe(el("groqCatalogBox"), "Credential saved safely: " + JSON.stringify(res, null, 2));
    await refreshAiStatus();
  } catch (err) { setTextSafe(el("groqCatalogBox"), "Key Error: " + err.message); }
});
el("deleteGroqKeyBtn").addEventListener("click", async () => {
  const res = await api("/api/ai/groq/key", { method: "POST", body: JSON.stringify({ action: "delete" }) });
  setTextSafe(el("groqCatalogBox"), "Credential removed: " + JSON.stringify(res, null, 2));
  await refreshAiStatus();
});
el("refreshGroqModelsBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/ai/groq/refresh", { method: "POST", body: "{}" });
    setTextSafe(el("groqCatalogBox"), JSON.stringify(res, null, 2));
    await refreshAiStatus();
  } catch (err) { setTextSafe(el("groqCatalogBox"), "Catalog Error: " + err.message); }
});

async function loadPlugins() {
  const box = el("userPluginsBox"); box.replaceChildren();
  const res = await api("/api/plugins");
  const list = res.plugins || [];
  if (!list.length) { box.appendChild(makeEl("p", "No third-party plugins installed in ~/.binscope/plugins/. Use `binscope plugin install <dir>` to stage a plugin in disabled quarantine.")); return; }
  const tbl = makeEl("table");
  tbl.innerHTML = "<thead><tr><th>Plugin ID</th><th>Kind</th><th>Version</th><th>SHA-256</th><th>State</th><th>Action</th></tr></thead>";
  const tb = makeEl("tbody");
  list.forEach((p) => {
    const tr = makeEl("tr");
    const actTd = makeEl("td");
    const btn = makeEl("button", p.enabled ? "Disable" : "Enable", p.enabled ? "btn-danger" : "btn-sec");
    btn.addEventListener("click", async () => {
      await api(p.enabled ? "/api/plugins/disable" : "/api/plugins/enable", { method: "POST", body: JSON.stringify({ plugin_id: p.plugin_id }) });
      await loadPlugins();
    });
    actTd.appendChild(btn);
    tr.append(makeEl("td", p.plugin_id), makeEl("td", p.kind), makeEl("td", p.version), makeEl("td", p.sha256_verified ? "Verified" : "INVALID"), makeEl("td", p.enabled ? "Enabled" : "Disabled"), actTd);
    tb.appendChild(tr);
  });
  tbl.appendChild(tb);
  box.appendChild(tbl);
}
el("reloadPluginsBtn").addEventListener("click", loadPlugins);

async function loadDiagnostics() {
  setTextSafe(el("diagnosticsBox"), JSON.stringify(await api("/api/diagnostics"), null, 2));
}
el("reloadDiagBtn").addEventListener("click", loadDiagnostics);

el("themeBtn").addEventListener("click", async () => {
  const cur = document.documentElement.getAttribute("data-theme") || "light";
  const nxt = cur === "light" ? "dark" : "light";
  await api("/api/settings", { method: "POST", body: JSON.stringify({ theme: nxt }) });
  await loadAll();
});
el("refreshBtn").addEventListener("click", loadAll);

loadAll().then(() => {
  const hashPage = (location.hash || "").replace(/^#/, "").trim();
  const qPage = new URLSearchParams(location.search).get("page");
  const target = qPage || hashPage;
  if (target) {
    const navBtn = document.querySelector(`.nav-btn[data-page="${target}"]`);
    if (navBtn) navBtn.click();
  }
});
</script>
</body>
</html>
"""
