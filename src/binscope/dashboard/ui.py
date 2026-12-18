"""Self-contained 12-page Cybersecurity Dashboard SPA (light/dark themes, zero CDN, XSS-safe DOM APIs)."""

from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BinScope Security Dashboard</title>
<style>
:root {
  --bg: #0b1120; --surface: #111827; --panel: #1e293b; --border: #334155;
  --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8; --accent2: #818cf8;
  --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #22c55e; --info: #64748b;
}
html[data-theme="light"] {
  --bg: #f8fafc; --surface: #ffffff; --panel: #ffffff; --border: #cbd5e1;
  --text: #0f172a; --muted: #475569; --accent: #0284c7; --accent2: #4f46e5;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); }
.layout { display: grid; grid-template-columns: 250px 1fr; min-height: 100vh; }
.sidebar { background: var(--surface); border-right: 1px solid var(--border); padding: 18px 12px; display: flex; flex-direction: column; gap: 6px; }
.brand { font-size: 1.25rem; font-weight: 800; padding: 6px 10px 14px; color: var(--accent); border-bottom: 1px solid var(--border); margin-bottom: 8px; }
.nav-btn { width: 100%; text-align: left; background: transparent; border: none; color: var(--muted); padding: 9px 12px; border-radius: 8px; cursor: pointer; font-size: 0.9rem; font-weight: 500; }
.nav-btn:hover, .nav-btn.active { background: rgba(56,189,248,0.14); color: var(--text); }
.nav-btn.active { border-left: 3px solid var(--accent); color: var(--accent); font-weight: 700; }
.main { padding: 24px; max-width: 1280px; }
.topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; gap: 12px; flex-wrap: wrap; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 20px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
.kpi-label { font-size: 0.78rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.05em; }
.kpi-val { font-size: 1.6rem; font-weight: 800; margin-top: 4px; }
.btn { background: var(--accent); color: #0f172a; border: none; border-radius: 8px; padding: 8px 14px; font-weight: 700; cursor: pointer; }
.btn-sec { background: transparent; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 12px; cursor: pointer; }
input, select, textarea { width: 100%; padding: 9px 11px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--text); margin-bottom: 10px; font-family: inherit; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }
.sev-critical { background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid var(--crit); }
.sev-high { background: rgba(249,115,22,.2); color: #fdba74; border: 1px solid var(--high); }
.sev-medium { background: rgba(234,179,8,.2); color: #fde047; border: 1px solid var(--med); }
.sev-low { background: rgba(34,197,94,.2); color: #86efac; border: 1px solid var(--low); }
.sev-info { background: rgba(100,116,139,.25); color: #cbd5e1; border: 1px solid var(--info); }
.page { display: none; }
.page.active { display: block; }
code { font-family: ui-monospace, Consolas, monospace; font-size: 0.84rem; }
@media (max-width: 820px) { .layout { grid-template-columns: 1fr; } .sidebar { flex-direction: row; flex-wrap: wrap; } }
</style>
</head>
<body>
<div class="layout">
  <aside class="sidebar" aria-label="Dashboard Navigation">
    <div class="brand">BinScope Security</div>
    <button class="nav-btn active" data-page="overview">1. Security Overview</button>
    <button class="nav-btn" data-page="binary-scan">2. Binary Scanner</button>
    <button class="nav-btn" data-page="dir-scan">3. Directory Scanner</button>
    <button class="nav-btn" data-page="diff">4. Release Comparison</button>
    <button class="nav-btn" data-page="vulns">5. Vulnerability Center</button>
    <button class="nav-btn" data-page="structure">6. Binary Structure Explorer</button>
    <button class="nav-btn" data-page="sbom">7. SBOM Explorer</button>
    <button class="nav-btn" data-page="signatures">8. Signature Verification</button>
    <button class="nav-btn" data-page="yara">9. YARA Rule Manager</button>
    <button class="nav-btn" data-page="history">10. Scan History</button>
    <button class="nav-btn" data-page="reports">11. Security Reports</button>
    <button class="nav-btn" data-page="settings">12. Settings</button>
  </aside>

  <main class="main">
    <div class="topbar">
      <div>
        <h1 id="pageTitle" style="margin:0;font-size:1.35rem;">Security Overview</h1>
        <small style="color:var(--muted)">Local-first offline binary intelligence · Never uploads files externally</small>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <button class="btn-sec" id="themeBtn">Toggle Theme</button>
        <button class="btn-sec" id="refreshBtn">Refresh</button>
      </div>
    </div>

    <section id="page-overview" class="page active">
      <div class="kpi-grid" id="overviewKpis"></div>
      <div class="card"><h3>Severity Distribution</h3><div id="sevChart"></div></div>
      <div class="card"><h3>Recent Scans</h3><div id="recentTable"></div></div>
    </section>

    <section id="page-binary-scan" class="page">
      <div class="card">
        <h3>Scan Binary or Archive Locally</h3>
        <label>Upload File (processed 100% locally in memory)</label>
        <input type="file" id="scanFileInput">
        <label>Or Enter Local Path</label>
        <input type="text" id="scanPathInput" placeholder="C:\\path\\to\\app.exe or /path/to/app.apk">
        <button class="btn" id="runScanBtn">Run Security Scan</button>
        <pre id="scanStatus" style="color:var(--muted);white-space:pre-wrap;"></pre>
      </div>
      <div class="card" id="latestScanCard" style="display:none;"><h3>Latest Scan Summary</h3><div id="latestScanBody"></div></div>
    </section>

    <section id="page-dir-scan" class="page">
      <div class="card">
        <h3>Scan Release Directory</h3>
        <input type="text" id="dirPathInput" placeholder="Path to release directory (e.g. ./dist)">
        <select id="dirProfile">
          <option value="balanced">Balanced Profile</option>
          <option value="low">Low Resource Profile</option>
          <option value="fast">Fast Parallel Profile</option>
        </select>
        <button class="btn" id="runDirBtn">Scan Directory</button>
        <div id="dirResult" style="margin-top:12px;"></div>
      </div>
    </section>

    <section id="page-diff" class="page">
      <div class="card">
        <h3>Compare Two Stored Releases</h3>
        <label>Baseline Artifact</label><select id="diffBase"></select>
        <label>Target Artifact</label><select id="diffTarget"></select>
        <button class="btn" id="runDiffBtn">Compare Releases</button>
        <div id="diffOutput" style="margin-top:14px;"></div>
      </div>
    </section>

    <section id="page-vulns" class="page"><div class="card"><h3>Vulnerability Center (Version-Matched CVEs)</h3><div id="vulnsBody"></div></div></section>
    <section id="page-structure" class="page"><div class="card"><h3>Binary Structure Explorer</h3><select id="structSelect"></select><div id="structBody"></div></div></section>
    <section id="page-sbom" class="page"><div class="card"><h3>SBOM Explorer</h3><select id="sbomSelect"></select><div id="sbomBody"></div></div></section>
    <section id="page-signatures" class="page"><div class="card"><h3>Digital Signature Verification</h3><div id="sigBody"></div></div></section>

    <section id="page-yara" class="page">
      <div class="card">
        <h3>YARA Rule Validator</h3>
        <textarea id="yaraText" rows="8" placeholder="rule SampleRule {&#10;  strings:&#10;    $s = &quot;CreateProcessW&quot;&#10;  condition:&#10;    $s&#10;}"></textarea>
        <button class="btn" id="validateYaraBtn">Validate YARA Rules</button>
        <div id="yaraResult" style="margin-top:10px;"></div>
      </div>
    </section>

    <section id="page-history" class="page">
      <div class="card">
        <h3>Scan History</h3>
        <input id="historyFilter" placeholder="Filter by filename, SHA-256, or format...">
        <div id="historyTable"></div>
      </div>
    </section>

    <section id="page-reports" class="page"><div class="card"><h3>Export Security Reports</h3><div id="reportsTable"></div></div></section>

    <section id="page-settings" class="page">
      <div class="card">
        <h3>Local Store &amp; Privacy Settings</h3>
        <label>Retention Days</label><input type="number" id="retDays" value="30" min="1" max="3650">
        <label>Theme</label><select id="setTheme"><option value="dark">Dark</option><option value="light">Light</option></select>
        <button class="btn" id="saveSettingsBtn">Save Settings</button>
        <button class="btn-sec" id="purgeBtn">Purge Expired Reports</button>
        <p id="settingsStatus" style="color:var(--muted)"></p>
      </div>
    </section>
  </main>
</div>

<script>
const TITLES = {
  "overview":"Security Overview","binary-scan":"Binary Scanner","dir-scan":"Directory Scanner",
  "diff":"Release Comparison","vulns":"Vulnerability Center","structure":"Binary Structure Explorer",
  "sbom":"SBOM Explorer","signatures":"Signature Verification","yara":"YARA Rule Manager",
  "history":"Scan History","reports":"Security Reports","settings":"Settings"
};
let ALL_REPORTS = [];
let TOKEN = localStorage.getItem("binscope_token") || "";

function headers(extra={}) {
  const h = Object.assign({"Content-Type":"application/json"}, extra);
  if (TOKEN) h["Authorization"] = "Bearer " + TOKEN;
  return h;
}
async function api(url, opts={}) {
  opts.headers = headers(opts.headers || {});
  const res = await fetch(url, opts);
  if (!res.ok) throw new Error(await res.text());
  return await res.json();
}
function el(tag, txt, cls) {
  const node = document.createElement(tag);
  if (txt !== undefined && txt !== null) node.textContent = String(txt);
  if (cls) node.className = cls;
  return node;
}
function sevBadge(sev) {
  const s = (sev || "info").toLowerCase();
  return el("span", s.toUpperCase(), "badge sev-" + s);
}

function showPage(pid) {
  document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.remove("active"));
  document.getElementById("page-" + pid).classList.add("active");
  document.querySelector(`.nav-btn[data-page="${pid}"]`).classList.add("active");
  document.getElementById("pageTitle").textContent = TITLES[pid] || pid;
}
document.querySelectorAll(".nav-btn").forEach(b => b.onclick = () => showPage(b.dataset.page));

document.getElementById("themeBtn").onclick = () => {
  const html = document.documentElement;
  const nxt = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
  html.setAttribute("data-theme", nxt);
};

async function loadData() {
  const data = await api("/api/reports");
  ALL_REPORTS = data.reports || [];
  renderOverview();
  renderSelectors();
  renderHistory();
  renderReports();
  renderSignatures();
  renderVulns();
  const s = await api("/api/settings");
  document.getElementById("retDays").value = s.retention_days || "30";
  document.getElementById("setTheme").value = s.theme || "dark";
  document.documentElement.setAttribute("data-theme", s.theme || "dark");
}

function renderOverview() {
  const kpis = document.getElementById("overviewKpis");
  kpis.replaceChildren();
  const avgRisk = ALL_REPORTS.length ? Math.round(ALL_REPORTS.reduce((a,b)=>a+b.risk_score,0)/ALL_REPORTS.length) : 0;
  const totalVulns = ALL_REPORTS.reduce((a,b)=>a+b.vuln_count,0);
  const validSigs = ALL_REPORTS.filter(r => r.signature_status === "valid").length;
  [["Total Scans", ALL_REPORTS.length], ["Average Risk", avgRisk + "/100"], ["Matched CVEs", totalVulns], ["Valid Signatures", validSigs]].forEach(([k,v])=>{
    const c = el("div", null, "card");
    c.append(el("div", k, "kpi-label"), el("div", v, "kpi-val"));
    kpis.append(c);
  });

  const counts = {critical:0, high:0, medium:0, low:0, info:0};
  ALL_REPORTS.forEach(r => counts[r.max_severity] = (counts[r.max_severity]||0)+1);
  const chart = document.getElementById("sevChart");
  chart.replaceChildren();
  const maxC = Math.max(1, ...Object.values(counts));
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 500 110");
  svg.style.width = "100%"; svg.style.maxWidth = "520px";
  Object.entries(counts).forEach(([sev, val], idx) => {
    const y = 10 + idx * 20;
    const w = Math.round((val / maxC) * 320);
    const lbl = document.createElementNS("http://www.w3.org/2000/svg", "text");
    lbl.setAttribute("x", "0"); lbl.setAttribute("y", String(y + 12)); lbl.setAttribute("fill", "currentColor"); lbl.setAttribute("font-size", "12");
    lbl.textContent = sev.toUpperCase() + " (" + val + ")";
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", "130"); rect.setAttribute("y", String(y)); rect.setAttribute("width", String(Math.max(4, w))); rect.setAttribute("height", "14"); rect.setAttribute("rx", "4"); rect.setAttribute("fill", "#38bdf8");
    svg.append(lbl, rect);
  });
  chart.append(svg);

  const tblWrap = document.getElementById("recentTable");
  tblWrap.replaceChildren(buildHistoryTable(ALL_REPORTS.slice(0, 6), false));
}

function buildHistoryTable(rows, withDelete) {
  const tbl = el("table");
  const thead = el("thead");
  const hr = el("tr");
  ["ID", "Target", "Type", "Risk", "Max Severity", "Signature", "Actions"].forEach(h => hr.append(el("th", h)));
  thead.append(hr);
  const tbody = el("tbody");
  rows.forEach(r => {
    const tr = el("tr");
    tr.append(el("td", r.id), el("td", r.target_name), el("td", r.artifact_type.toUpperCase()), el("td", r.risk_score + "/100"));
    const sevTd = el("td"); sevTd.append(sevBadge(r.max_severity)); tr.append(sevTd);
    tr.append(el("td", r.signature_status.toUpperCase()));
    const actTd = el("td");
    const inspectBtn = el("button", "Inspect", "btn-sec");
    inspectBtn.onclick = () => inspectReport(r.id);
    actTd.append(inspectBtn);
    if (withDelete) {
      const delBtn = el("button", "Delete", "btn-sec");
      delBtn.style.marginLeft = "6px";
      delBtn.onclick = async () => { await api("/api/reports/" + r.id, {method:"DELETE"}); loadData(); };
      actTd.append(delBtn);
    }
    tr.append(actTd);
    tbody.append(tr);
  });
  tbl.append(thead, tbody);
  return tbl;
}

function renderSelectors() {
  ["diffBase", "diffTarget", "structSelect", "sbomSelect"].forEach(id => {
    const sel = document.getElementById(id);
    sel.replaceChildren();
    ALL_REPORTS.forEach(r => {
      const opt = el("option", `#${r.id} ${r.target_name} (${r.artifact_type})`);
      opt.value = r.id;
      sel.append(opt);
    });
  });
  if (ALL_REPORTS.length) {
    inspectReport(ALL_REPORTS[0].id, false);
  }
}

async function inspectReport(id, switchPage=true) {
  const data = await api("/api/reports/" + id);
  const rep = data.report;
  const sBody = document.getElementById("structBody");
  sBody.replaceChildren();
  sBody.append(el("p", `Target: ${rep.target_name} | Arch: ${rep.architecture} | SHA-256: ${rep.sha256}`));
  const tbl = el("table");
  const tr0 = el("tr"); ["Section", "Raw Size", "Flags", "Entropy"].forEach(h => tr0.append(el("th", h)));
  tbl.append(tr0);
  (rep.sections || []).forEach(s => {
    const tr = el("tr");
    tr.append(el("td", s.name), el("td", s.raw_size), el("td", (s.flags||[]).join(",")), el("td", s.entropy));
    tbl.append(tr);
  });
  sBody.append(tbl);

  const sbBody = document.getElementById("sbomBody");
  sbBody.replaceChildren();
  const ctbl = el("table");
  const ctr0 = el("tr"); ["Component", "Version", "Ecosystem", "Source"].forEach(h => ctr0.append(el("th", h)));
  ctbl.append(ctr0);
  (rep.components || []).forEach(c => {
    const tr = el("tr");
    tr.append(el("td", c.name), el("td", c.version || "-"), el("td", c.ecosystem), el("td", c.source));
    ctbl.append(tr);
  });
  sbBody.append(ctbl);
  if (switchPage) showPage("structure");
}
document.getElementById("structSelect").onchange = (e) => inspectReport(e.target.value, false);
document.getElementById("sbomSelect").onchange = (e) => inspectReport(e.target.value, false);

function renderHistory() {
  const q = document.getElementById("historyFilter").value.toLowerCase();
  const filtered = ALL_REPORTS.filter(r => r.target_name.toLowerCase().includes(q) || r.sha256.includes(q) || r.artifact_type.includes(q));
  document.getElementById("historyTable").replaceChildren(buildHistoryTable(filtered, true));
}
document.getElementById("historyFilter").oninput = renderHistory;

function renderReports() {
  const wrap = document.getElementById("reportsTable");
  const tbl = el("table");
  const hr = el("tr"); ["ID", "Target", "Exports"].forEach(h => hr.append(el("th", h))); tbl.append(hr);
  ALL_REPORTS.forEach(r => {
    const tr = el("tr");
    tr.append(el("td", r.id), el("td", r.target_name));
    const td = el("td");
    ["json", "sarif", "markdown", "html", "cyclonedx", "spdx", "csv"].forEach(fmt => {
      const a = el("a", fmt.toUpperCase(), "btn-sec");
      a.href = `/api/reports/${r.id}/export?format=${fmt}`;
      a.style.marginRight = "6px"; a.style.textDecoration = "none";
      td.append(a);
    });
    tr.append(td); tbl.append(tr);
  });
  wrap.replaceChildren(tbl);
}

function renderSignatures() {
  const wrap = document.getElementById("sigBody");
  const tbl = el("table");
  const hr = el("tr"); ["ID", "Target", "Status", "Scheme"].forEach(h => hr.append(el("th", h))); tbl.append(hr);
  ALL_REPORTS.forEach(r => {
    const tr = el("tr");
    tr.append(el("td", r.id), el("td", r.target_name), el("td", r.signature_status.toUpperCase()), el("td", r.artifact_type));
    tbl.append(tr);
  });
  wrap.replaceChildren(tbl);
}

async function renderVulns() {
  const wrap = document.getElementById("vulnsBody");
  wrap.replaceChildren(el("p", "Showing version-matched CVEs across stored scans. Click Inspect on a scan to view full evidence."));
  const flagged = ALL_REPORTS.filter(r => r.vuln_count > 0);
  if (!flagged.length) { wrap.append(el("p", "No vulnerable components recorded in stored scans.")); return; }
  wrap.append(buildHistoryTable(flagged, false));
}

document.getElementById("runScanBtn").onclick = async () => {
  const st = document.getElementById("scanStatus");
  st.textContent = "Scanning...";
  try {
    const fileInput = document.getElementById("scanFileInput");
    let res;
    if (fileInput.files.length) {
      const f = fileInput.files[0];
      const buf = await f.arrayBuffer();
      const b64 = btoa(String.fromCharCode(...new Uint8Array(buf)));
      res = await api("/api/scan", {method:"POST", body:JSON.stringify({filename:f.name, content_base64:b64})});
    } else {
      res = await api("/api/scan", {method:"POST", body:JSON.stringify({path:document.getElementById("scanPathInput").value})});
    }
    st.textContent = `Done! Saved as Scan #${res.id} (Risk ${res.report.risk_score}/100, Findings: ${res.report.findings.length})`;
    document.getElementById("latestScanCard").style.display = "block";
    document.getElementById("latestScanBody").textContent = `${res.report.target_name} (${res.report.artifact_type}) — Risk ${res.report.risk_score}/100`;
    await loadData();
  } catch (e) { st.textContent = "Error: " + e.message; }
};

document.getElementById("runDirBtn").onclick = async () => {
  const out = document.getElementById("dirResult");
  out.textContent = "Scanning directory...";
  try {
    const res = await api("/api/scan-dir", {method:"POST", body:JSON.stringify({directory:document.getElementById("dirPathInput").value, profile:document.getElementById("dirProfile").value})});
    out.textContent = `Scanned ${res.count} artifact(s).`;
    await loadData();
  } catch (e) { out.textContent = "Error: " + e.message; }
};

document.getElementById("runDiffBtn").onclick = async () => {
  const out = document.getElementById("diffOutput");
  try {
    const res = await api("/api/diff", {method:"POST", body:JSON.stringify({baseline_id:Number(document.getElementById("diffBase").value), target_id:Number(document.getElementById("diffTarget").value)})});
    out.replaceChildren(el("p", `Risk Delta: ${res.risk_score_delta} | Regressions: ${res.hardening_regressions.length} | New Findings: ${res.added_findings.length}`));
  } catch (e) { out.textContent = "Error: " + e.message; }
};

document.getElementById("validateYaraBtn").onclick = async () => {
  const out = document.getElementById("yaraResult");
  try {
    const res = await api("/api/yara/validate", {method:"POST", body:JSON.stringify({source:document.getElementById("yaraText").value})});
    out.textContent = `Valid! Parsed ${res.rule_count} rule(s) using ${res.backend}.`;
  } catch (e) { out.textContent = "Validation Error: " + e.message; }
};

document.getElementById("saveSettingsBtn").onclick = async () => {
  await api("/api/settings", {method:"POST", body:JSON.stringify({retention_days:document.getElementById("retDays").value, theme:document.getElementById("setTheme").value})});
  document.getElementById("settingsStatus").textContent = "Settings saved.";
  loadData();
};

document.getElementById("purgeBtn").onclick = async () => {
  const res = await api("/api/retention/purge", {method:"POST", body:"{}"});
  document.getElementById("settingsStatus").textContent = `Purged ${res.purged} expired report(s).`;
  loadData();
};

document.getElementById("refreshBtn").onclick = loadData;
loadData().catch(console.error);
</script>
</body>
</html>
"""
