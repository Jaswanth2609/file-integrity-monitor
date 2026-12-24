"""
REST API and Embedded Web Dashboard Server for FIM (stdlib-only).
Enforces loopback-only bind by default, Bearer/X-API-Key header authentication,
CORS origin allowlist, rate limiting, and CSP headers.
Dashboard HTML, CSS, and JS are embedded directly as string constants (no web/ directory).
"""

import http.server
import json
import logging
import os
import re
import secrets
import stat
import threading
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from . import __version__
from .baseline import BaselineManager, ConfigManager
from .checker import IntegrityComparator
from .ledger import DatabaseManager
from .report import ReportGenerator

logger = logging.getLogger("fim.server")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_LIST_LIMIT = 1000
AUTH_FAILURE_LIMIT = 10
AUTH_FAILURE_WINDOW_SECONDS = 60.0
REPORT_CACHE_TTL_SECONDS = 10.0

_auth_failures: Dict[str, List[float]] = defaultdict(list)
_auth_lock = threading.Lock()
_report_cache: Dict[str, Tuple[float, Any]] = {}
_report_cache_lock = threading.Lock()

DASHBOARD_CSS = """
:root {
    --bg-main: #0b0f19;
    --bg-card: #151c2e;
    --bg-card-hover: #1c263d;
    --sidebar-bg: #0f1626;
    --text-primary: #f1f5f9;
    --text-muted: #8e9db3;
    --border: #243049;
    --accent: #38bdf8;
    --accent-glow: rgba(56, 189, 248, 0.15);
    --critical: #f43f5e;
    --high: #fb923c;
    --medium: #facc15;
    --low: #2dd4bf;
    --success: #34d399;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    background-color: var(--bg-main);
    color: var(--text-primary);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    display: flex;
    min-height: 100vh;
}
.app-layout { display: flex; width: 100%; }
.sidebar {
    width: 260px;
    background-color: var(--sidebar-bg);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    padding: 1.5rem 1rem;
}
.logo { display: flex; align-items: center; gap: 0.75rem; margin-bottom: 2rem; padding: 0 0.5rem; }
.logo h2 { font-size: 1.25rem; font-weight: 700; }
.logo span { color: var(--accent); font-size: 0.9rem; }
.nav-menu { display: flex; flex-direction: column; gap: 0.5rem; flex-grow: 1; }
.nav-item {
    background: transparent; border: none; color: var(--text-muted);
    padding: 0.75rem 1rem; border-radius: 6px; cursor: pointer;
    font-size: 0.95rem; font-weight: 500; text-align: left; transition: all 0.2s ease;
}
.nav-item:hover { background: var(--bg-card); color: var(--text-primary); }
.nav-item.active {
    background: var(--accent-glow); color: var(--accent);
    font-weight: 600; border: 1px solid rgba(56, 189, 248, 0.3);
}
.sidebar-footer { padding-top: 1rem; border-top: 1px solid var(--border); }
.badge-status-online { color: var(--success); font-size: 0.8rem; font-weight: 600; margin-bottom: 0.25rem; }
.main-content { flex-grow: 1; padding: 2rem; overflow-y: auto; }
.top-bar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem; }
.top-bar h1 { font-size: 1.75rem; font-weight: 700; }
.subtitle { color: var(--text-muted); font-size: 0.9rem; margin-top: 0.25rem; }
.actions { display: flex; gap: 0.75rem; }
.btn {
    padding: 0.6rem 1.2rem; border-radius: 6px; font-size: 0.9rem;
    font-weight: 600; cursor: pointer; border: none; transition: all 0.2s;
}
.btn-primary { background: #0284c7; color: white; }
.btn-primary:hover { background: #0369a1; }
.btn-secondary { background: var(--bg-card); color: var(--text-primary); border: 1px solid var(--border); }
.btn-secondary:hover { background: var(--bg-card-hover); }
.metrics-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 1.25rem; margin-bottom: 2rem;
}
.card { background-color: var(--bg-card); border: 1px solid var(--border); border-radius: 8px; padding: 1.25rem; }
.metric-header { display: flex; justify-content: space-between; color: var(--text-muted); font-size: 0.85rem; font-weight: 500; }
.metric-value { font-size: 2.25rem; font-weight: 700; margin: 0.5rem 0; }
.metric-footer { font-size: 0.75rem; color: var(--text-muted); }
.text-crit { color: var(--critical); }
.text-warn { color: var(--high); }
.text-success { color: var(--success); }
.data-card { padding: 1.5rem; }
.card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.25rem; }
.filter-group input {
    background: #0b0f19; border: 1px solid var(--border); padding: 0.5rem 1rem;
    border-radius: 6px; color: var(--text-primary); font-size: 0.9rem; outline: none; width: 250px;
}
.table-responsive { overflow-x: auto; }
.data-table { width: 100%; border-collapse: collapse; }
.data-table th, .data-table td { padding: 0.85rem 1rem; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
.data-table th {
    background-color: rgba(11, 15, 25, 0.5); color: var(--text-muted);
    font-weight: 600; text-transform: uppercase; font-size: 0.75rem;
}
.badge { padding: 0.25rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: 700; display: inline-block; }
.badge-critical { background: rgba(244, 63, 94, 0.2); color: var(--critical); border: 1px solid var(--critical); }
.badge-high { background: rgba(251, 146, 60, 0.2); color: var(--high); border: 1px solid var(--high); }
.badge-medium { background: rgba(250, 204, 21, 0.2); color: var(--medium); border: 1px solid var(--medium); }
.badge-low { background: rgba(45, 212, 191, 0.2); color: var(--low); border: 1px solid var(--low); }
.badge-info { background: rgba(56, 189, 248, 0.2); color: var(--accent); border: 1px solid var(--accent); }
.code-font { font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace; font-size: 0.85rem; }
.hidden { display: none !important; }
.sidebar-reports { margin-top: auto; padding-bottom: 1rem; }
.sidebar-section-title { font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase; margin-bottom: 0.5rem; font-weight: 600; }
.btn-report { display: block; width: 100%; text-align: center; margin-bottom: 0.4rem; font-size: 0.8rem; padding: 0.4rem; }
.btn-sm { padding: 0.25rem 0.5rem; font-size: 0.75rem; }
.text-xs { font-size: 0.75rem; }
.text-muted { color: var(--text-muted); }
"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'">
    <title>FIM - Security Dashboard</title>
    <link rel="stylesheet" href="/styles.css">
</head>
<body>
    <div class="app-layout">
        <aside class="sidebar">
            <div class="logo">
                <h2>FIM <span>v3.0</span></h2>
            </div>
            <nav class="nav-menu">
                <button class="nav-item active" id="nav-overview">Overview</button>
                <button class="nav-item" id="nav-baselines">Baselines</button>
                <button class="nav-item" id="nav-findings">Findings</button>
                <button class="nav-item" id="nav-audit">Audit Chain</button>
            </nav>
            <div class="sidebar-reports">
                <div class="sidebar-section-title">Export Reports</div>
                <button id="link-download-html" class="btn btn-secondary btn-report">Download HTML</button>
                <button id="link-download-csv" class="btn btn-secondary btn-report">Download CSV</button>
                <button id="link-download-json" class="btn btn-secondary btn-report">Download JSON</button>
            </div>
            <div class="sidebar-footer">
                <div class="badge-status-online">&#9679; SYSTEM ONLINE</div>
                <small id="last-updated">Updating...</small>
            </div>
        </aside>
        <main class="main-content">
            <header class="top-bar">
                <div>
                    <h1 id="page-title">Security Overview</h1>
                    <p class="subtitle">File Integrity Monitoring &amp; Threat Intelligence</p>
                </div>
                <div class="actions">
                    <button class="btn btn-secondary" id="btn-token">Auth Token</button>
                    <button class="btn btn-secondary" id="btn-refresh">Refresh</button>
                    <button class="btn btn-primary" id="btn-check">Run Integrity Check</button>
                </div>
            </header>
            <section class="metrics-grid">
                <div class="card metric-card">
                    <div class="metric-header"><span>Active Baselines</span></div>
                    <div class="metric-value" id="val-baselines">0</div>
                    <div class="metric-footer">HMAC-SHA256 signed</div>
                </div>
                <div class="card metric-card">
                    <div class="metric-header"><span>Critical Findings</span></div>
                    <div class="metric-value text-crit" id="val-critical">0</div>
                    <div class="metric-footer">Immediate action required</div>
                </div>
                <div class="card metric-card">
                    <div class="metric-header"><span>Modified / Added</span></div>
                    <div class="metric-value text-warn" id="val-modified">0</div>
                    <div class="metric-footer">Across monitored paths</div>
                </div>
                <div class="card metric-card">
                    <div class="metric-header"><span>Audit Chain Status</span></div>
                    <div class="metric-value text-success" id="val-chain">VERIFIED</div>
                    <div class="metric-footer">SHA-256 hash-chained</div>
                </div>
            </section>
            <section class="card data-card" id="section-findings">
                <div class="card-header">
                    <h3>Recent Integrity Findings</h3>
                    <div class="filter-group">
                        <input type="text" id="filter-search" placeholder="Search path or hash...">
                    </div>
                </div>
                <div class="table-responsive">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>Severity</th><th>Change Type</th><th>File Path</th>
                                <th>Description</th><th>MITRE ATT&amp;CK</th><th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="findings-table-body">
                            <tr><td colspan="6" class="text-muted">Enter Bearer token to load findings.</td></tr>
                        </tbody>
                    </table>
                </div>
            </section>
            <section class="card data-card hidden" id="section-baselines">
                <div class="card-header"><h3>Configured Baselines</h3></div>
                <div class="table-responsive">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>Profile Name</th><th>Files Monitored</th><th>Algorithm</th>
                                <th>Monitored Paths</th><th>Created</th>
                            </tr>
                        </thead>
                        <tbody id="baselines-table-body">
                            <tr><td colspan="5" class="text-muted">Loading baselines...</td></tr>
                        </tbody>
                    </table>
                </div>
            </section>
            <section class="card data-card hidden" id="section-audit">
                <div class="card-header"><h3>Cryptographic Audit Chain</h3></div>
                <div class="table-responsive">
                    <table class="data-table">
                        <thead>
                            <tr><th>ID</th><th>Event Type</th><th>Timestamp</th><th>Entry Hash</th></tr>
                        </thead>
                        <tbody id="audit-table-body">
                            <tr><td colspan="4" class="text-muted">Loading audit chain...</td></tr>
                        </tbody>
                    </table>
                </div>
            </section>
        </main>
    </div>
    <script src="/dashboard.js"></script>
</body>
</html>
"""

DASHBOARD_JS = """
let currentFindings = [];
let apiToken = "";

try { localStorage.removeItem("fim_api_token"); } catch (e) {}

function setApiToken(token) {
    apiToken = (token || "").trim();
    refreshData();
}

async function fetchJson(endpoint, options = {}) {
    try {
        const headers = options.headers || {};
        if (apiToken) headers["Authorization"] = `Bearer ${apiToken}`;
        options.headers = headers;
        const resp = await fetch(endpoint, options);
        if (resp.status === 401) { promptForToken(); return null; }
        if (!resp.ok) return null;
        return await resp.json();
    } catch (e) {
        return null;
    }
}

async function downloadReport(format) {
    const headers = {};
    if (apiToken) headers["Authorization"] = `Bearer ${apiToken}`;
    const resp = await fetch(`/api/reports/${format}`, { headers });
    if (resp.status === 401) { promptForToken(); return; }
    if (!resp.ok) { alert(`Failed to download report (${resp.status})`); return; }
    const blob = await resp.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.style.display = "none";
    a.href = url;
    a.download = `fim_report_default.${format}`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    document.body.removeChild(a);
}

function promptForToken() {
    const entered = prompt("Enter FIM Dashboard API Token (Bearer Token):", "");
    if (entered !== null) setApiToken(entered);
}

async function refreshData() {
    const updatedEl = document.getElementById("last-updated");
    if (updatedEl) updatedEl.innerText = "Updating...";

    const baseData = await fetchJson("/baselines");
    const baselines = baseData?.baselines || [];
    const baseValEl = document.getElementById("val-baselines");
    if (baseValEl) baseValEl.innerText = baselines.length;
    renderBaselines(baselines);

    const findingsData = await fetchJson("/findings");
    currentFindings = findingsData?.findings || [];
    renderFindings(currentFindings);

    const auditData = await fetchJson("/audit");
    if (auditData) {
        const chainEl = document.getElementById("val-chain");
        if (chainEl) {
            chainEl.innerText = auditData.chain_valid ? "VERIFIED" : "TAMPERED";
            chainEl.className = "metric-value " + (auditData.chain_valid ? "text-success" : "text-crit");
        }
        renderAudit(auditData.events || []);
    }

    const critCount = currentFindings.filter(f => f.severity === "CRITICAL").length;
    const modCount = currentFindings.filter(f => ["MODIFIED", "ADDED"].includes(f.change_type)).length;
    const critValEl = document.getElementById("val-critical");
    const modValEl = document.getElementById("val-modified");
    if (critValEl) critValEl.innerText = critCount;
    if (modValEl) modValEl.innerText = modCount;
    if (updatedEl) updatedEl.innerText = `Updated: ${new Date().toLocaleTimeString()}`;
}

function renderFindings(findings) {
    const tbody = document.getElementById("findings-table-body");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!findings || findings.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "text-muted";
        td.textContent = "No integrity violations detected.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    findings.forEach(f => {
        const tr = document.createElement("tr");
        const tdSev = document.createElement("td");
        const spanSev = document.createElement("span");
        spanSev.className = `badge badge-${(f.severity || "info").toLowerCase()}`;
        spanSev.textContent = f.severity || "INFO";
        tdSev.appendChild(spanSev);
        tr.appendChild(tdSev);

        const tdType = document.createElement("td");
        const strongType = document.createElement("strong");
        strongType.textContent = f.change_type || "";
        tdType.appendChild(strongType);
        tr.appendChild(tdType);

        const tdPath = document.createElement("td");
        tdPath.className = "code-font";
        const pathStr = String(f.path || "");
        tdPath.setAttribute("title", pathStr);
        tdPath.textContent = pathStr.length > 40 ? "..." + pathStr.slice(-37) : pathStr;
        tr.appendChild(tdPath);

        const tdDesc = document.createElement("td");
        tdDesc.textContent = String(f.description || "");
        tr.appendChild(tdDesc);

        const tdAttack = document.createElement("td");
        const codeAttack = document.createElement("code");
        codeAttack.textContent = f.attack_id || "-";
        tdAttack.appendChild(codeAttack);
        tr.appendChild(tdAttack);

        const tdActions = document.createElement("td");
        const btn = document.createElement("button");
        btn.className = "btn btn-secondary btn-sm";
        btn.textContent = "Accept";
        btn.addEventListener("click", () => acceptFinding(f.id));
        tdActions.appendChild(btn);
        tr.appendChild(tdActions);

        tbody.appendChild(tr);
    });
}

function renderBaselines(baselines) {
    const tbody = document.getElementById("baselines-table-body");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!baselines || baselines.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "text-muted";
        td.textContent = "No baselines registered.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    baselines.forEach(b => {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        const strongName = document.createElement("strong");
        strongName.textContent = b.name || "";
        tdName.appendChild(strongName);
        tr.appendChild(tdName);

        const tdCount = document.createElement("td");
        tdCount.textContent = b.file_count || 0;
        tr.appendChild(tdCount);

        const tdAlgo = document.createElement("td");
        const codeAlgo = document.createElement("code");
        codeAlgo.textContent = b.algo || "sha256";
        tdAlgo.appendChild(codeAlgo);
        tr.appendChild(tdAlgo);

        const tdPaths = document.createElement("td");
        tdPaths.className = "code-font";
        tdPaths.textContent = (b.root_paths || []).join(", ");
        tr.appendChild(tdPaths);

        const tdCreated = document.createElement("td");
        tdCreated.textContent = b.created_at ? new Date(b.created_at * 1000).toLocaleString() : "-";
        tr.appendChild(tdCreated);

        tbody.appendChild(tr);
    });
}

function renderAudit(records) {
    const tbody = document.getElementById("audit-table-body");
    if (!tbody) return;
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    if (!records || records.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.className = "text-muted";
        td.textContent = "Audit log empty.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    records.forEach(r => {
        const tr = document.createElement("tr");
        const tdId = document.createElement("td");
        tdId.textContent = `#${r.id}`;
        tr.appendChild(tdId);

        const tdEvent = document.createElement("td");
        const strongEvent = document.createElement("strong");
        strongEvent.textContent = r.event || "";
        tdEvent.appendChild(strongEvent);
        tr.appendChild(tdEvent);

        const tdTime = document.createElement("td");
        tdTime.textContent = r.timestamp ? new Date(r.timestamp * 1000).toLocaleString() : "-";
        tr.appendChild(tdTime);

        const tdHash = document.createElement("td");
        const codeHash = document.createElement("code");
        codeHash.className = "code-font text-xs";
        codeHash.textContent = r.entry_hash ? r.entry_hash.slice(0, 24) + "..." : "-";
        tdHash.appendChild(codeHash);
        tr.appendChild(tdHash);

        tbody.appendChild(tr);
    });
}

function filterFindings() {
    const term = (document.getElementById("filter-search")?.value || "").toLowerCase();
    renderFindings(currentFindings.filter(f =>
        (f.path || "").toLowerCase().includes(term) ||
        (f.description || "").toLowerCase().includes(term) ||
        (f.attack_id || "").toLowerCase().includes(term)
    ));
}

async function triggerCheck() {
    const btn = document.getElementById("btn-check");
    if (btn) { btn.disabled = true; btn.innerText = "Checking..."; }
    await fetchJson("/checks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({})
    });
    await refreshData();
    if (btn) { btn.disabled = false; btn.innerText = "Run Integrity Check"; }
}

async function acceptFinding(id) {
    if (!confirm("Accept and acknowledge this finding?")) return;
    await fetchJson(`/findings/${id}/accept`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({})
    });
    await refreshData();
}

function switchTab(tab) {
    document.querySelectorAll(".nav-item").forEach(el => el.classList.remove("active"));
    document.getElementById(`nav-${tab}`)?.classList.add("active");
    document.querySelectorAll(".data-card").forEach(el => el.classList.add("hidden"));
    document.getElementById(`section-${tab === "overview" ? "findings" : tab}`)?.classList.remove("hidden");
    const titles = {
        overview: "Security Overview",
        baselines: "Baseline Profiles",
        findings: "Integrity Findings",
        audit: "Cryptographic Audit Ledger"
    };
    const titleEl = document.getElementById("page-title");
    if (titleEl) titleEl.innerText = titles[tab] || "Security Overview";
}

document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("nav-overview")?.addEventListener("click", () => switchTab("overview"));
    document.getElementById("nav-baselines")?.addEventListener("click", () => switchTab("baselines"));
    document.getElementById("nav-findings")?.addEventListener("click", () => switchTab("findings"));
    document.getElementById("nav-audit")?.addEventListener("click", () => switchTab("audit"));
    document.getElementById("link-download-html")?.addEventListener("click", () => downloadReport("html"));
    document.getElementById("link-download-csv")?.addEventListener("click", () => downloadReport("csv"));
    document.getElementById("link-download-json")?.addEventListener("click", () => downloadReport("json"));
    document.getElementById("btn-token")?.addEventListener("click", promptForToken);
    document.getElementById("btn-refresh")?.addEventListener("click", refreshData);
    document.getElementById("btn-check")?.addEventListener("click", triggerCheck);
    document.getElementById("filter-search")?.addEventListener("input", filterFindings);
    refreshData();
    setInterval(refreshData, 15000);
});
"""

_EMBEDDED_ASSETS: Dict[str, Tuple[str, bytes]] = {
    "/": ("text/html; charset=utf-8", DASHBOARD_HTML.encode("utf-8")),
    "/index.html": ("text/html; charset=utf-8", DASHBOARD_HTML.encode("utf-8")),
    "/styles.css": ("text/css; charset=utf-8", DASHBOARD_CSS.encode("utf-8")),
    "/dashboard.js": ("application/javascript; charset=utf-8", DASHBOARD_JS.encode("utf-8")),
}


def _is_auth_rate_limited(ip: str) -> bool:
    now = time.time()
    with _auth_lock:
        recent = [t for t in _auth_failures.get(ip, []) if now - t < AUTH_FAILURE_WINDOW_SECONDS]
        _auth_failures[ip] = recent
        return len(recent) >= AUTH_FAILURE_LIMIT


def _record_auth_failure(ip: str) -> None:
    now = time.time()
    with _auth_lock:
        recent = [t for t in _auth_failures.get(ip, []) if now - t < AUTH_FAILURE_WINDOW_SECONDS]
        recent.append(now)
        _auth_failures[ip] = recent


class BoundedThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """Multi-threaded HTTP server with a semaphore cap on concurrent connections."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: Tuple[str, int], RequestHandlerClass: Any, max_connections: int = 64):
        self._conn_semaphore = threading.BoundedSemaphore(max_connections)
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"error": "Server busy. Try again later."}'
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        t = threading.Thread(target=self.process_request_thread, args=(request, client_address))
        t.daemon = self.daemon_threads
        t.start()


class FIMHttpHandler(http.server.BaseHTTPRequestHandler):
    """Stdlib HTTP handler serving the embedded dashboard and Bearer-auth REST API."""

    timeout = 15
    config: ConfigManager
    db: DatabaseManager
    baseline_mgr: BaselineManager
    comparator: IntegrityComparator
    api_token: str
    MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024

    def _get_cors_origin(self) -> str:
        origin = self.headers.get("Origin", "")
        if not origin:
            return ""
        allowed = self.config.get(
            "api.allowed_origins",
            [
                "http://localhost:8000",
                "http://127.0.0.1:8000",
                "http://localhost",
                "http://127.0.0.1",
            ],
        )
        if origin in allowed or "*" in allowed:
            return origin
        return ""

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send_json(self, status: int, data: Any, include_cors: bool = True) -> None:
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self._send_security_headers()
        if include_cors:
            origin = self._get_cors_origin()
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key"
                )
        self.end_headers()
        self.wfile.write(payload)

    def _send_file_download(self, filename: str, content_type: str, content: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(content)))
        self._send_security_headers()
        origin = self._get_cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(content)

    def _check_auth(self) -> bool:
        if not self.api_token:
            return False
        client_addr = getattr(self, "client_address", None)
        ip = client_addr[0] if client_addr else "unknown"
        if _is_auth_rate_limited(ip):
            return False

        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and secrets.compare_digest(auth[7:].strip(), self.api_token):
            return True

        api_key = self.headers.get("X-API-Key", "")
        if secrets.compare_digest(api_key.strip(), self.api_token):
            return True

        _record_auth_failure(ip)
        return False

    def do_OPTIONS(self) -> None:
        self.send_response(200)
        origin = self._get_cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key"
            )
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path in ("/health", "/api/health"):
            self._send_json(
                200,
                {"status": "HEALTHY", "version": __version__, "timestamp": time.time()},
                include_cors=False,
            )
            return

        if path in _EMBEDDED_ASSETS:
            mime, content = _EMBEDDED_ASSETS[path]
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(content)
            return

        if not self._check_auth():
            self._send_json(
                401,
                {
                    "error": "Unauthorized. Provide Authorization: Bearer <token> or X-API-Key: <token> HTTP header."
                },
            )
            return

        if path in ("/metrics", "/api/metrics"):
            baselines = self.db.list_baselines()
            metrics = [
                "# HELP fim_baselines_total Total number of configured baselines",
                "# TYPE fim_baselines_total gauge",
                f"fim_baselines_total {len(baselines)}",
                "# HELP fim_up Status of FIM daemon",
                "# TYPE fim_up gauge",
                "fim_up 1",
            ]
            payload = "\n".join(metrics).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(payload)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(payload)

        elif path in ("/baselines", "/api/baselines"):
            self._send_json(200, {"baselines": self.db.list_baselines()})

        elif path in ("/findings", "/api/findings"):
            raw_limit = query.get("limit", ["100"])[0]
            try:
                limit = int(raw_limit)
                if limit < 0:
                    raise ValueError("limit must be non-negative")
            except (ValueError, TypeError):
                self._send_json(400, {"error": f"Invalid 'limit' query parameter: '{raw_limit}'."})
                return
            self._send_json(200, {"findings": self.db.get_unresolved_findings(limit=min(limit, MAX_LIST_LIMIT))})

        elif path in ("/audit", "/api/audit"):
            raw_limit = query.get("limit", ["50"])[0]
            try:
                limit = int(raw_limit)
                if limit < 0:
                    raise ValueError("limit must be non-negative")
            except (ValueError, TypeError):
                self._send_json(400, {"error": f"Invalid 'limit' query parameter: '{raw_limit}'."})
                return
            valid, msg, count = self.db.audit.verify_integrity()
            events = self.db.audit.get_events(limit=min(limit, MAX_LIST_LIMIT))
            self._send_json(
                200, {"chain_valid": valid, "message": msg, "total_events": count, "events": events}
            )

        elif path in ("/api/reports/html", "/api/reports/json", "/api/reports/csv"):
            profile = query.get("profile", ["default"])[0]
            if not SAFE_NAME_RE.match(profile):
                self._send_json(400, {"error": "Invalid profile name."})
                return
            fmt = path.rsplit("/", 1)[-1]
            try:
                now = time.time()
                with _report_cache_lock:
                    cached = _report_cache.get(profile)
                    if cached and (now - cached[0]) < REPORT_CACHE_TTL_SECONDS:
                        summary = cached[1]
                    else:
                        summary = self.comparator.check_baseline(profile_name=profile)
                        _report_cache[profile] = (now, summary)

                if fmt == "html":
                    body = ReportGenerator.export_to_html(summary).encode("utf-8")
                    ctype = "text/html"
                elif fmt == "json":
                    body = ReportGenerator.export_to_json(summary).encode("utf-8")
                    ctype = "application/json"
                else:
                    body = ReportGenerator.export_to_csv(summary).encode("utf-8")
                    ctype = "text/csv"
                self._send_file_download(f"fim_report_{profile}.{fmt}", ctype, body)
            except Exception as e:
                req_id = secrets.token_hex(4)
                logger.error(f"[{req_id}] Failed to generate {fmt.upper()} report for '{profile}': {e}")
                self._send_json(500, {"error": f"Failed to generate {fmt.upper()} report.", "request_id": req_id})
        else:
            self._send_json(404, {"error": f"Endpoint {path} not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._check_auth():
            self._send_json(
                401,
                {"error": "Unauthorized. Provide Authorization: Bearer <token> or X-API-Key: <token>."},
            )
            return

        raw_len = self.headers.get("Content-Length", "0")
        try:
            content_len = int(raw_len)
            if content_len < 0:
                raise ValueError("Negative Content-Length")
        except (ValueError, TypeError):
            self._send_json(400, {"error": f"Invalid Content-Length header: '{raw_len}'"})
            return

        if content_len > self.MAX_REQUEST_BODY_BYTES:
            self._send_json(413, {"error": "Request body too large."})
            return

        post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
        try:
            body = json.loads(post_body)
        except Exception:
            body = {}

        if path in ("/baselines", "/api/baselines"):
            name = str(body.get("name", "default"))
            if not SAFE_NAME_RE.match(name):
                self._send_json(400, {"error": "Invalid baseline name."})
                return
            paths = body.get("paths", [])
            algo = body.get("algo", "sha256")
            if not paths:
                self._send_json(400, {"error": "Must provide 'paths' array"})
                return
            manifest = self.baseline_mgr.create_baseline(name=name, paths=paths, algo=algo)
            self._send_json(201, manifest.to_dict())

        elif path in ("/checks", "/api/checks"):
            profile = str(body.get("profile", "") or "")
            if not profile:
                baselines = self.db.list_baselines()
                profile = baselines[0]["name"] if baselines else "default"
            if not SAFE_NAME_RE.match(profile):
                self._send_json(400, {"error": "Invalid profile name."})
                return
            summary = self.comparator.check_baseline(profile_name=profile)
            with _report_cache_lock:
                _report_cache[profile] = (time.time(), summary)
            self._send_json(200, summary.to_dict())

        elif path.startswith("/findings/") and path.endswith("/accept"):
            parts = path.strip("/").split("/")
            try:
                fid = int(parts[1])
            except (ValueError, IndexError):
                self._send_json(400, {"error": "Invalid finding ID."})
                return
            try:
                configured_user = (
                    self.config.get("api.reviewer_identity")
                    or os.getenv("FIM_API_REVIEWER")
                    or os.getenv("FIM_API_USER")
                    or "api-reviewer"
                )
                user = str(configured_user).strip()
                ok = self.db.accept_finding(fid, user=user)
                self._send_json(200, {"success": ok, "finding_id": fid, "accepted_by": user})
            except Exception as e:
                req_id = secrets.token_hex(4)
                logger.error(f"[{req_id}] Failed to accept finding {fid}: {e}")
                self._send_json(500, {"error": "Failed to accept finding.", "request_id": req_id})
        else:
            self._send_json(404, {"error": f"Endpoint {path} not found"})


def resolve_api_token(cfg: ConfigManager) -> str:
    """Retrieves API bearer token from config, env var, or ~/.fim/.api_token (0600)."""
    token = (
        cfg.get("api.bearer_token")
        or os.getenv("FIM_API_TOKEN")
        or os.getenv("FIM_API_BEARER_TOKEN")
    )
    if token and str(token).strip():
        return str(token).strip()

    token_file = cfg.db_path.parent / ".api_token"
    try:
        if token_file.exists():
            stored = token_file.read_text(encoding="utf-8").strip()
            if stored:
                return stored

        generated = secrets.token_hex(32)
        token_file.parent.mkdir(parents=True, exist_ok=True)
        token_file.write_text(generated, encoding="utf-8")
        if os.name != "nt":
            os.chmod(token_file, stat.S_IRUSR | stat.S_IWUSR)
        return generated
    except Exception as e:
        raise RuntimeError(
            f"Failed to read or persist API token at '{token_file}': {e}. "
            f"Set 'FIM_API_TOKEN' or 'api.bearer_token' in config."
        ) from e


def run_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    config: Optional[ConfigManager] = None,
    allow_remote: bool = False,
) -> None:
    """Starts the loopback-only FIM dashboard and Bearer-authenticated REST API."""
    cfg = config or ConfigManager()
    allowed_origins = cfg.get(
        "api.allowed_origins",
        ["http://localhost:8000", "http://127.0.0.1:8000", "http://localhost", "http://127.0.0.1"],
    )

    if host not in LOOPBACK_HOSTS and not allow_remote and not cfg.get("api.allow_remote", False):
        raise PermissionError(
            f"Refusing to bind to non-loopback interface '{host}' without '--allow-remote'."
        )
    if host not in LOOPBACK_HOSTS and "*" in allowed_origins:
        raise PermissionError("Wildcard CORS ('*') is not allowed on non-loopback interfaces.")

    db = DatabaseManager(cfg.db_path)
    api_token = resolve_api_token(cfg)
    if len(api_token) < 32:
        logger.warning("API token is shorter than 32 characters.")

    FIMHttpHandler.config = cfg
    FIMHttpHandler.db = db
    FIMHttpHandler.baseline_mgr = BaselineManager(cfg, db)
    FIMHttpHandler.comparator = IntegrityComparator(cfg, db)
    FIMHttpHandler.api_token = api_token

    token_file = cfg.db_path.parent / ".api_token"
    with BoundedThreadingHTTPServer((host, port), FIMHttpHandler, max_connections=64) as httpd:
        print("\n=======================================================")
        print(" FIM REST API & Web Dashboard Running")
        print(f" URL: http://{host}:{port}/")
        print(f" Auth Token File: {token_file}")
        print(" (Supply via 'Authorization: Bearer <token>' or 'X-API-Key: <token>')")
        print(f" Health Check: http://{host}:{port}/health")
        print("=======================================================\n")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down server...")
            httpd.shutdown()
