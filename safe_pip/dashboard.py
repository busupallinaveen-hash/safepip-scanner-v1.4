"""
Local HTML dashboard for safe-pip scan history.

Starts a lightweight HTTP server on localhost, opens the browser, and
serves a single-page dashboard that reads scan history from SQLite.

Usage:
    safe-pip dashboard          # open on http://localhost:7676
    safe-pip dashboard --port 8080
    safe-pip dashboard --no-browser  # just start server, don't open browser
"""

from __future__ import annotations

import json
import logging
import os
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Optional
from urllib.parse import urlparse, parse_qs

log = logging.getLogger(__name__)

DEFAULT_PORT = 7676


# ---------------------------------------------------------------------------
# HTML template
# ---------------------------------------------------------------------------

_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>safe-pip dashboard</title>
<style>
  :root {
    --bg: #0f1117; --surface: #1a1d27; --border: #2a2d3a;
    --text: #e2e8f0; --muted: #64748b; --accent: #38bdf8;
    --low: #22c55e; --medium: #f59e0b; --high: #ef4444;
    --install: #22c55e; --warn: #f59e0b; --block: #ef4444;
    --radius: 8px; --font: 'Segoe UI', system-ui, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: var(--font);
         font-size: 14px; line-height: 1.5; }
  header { background: var(--surface); border-bottom: 1px solid var(--border);
           padding: 16px 24px; display: flex; align-items: center; gap: 16px;
           position: sticky; top: 0; z-index: 100; }
  header h1 { font-size: 18px; font-weight: 700; color: var(--accent); }
  header .subtitle { color: var(--muted); font-size: 13px; }
  header .spacer { flex: 1; }
  .refresh-btn { background: var(--border); border: none; color: var(--text);
                 padding: 6px 14px; border-radius: var(--radius); cursor: pointer;
                 font-size: 13px; transition: background .2s; }
  .refresh-btn:hover { background: var(--accent); color: #000; }

  .main { padding: 24px; max-width: 1400px; margin: 0 auto; }

  /* Stats row */
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
           gap: 16px; margin-bottom: 28px; }
  .stat-card { background: var(--surface); border: 1px solid var(--border);
               border-radius: var(--radius); padding: 16px; text-align: center; }
  .stat-card .val { font-size: 32px; font-weight: 700; line-height: 1; margin-bottom: 4px; }
  .stat-card .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase;
                    letter-spacing: .05em; }
  .val.low    { color: var(--low); }
  .val.medium { color: var(--medium); }
  .val.high   { color: var(--high); }
  .val.accent { color: var(--accent); }

  /* Chart row */
  .charts { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 28px; }
  @media (max-width: 768px) { .charts { grid-template-columns: 1fr; } }
  .chart-card { background: var(--surface); border: 1px solid var(--border);
                border-radius: var(--radius); padding: 20px; }
  .chart-card h3 { font-size: 13px; color: var(--muted); text-transform: uppercase;
                   letter-spacing: .05em; margin-bottom: 16px; }
  canvas { width: 100% !important; }

  /* Controls */
  .controls { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; align-items: center; }
  .search-box { background: var(--surface); border: 1px solid var(--border);
                color: var(--text); padding: 8px 12px; border-radius: var(--radius);
                font-size: 13px; width: 220px; outline: none; }
  .search-box:focus { border-color: var(--accent); }
  .filter-select { background: var(--surface); border: 1px solid var(--border);
                   color: var(--text); padding: 8px 12px; border-radius: var(--radius);
                   font-size: 13px; cursor: pointer; outline: none; }
  .controls .spacer { flex: 1; }
  .count-label { color: var(--muted); font-size: 13px; }

  /* Table */
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; }
  th { background: var(--surface); color: var(--muted); font-size: 11px;
       text-transform: uppercase; letter-spacing: .06em; padding: 10px 14px;
       text-align: left; border-bottom: 1px solid var(--border);
       position: sticky; top: 57px; z-index: 5; cursor: pointer; user-select: none; }
  th:hover { color: var(--text); }
  th .sort-arrow { margin-left: 4px; opacity: .5; }
  td { padding: 11px 14px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  tr:hover td { background: rgba(255,255,255,.03); }
  tr:last-child td { border-bottom: none; }

  .pkg-name { font-weight: 600; font-family: monospace; font-size: 13px; }
  .version   { color: var(--muted); font-size: 12px; font-family: monospace; }

  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px;
           font-size: 11px; font-weight: 700; letter-spacing: .03em; }
  .badge.LOW    { background: rgba(34,197,94,.15);  color: var(--low); }
  .badge.MEDIUM { background: rgba(245,158,11,.15); color: var(--medium); }
  .badge.HIGH   { background: rgba(239,68,68,.15);  color: var(--high); }
  .badge.INSTALL{ background: rgba(34,197,94,.1);   color: var(--install); }
  .badge.WARN   { background: rgba(245,158,11,.1);  color: var(--warn); }
  .badge.BLOCK  { background: rgba(239,68,68,.1);   color: var(--block); }

  .score-bar-wrap { display: flex; align-items: center; gap: 8px; }
  .score-bar { height: 6px; border-radius: 3px; flex: 1; background: var(--border); overflow: hidden; }
  .score-bar-fill { height: 100%; border-radius: 3px; transition: width .3s; }
  .score-num { font-size: 12px; font-weight: 600; width: 28px; text-align: right; flex-shrink: 0; }

  .finding { font-size: 12px; color: var(--muted); max-width: 280px;
             overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .finding.high   { color: var(--high); }
  .finding.medium { color: var(--medium); }

  .ts { font-size: 11px; color: var(--muted); white-space: nowrap; }

  .empty { text-align: center; padding: 60px 0; color: var(--muted); }
  .empty .icon { font-size: 48px; margin-bottom: 12px; }

  /* Pagination */
  .pagination { display: flex; gap: 8px; justify-content: center;
                margin-top: 20px; align-items: center; }
  .page-btn { background: var(--surface); border: 1px solid var(--border);
              color: var(--text); padding: 6px 12px; border-radius: var(--radius);
              cursor: pointer; font-size: 13px; }
  .page-btn:hover:not(:disabled) { border-color: var(--accent); }
  .page-btn:disabled { opacity: .4; cursor: not-allowed; }
  .page-btn.active { background: var(--accent); border-color: var(--accent); color: #000; }
  .page-info { color: var(--muted); font-size: 13px; }

  footer { text-align: center; color: var(--muted); font-size: 12px;
           padding: 20px; margin-top: 20px; border-top: 1px solid var(--border); }
</style>
</head>
<body>

<header>
  <div>
    <h1>🛡 safe-pip</h1>
    <div class="subtitle">Scan history dashboard</div>
  </div>
  <div class="spacer"></div>
  <button class="refresh-btn" onclick="loadAll()">↻ Refresh</button>
</header>

<div class="main">

  <!-- Stats -->
  <div class="stats" id="stats-row">
    <div class="stat-card"><div class="val accent" id="s-total">—</div><div class="lbl">Total scans</div></div>
    <div class="stat-card"><div class="val low"    id="s-low">—</div><div class="lbl">Low risk</div></div>
    <div class="stat-card"><div class="val medium" id="s-med">—</div><div class="lbl">Medium risk</div></div>
    <div class="stat-card"><div class="val high"   id="s-high">—</div><div class="lbl">High risk</div></div>
    <div class="stat-card"><div class="val high"   id="s-block">—</div><div class="lbl">Blocked</div></div>
    <div class="stat-card"><div class="val accent" id="s-avg">—</div><div class="lbl">Avg score</div></div>
  </div>

  <!-- Charts -->
  <div class="charts">
    <div class="chart-card">
      <h3>Verdict distribution</h3>
      <canvas id="verdict-chart" height="180"></canvas>
    </div>
    <div class="chart-card">
      <h3>Scans over time (last 30 days)</h3>
      <canvas id="timeline-chart" height="180"></canvas>
    </div>
  </div>

  <!-- Controls -->
  <div class="controls">
    <input  class="search-box" id="search" type="text" placeholder="Search package…" oninput="applyFilters()">
    <select class="filter-select" id="filter-verdict" onchange="applyFilters()">
      <option value="">All verdicts</option>
      <option value="LOW">LOW</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="HIGH">HIGH</option>
    </select>
    <select class="filter-select" id="filter-decision" onchange="applyFilters()">
      <option value="">All decisions</option>
      <option value="INSTALL">INSTALL</option>
      <option value="WARN">WARN</option>
      <option value="BLOCK">BLOCK</option>
    </select>
    <div class="spacer"></div>
    <span class="count-label" id="count-label"></span>
  </div>

  <!-- Table -->
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th onclick="sortBy('package')">Package <span class="sort-arrow" id="arr-package"></span></th>
          <th onclick="sortBy('score')">Score <span class="sort-arrow" id="arr-score">↓</span></th>
          <th onclick="sortBy('verdict')">Verdict <span class="sort-arrow" id="arr-verdict"></span></th>
          <th onclick="sortBy('decision')">Decision <span class="sort-arrow" id="arr-decision"></span></th>
          <th>Top finding</th>
          <th onclick="sortBy('known_cves')">CVEs <span class="sort-arrow" id="arr-known_cves"></span></th>
          <th onclick="sortBy('scanned_at')">Scanned <span class="sort-arrow" id="arr-scanned_at"></span></th>
        </tr>
      </thead>
      <tbody id="table-body"></tbody>
    </table>
    <div class="empty" id="empty-msg" style="display:none">
      <div class="icon">📭</div>
      <div>No scans found</div>
    </div>
  </div>

  <!-- Pagination -->
  <div class="pagination" id="pagination"></div>

</div>

<footer>safe-pip dashboard · data from local SQLite · auto-refreshes every 60s</footer>

<script>
// ── State ──────────────────────────────────────────────────────────────────
let allScans   = [];
let filtered   = [];
let sortCol    = 'score';
let sortAsc    = false;
let page       = 1;
const PAGE_SIZE = 25;

// ── Data loading ───────────────────────────────────────────────────────────
async function loadAll() {
  try {
    const [scans, stats] = await Promise.all([
      fetch('/api/scans?limit=500').then(r => r.json()),
      fetch('/api/stats').then(r => r.json()),
    ]);
    allScans = scans;
    renderStats(stats);
    renderCharts(scans);
    applyFilters();
  } catch(e) {
    console.error('Failed to load data:', e);
  }
}

// ── Stats ──────────────────────────────────────────────────────────────────
function renderStats(s) {
  document.getElementById('s-total').textContent = s.total ?? '—';
  document.getElementById('s-low').textContent   = s.low   ?? 0;
  document.getElementById('s-med').textContent   = s.medium ?? 0;
  document.getElementById('s-high').textContent  = s.high  ?? 0;
  document.getElementById('s-block').textContent = s.blocked ?? 0;
  document.getElementById('s-avg').textContent   = s.avg_score != null ? Math.round(s.avg_score) : '—';
}

// ── Charts ─────────────────────────────────────────────────────────────────
let verdictChart, timelineChart;

function renderCharts(scans) {
  // Verdict donut
  const counts = {LOW:0, MEDIUM:0, HIGH:0};
  scans.forEach(s => { if (counts[s.verdict] !== undefined) counts[s.verdict]++; });

  const vCtx = document.getElementById('verdict-chart').getContext('2d');
  if (verdictChart) verdictChart.destroy();
  verdictChart = new Chart(vCtx, {
    type: 'doughnut',
    data: {
      labels: ['Low', 'Medium', 'High'],
      datasets: [{ data: [counts.LOW, counts.MEDIUM, counts.HIGH],
                   backgroundColor: ['#22c55e','#f59e0b','#ef4444'],
                   borderWidth: 0 }]
    },
    options: { plugins: { legend: { labels: { color: '#94a3b8', font:{size:12} } } },
               cutout: '65%' }
  });

  // Timeline
  const days = {};
  const now = new Date();
  for (let i = 29; i >= 0; i--) {
    const d = new Date(now); d.setDate(d.getDate() - i);
    days[d.toISOString().slice(0,10)] = {INSTALL:0, WARN:0, BLOCK:0};
  }
  scans.forEach(s => {
    const day = (s.scanned_at || '').slice(0,10);
    if (days[day] && s.decision) {
      days[day][s.decision] = (days[day][s.decision] || 0) + 1;
    }
  });
  const labels = Object.keys(days);
  const installs = labels.map(d => days[d].INSTALL);
  const warns    = labels.map(d => days[d].WARN);
  const blocks   = labels.map(d => days[d].BLOCK);

  const tCtx = document.getElementById('timeline-chart').getContext('2d');
  if (timelineChart) timelineChart.destroy();
  timelineChart = new Chart(tCtx, {
    type: 'bar',
    data: {
      labels: labels.map(l => l.slice(5)),   // MM-DD
      datasets: [
        { label:'Install', data: installs, backgroundColor:'rgba(34,197,94,.7)',  stack:'s' },
        { label:'Warn',    data: warns,    backgroundColor:'rgba(245,158,11,.7)', stack:'s' },
        { label:'Block',   data: blocks,   backgroundColor:'rgba(239,68,68,.7)',  stack:'s' },
      ]
    },
    options: {
      scales: {
        x: { stacked:true, ticks:{ color:'#64748b', maxTicksLimit:10, font:{size:11} },
             grid:{ color:'rgba(255,255,255,.05)' } },
        y: { stacked:true, ticks:{ color:'#64748b', stepSize:1, font:{size:11} },
             grid:{ color:'rgba(255,255,255,.05)' } }
      },
      plugins: { legend:{ labels:{ color:'#94a3b8', font:{size:12} } } }
    }
  });
}

// ── Filtering & sorting ────────────────────────────────────────────────────
function applyFilters() {
  const q  = document.getElementById('search').value.toLowerCase().trim();
  const vf = document.getElementById('filter-verdict').value;
  const df = document.getElementById('filter-decision').value;

  filtered = allScans.filter(s =>
    (!q  || (s.package||'').toLowerCase().includes(q)) &&
    (!vf || s.verdict  === vf) &&
    (!df || s.decision === df)
  );

  sortFiltered();
  page = 1;
  renderTable();
}

function sortBy(col) {
  if (sortCol === col) { sortAsc = !sortAsc; }
  else { sortCol = col; sortAsc = col === 'package'; }
  document.querySelectorAll('.sort-arrow').forEach(a => a.textContent = '');
  document.getElementById('arr-' + col).textContent = sortAsc ? '↑' : '↓';
  sortFiltered();
  page = 1;
  renderTable();
}

function sortFiltered() {
  filtered.sort((a, b) => {
    let va = a[sortCol] ?? '', vb = b[sortCol] ?? '';
    if (typeof va === 'number') return sortAsc ? va - vb : vb - va;
    return sortAsc ? String(va).localeCompare(String(vb))
                   : String(vb).localeCompare(String(va));
  });
}

// ── Table rendering ────────────────────────────────────────────────────────
function scoreColor(n) {
  if (n <= 30) return '#22c55e';
  if (n <= 65) return '#f59e0b';
  return '#ef4444';
}

function topFinding(s) {
  try {
    const fs = JSON.parse(s.findings || '[]');
    if (!fs.length) return { level:'', text:'—' };
    const priority = {high:0, medium:1, low:2};
    fs.sort((a,b) => (priority[a.level]??9) - (priority[b.level]??9));
    return fs[0];
  } catch { return { level:'', text:'—' }; }
}

function relativeTime(ts) {
  if (!ts) return '—';
  const diff = (Date.now() - new Date(ts)) / 1000;
  if (diff < 60)   return 'just now';
  if (diff < 3600) return Math.floor(diff/60)   + 'm ago';
  if (diff < 86400)return Math.floor(diff/3600)  + 'h ago';
  return Math.floor(diff/86400) + 'd ago';
}

function renderTable() {
  const tbody = document.getElementById('table-body');
  const emptyMsg = document.getElementById('empty-msg');
  document.getElementById('count-label').textContent =
    filtered.length + ' result' + (filtered.length !== 1 ? 's' : '');

  const start  = (page - 1) * PAGE_SIZE;
  const pageRows = filtered.slice(start, start + PAGE_SIZE);

  if (!pageRows.length) {
    tbody.innerHTML = '';
    emptyMsg.style.display = 'block';
    renderPagination();
    return;
  }
  emptyMsg.style.display = 'none';

  tbody.innerHTML = pageRows.map(s => {
    const sc  = s.score ?? 0;
    const col = scoreColor(sc);
    const f   = topFinding(s);
    const ts  = relativeTime(s.scanned_at);
    const full = (s.scanned_at||'').replace('T',' ').slice(0,19);
    return `<tr>
      <td><div class="pkg-name">${esc(s.package)}</div>
          <div class="version">v${esc(s.version||'?')}</div></td>
      <td><div class="score-bar-wrap">
            <div class="score-bar"><div class="score-bar-fill" style="width:${sc}%;background:${col}"></div></div>
            <div class="score-num" style="color:${col}">${sc}</div>
          </div></td>
      <td><span class="badge ${s.verdict||''}">${s.verdict||'—'}</span></td>
      <td><span class="badge ${s.decision||''}">${s.decision||'—'}</span></td>
      <td><div class="finding ${f.level}" title="${esc(f.text)}">${esc(f.text)}</div></td>
      <td>${s.known_cves || 0}</td>
      <td><div class="ts" title="${esc(full)}">${ts}</div></td>
    </tr>`;
  }).join('');

  renderPagination();
}

function renderPagination() {
  const total = Math.ceil(filtered.length / PAGE_SIZE);
  const pg = document.getElementById('pagination');
  if (total <= 1) { pg.innerHTML = ''; return; }

  let html = `<button class="page-btn" onclick="goPage(${page-1})" ${page===1?'disabled':''}>‹</button>`;
  const lo = Math.max(1, page-2), hi = Math.min(total, page+2);
  if (lo > 1) html += `<button class="page-btn" onclick="goPage(1)">1</button>${lo>2?'<span class="page-info">…</span>':''}`;
  for (let i = lo; i <= hi; i++)
    html += `<button class="page-btn${i===page?' active':''}" onclick="goPage(${i})">${i}</button>`;
  if (hi < total) html += `${hi<total-1?'<span class="page-info">…</span>':''}<button class="page-btn" onclick="goPage(${total})">${total}</button>`;
  html += `<button class="page-btn" onclick="goPage(${page+1})" ${page===total?'disabled':''}>›</button>`;
  html += `<span class="page-info">Page ${page} of ${total}</span>`;
  pg.innerHTML = html;
}

function goPage(n) { page = n; renderTable(); window.scrollTo(0,0); }

function esc(s) {
  return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ── Boot ───────────────────────────────────────────────────────────────────
loadAll();
setInterval(loadAll, 60000);   // auto-refresh every 60s
</script>

<!-- Chart.js from CDN -->
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>

</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP request handler
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    db = None   # set by serve()

    def log_message(self, fmt, *args):
        pass   # suppress access log noise

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path

        if path == "/" or path == "/index.html":
            self._send(200, "text/html; charset=utf-8", _HTML.encode())

        elif path == "/api/scans":
            params = parse_qs(parsed.query)
            limit  = int(params.get("limit", ["200"])[0])
            rows   = self.db.recent(limit=limit)
            self._send_json(rows)

        elif path == "/api/stats":
            stats = self.db.stats()
            self._send_json(stats)

        else:
            self._send(404, "text/plain", b"Not found")

    def _send(self, code: int, ctype: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, data):
        body = json.dumps(data, default=str).encode()
        self._send(200, "application/json", body)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def serve(port: int = DEFAULT_PORT, open_browser: bool = True,
          db=None) -> None:
    """
    Start the dashboard HTTP server and (optionally) open the browser.

    Blocks until Ctrl-C.
    """
    from .db import get_db

    if db is None:
        db = get_db()

    _Handler.db = db
    server = HTTPServer(("127.0.0.1", port), _Handler)

    url = f"http://localhost:{port}"

    if open_browser:
        # Small delay so the server is ready before the browser opens
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    print(f"\n  🛡  safe-pip dashboard  →  {url}\n")
    print("  Ctrl-C to stop\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Dashboard stopped.")
    finally:
        server.server_close()
