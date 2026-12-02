#!/usr/bin/env python3
"""Zero-dependency HTTP Telemetry Server for Wi-Fi Network & Spectrum Analyzer."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Dict


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Wi-Fi Spectrum &amp; Security Analyzer</title>
<style>
  :root { --bg:#090d16; --card:#111827; --line:#1f2937; --tx:#f3f4f6; --mut:#9ca3af; --ac:#38bdf8; --ok:#10b981; --warn:#f59e0b; --bad:#ef4444; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:var(--bg); color:var(--tx); font:14px/1.55 system-ui,-apple-system,sans-serif; padding:18px; }
  .wrap { max-width:1080px; margin:0 auto; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; border-bottom:1px solid var(--line); padding-bottom:14px; }
  h1 { font-size:20px; letter-spacing:-0.02em; }
  .badge { background:rgba(56,189,248,.14); color:var(--ac); padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; }
  .btn { background:var(--ac); color:#041019; border:none; padding:9px 16px; border-radius:8px; font-weight:700; cursor:pointer; }
  .btn:disabled { opacity:.5; }
  .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:18px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px; margin-bottom:16px; }
  .card h2 { font-size:12px; text-transform:uppercase; letter-spacing:.08em; color:var(--mut); margin-bottom:10px; }
  .val { font-size:24px; font-weight:800; }
  .ok { color:var(--ok); } .warn { color:var(--warn); } .bad { color:var(--bad); }
  .scroll { overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th,td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); white-space:nowrap; }
  th { color:var(--mut); font-weight:600; background:#0d1320; }
  .pill { padding:2px 8px; border-radius:6px; font-size:11px; font-weight:700; }
  .LOW { background:rgba(16,185,129,.16); color:var(--ok); }
  .MEDIUM { background:rgba(245,158,11,.16); color:var(--warn); }
  .HIGH { background:rgba(239,68,68,.16); color:var(--bad); }
  .bar-bg { width:80px; height:7px; background:#1f2937; border-radius:4px; overflow:hidden; display:inline-block; vertical-align:middle; margin-right:6px; }
  .bar-fill { height:100%; background:var(--ac); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Wi-Fi Spectrum &amp; Security Analyzer</h1>
      <span id="src" class="badge">Initializing...</span>
    </div>
    <button id="rescan" class="btn">Rescan Spectrum</button>
  </header>

  <div class="stats">
    <div class="card"><h2>Detected APs</h2><div id="sTotal" class="val">-</div></div>
    <div class="card"><h2>Avg Security Score</h2><div id="sSec" class="val ok">-</div></div>
    <div class="card"><h2>Vulnerable APs</h2><div id="sVuln" class="val bad">-</div></div>
    <div class="card"><h2>Cleanest 2.4G / 5G Ch</h2><div id="sCh" class="val">-</div></div>
  </div>

  <div class="card">
    <h2>Access Point Telemetry &amp; Audit</h2>
    <div class="scroll">
      <table>
        <thead>
          <tr><th>SSID</th><th>BSSID / Vendor</th><th>Band / Ch</th><th>Signal (RSSI)</th><th>Est. Dist</th><th>Security</th><th>Risk</th><th>Findings</th></tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
async function loadScan() {
  const btn = document.getElementById('rescan');
  btn.disabled = true; btn.textContent = 'Scanning...';
  try {
    const res = await fetch('/api/scan');
    const d = await res.json();
    document.getElementById('src').textContent = 'Source: ' + d.source;
    document.getElementById('sTotal').textContent = d.total_ap;
    document.getElementById('sSec').textContent = d.average_security_score + '/100';
    document.getElementById('sVuln').textContent = d.vulnerable_ap_count;
    document.getElementById('sCh').textContent = 'Ch ' + d.recommended_24ghz_channel + ' / Ch ' + d.recommended_5ghz_channel;

    const tbody = document.getElementById('rows');
    tbody.innerHTML = '';
    d.access_points.forEach(ap => {
      const tr = document.createElement('tr');
      const findings = ap.vulnerabilities.length ? ap.vulnerabilities.join('; ') : 'Hardened configuration';
      tr.innerHTML = `
        <td><strong>${esc(ap.ssid)}</strong></td>
        <td><code>${esc(ap.bssid)}</code><br><small style="color:#9ca3af">${esc(ap.vendor)}</small></td>
        <td>${esc(ap.band)} &bull; Ch ${ap.channel}</td>
        <td><span class="bar-bg"><span class="bar-fill" style="width:${ap.signal_quality_pct}%"></span></span>${ap.rssi} dBm (${ap.signal_quality_pct}%)</td>
        <td>~${ap.est_distance_m} m</td>
        <td><strong>${esc(ap.security)}</strong> (${ap.security_score})</td>
        <td><span class="pill ${esc(ap.risk_level)}">${esc(ap.risk_level)}</span></td>
        <td style="white-space:normal;min-width:220px">${esc(findings)}</td>
      `;
      tbody.appendChild(tr);
    });
  } finally {
    btn.disabled = false; btn.textContent = 'Rescan Spectrum';
  }
}
function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
document.getElementById('rescan').addEventListener('click', loadScan);
loadScan();
</script>
</body>
</html>
"""


def run_server(port: int, scan_fn: Callable[[], Dict[str, Any]]) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/scan":
                payload = json.dumps(scan_fn(), indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", port), Handler)
    print(f"[+] Wi-Fi Telemetry Dashboard running at http://127.0.0.1:{port} (Press Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server stopped.")
        server.server_close()
