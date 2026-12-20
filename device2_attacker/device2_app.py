"""Device 2 Attack Test Generator (Web Console + CLI).

Run on Device 2 in an authorized private lab network to generate controlled
test traffic directed towards Device 1's LAN IP.
"""

from __future__ import annotations

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scenarios import runner


HTML_UI = """<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CyberShield AI — Device 2 Authorized Lab Test Generator</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #070b14; color: #e2e8f0; margin: 0; padding: 24px; }
    .wrap { max-width: 920px; margin: 0 auto; }
    .card { background: #0d1424; border: 1px solid #1e293b; border-radius: 12px; padding: 20px; margin-bottom: 16px; }
    h1 { margin: 0 0 6px; font-size: 20px; color: #38bdf8; }
    p.sub { margin: 0; font-size: 13px; color: #94a3b8; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-top: 14px; }
    label { display: block; font-size: 12px; color: #94a3b8; margin-bottom: 4px; }
    input, select { width: 100%; box-sizing: border-box; background: #111a2e; border: 1px solid #334155; color: #f8fafc; padding: 8px; border-radius: 6px; font-size: 13px; }
    .btns { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 16px; }
    button { cursor: pointer; border: none; border-radius: 8px; padding: 10px 14px; font-weight: 600; font-size: 13px; color: #fff; background: #0284c7; }
    button.warn { background: #d97706; }
    button.danger { background: #dc2626; }
    button.neutral { background: #334155; }
    pre { background: #050811; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; font-size: 12px; max-height: 280px; overflow-y: auto; color: #a5f3fc; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #1e293b; color: #38bdf8; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Device 2 — Authorized Lab Attack Test Generator</h1>
    <p class="sub">Generates controlled traffic directed only at Device 1's private LAN IP. Public targets are blocked.</p>
    <div class="grid">
      <div><label>Device 1 Target IP</label><input id="targetIp" value="127.0.0.1" placeholder="e.g. 10.55.32.209" /></div>
      <div><label>Target Port</label><input id="targetPort" type="number" value="8000" /></div>
      <div><label>Port Scan Range (Start-End)</label><div style="display:flex;gap:6px"><input id="portStart" type="number" value="7990" /><input id="portEnd" type="number" value="8015" /></div></div>
      <div><label>Max Duration (sec)</label><input id="maxDur" type="number" value="10" max="30" /></div>
      <div><label>DoS-Like RPS Limit (max 25)</label><input id="rpsLimit" type="number" value="12" max="25" /></div>
      <div><label>Lab API Key (optional status sync)</label><input id="apiKey" value="cybershield-lab-sensor-key-2026" /></div>
    </div>
    <div class="btns">
      <button class="neutral" onclick="runScenario('NORMAL')">1. Normal Traffic</button>
      <button onclick="runScenario('PORT SCAN')">2. Port Scan</button>
      <button class="warn" onclick="runScenario('BRUTE FORCE')">3. Brute Force</button>
      <button class="warn" onclick="runScenario('SQL INJECTION')">4. SQL Injection</button>
      <button class="danger" onclick="runScenario('DOS')">5. DoS-Like Load</button>
      <button class="neutral" onclick="stopScenario()">Stop Active Test</button>
    </div>
  </div>
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <strong>Execution Status: <span id="statusBadge" class="badge">IDLE</span></strong>
      <span id="summaryText" style="font-size:12px;color:#cbd5e1;"></span>
    </div>
    <pre id="logsBox">Ready.</pre>
  </div>
</div>
<script>
async function runScenario(name) {
  const body = {
    scenario: name,
    target_ip: document.getElementById('targetIp').value,
    target_port: parseInt(document.getElementById('targetPort').value, 10),
    port_start: parseInt(document.getElementById('portStart').value, 10),
    port_end: parseInt(document.getElementById('portEnd').value, 10),
    max_duration_sec: parseFloat(document.getElementById('maxDur').value),
    rps_limit: parseFloat(document.getElementById('rpsLimit').value),
    api_key: document.getElementById('apiKey').value || null
  };
  const r = await fetch('/api/run', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body) });
  const data = await r.json();
  if (!r.ok) alert(data.error || 'Failed to start');
  refresh();
}
async function stopScenario() {
  await fetch('/api/stop', { method: 'POST' });
  refresh();
}
async function refresh() {
  const r = await fetch('/api/status');
  const s = await r.json();
  document.getElementById('statusBadge').textContent = s.scenario + ' • ' + s.status;
  document.getElementById('summaryText').textContent = s.summary || '';
  document.getElementById('logsBox').textContent = (s.logs || []).join('\\n') || 'Waiting...';
}
setInterval(refresh, 1000);
refresh();
</script>
</body>
</html>"""


class Device2Handler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/status":
            self._send_json(200, runner.get_state())
        else:
            raw = HTML_UI.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}") if length else {}
        if self.path == "/api/run":
            try:
                st = runner.start_scenario(**body)
                self._send_json(200, st)
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
        elif self.path == "/api/stop":
            self._send_json(200, runner.stop())
        else:
            self._send_json(404, {"error": "Not found"})

    def log_message(self, format, *args):
        return


def main():
    parser = argparse.ArgumentParser(description="CyberShield AI Device 2 Attack Generator")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--cli", action="store_true", help="Run one scenario directly via CLI")
    parser.add_argument("--scenario", default="PORT SCAN")
    parser.add_argument("--target-ip", default="127.0.0.1")
    parser.add_argument("--target-port", type=int, default=8000)
    parser.add_argument("--api-key", default="cybershield-lab-sensor-key-2026")
    args = parser.parse_args()

    if args.cli:
        runner.start_scenario(
            scenario=args.scenario,
            target_ip=args.target_ip,
            target_port=args.target_port,
            api_key=args.api_key,
        )
        while runner.get_state()["status"] == "RUNNING":
            time.sleep(0.5)
        st = runner.get_state()
        print(json.dumps(st, indent=2))
        return

    server = ThreadingHTTPServer((args.host, args.port), Device2Handler)
    print(f"[Device 2 Attack Generator] Web console listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        runner.stop()
        server.shutdown()


if __name__ == "__main__":
    main()
