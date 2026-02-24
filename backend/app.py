import json
import os
import subprocess
import tempfile
from pathlib import Path

from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)


INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>DockerSafe - Simple Dockerfile Scanner</title>
  <style>
    body {
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      margin: 0;
      padding: 0;
      background-color: #0f172a;
      color: #e5e7eb;
      display: flex;
      justify-content: center;
      align-items: flex-start;
      min-height: 100vh;
    }
    .container {
      max-width: 900px;
      width: 100%;
      padding: 24px;
    }
    .card {
      background-color: #111827;
      border-radius: 12px;
      padding: 20px 24px;
      box-shadow: 0 20px 25px -5px rgba(15,23,42,0.8);
      border: 1px solid #1f2937;
    }
    h1 {
      font-size: 1.6rem;
      margin-bottom: 4px;
    }
    h2 {
      font-size: 1.1rem;
      margin-top: 24px;
      margin-bottom: 8px;
    }
    p {
      margin-top: 4px;
      margin-bottom: 12px;
      color: #9ca3af;
    }
    .upload-area {
      margin-top: 12px;
      margin-bottom: 16px;
      padding: 12px;
      border-radius: 8px;
      background-color: #020617;
      border: 1px dashed #374151;
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }
    input[type="file"] {
      color: #e5e7eb;
    }
    button {
      background-color: #2563eb;
      color: white;
      padding: 8px 16px;
      border: none;
      border-radius: 999px;
      cursor: pointer;
      font-weight: 500;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    button:disabled {
      background-color: #1f2937;
      cursor: not-allowed;
    }
    .status {
      margin-top: 8px;
      font-size: 0.9rem;
    }
    .status.error {
      color: #fecaca;
    }
    .status.success {
      color: #bbf7d0;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 8px;
      font-size: 0.9rem;
    }
    th, td {
      padding: 6px 8px;
      border-bottom: 1px solid #1f2937;
      vertical-align: top;
    }
    th {
      text-align: left;
      color: #9ca3af;
      font-weight: 500;
    }
    .severity-CRITICAL { color: #fecaca; }
    .severity-HIGH { color: #fed7aa; }
    .severity-MEDIUM { color: #fef08a; }
    .severity-LOW { color: #a7f3d0; }
    .severity-UNKNOWN { color: #9ca3af; }
    .badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      background-color: #020617;
      border: 1px solid #1f2937;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      margin-top: 16px;
    }
    .col {
      flex: 1 1 260px;
      min-width: 0;
    }
    pre {
      background-color: #020617;
      padding: 10px;
      border-radius: 8px;
      overflow-x: auto;
      font-size: 0.8rem;
      max-height: 360px;
    }
    code {
      font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
    }
    .summary {
      margin-top: 8px;
      font-size: 0.9rem;
      color: #d1d5db;
    }
    .summary span {
      margin-right: 16px;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>DockerSafe</h1>
      <p>A simple school-project web app to scan one Dockerfile at a time using Trivy (config mode).</p>

      <div class="upload-area">
        <div>
          <label for="dockerfile"><strong>Select Dockerfile:</strong></label><br />
          <input type="file" id="dockerfile" accept=".dockerfile,.txt,.Dockerfile,*/*" />
        </div>
        <button id="scanBtn">
          <span id="scanLabel">Scan Dockerfile</span>
        </button>
      </div>

      <div id="status" class="status"></div>

      <div class="row">
        <div class="col">
          <h2>Findings</h2>
          <div id="summary" class="summary"></div>
          <table id="resultsTable" style="display:none;">
            <thead>
              <tr>
                <th>Severity</th>
                <th>ID</th>
                <th>Message</th>
                <th>Location</th>
              </tr>
            </thead>
            <tbody id="resultsBody"></tbody>
          </table>
        </div>
        <div class="col">
          <h2>Raw JSON</h2>
          <pre id="rawJson"><code>// Scan a Dockerfile to see raw Trivy JSON output here.</code></pre>
        </div>
      </div>
    </div>
  </div>
  <script>
    const scanBtn = document.getElementById('scanBtn');
    const scanLabel = document.getElementById('scanLabel');
    const fileInput = document.getElementById('dockerfile');
    const statusEl = document.getElementById('status');
    const resultsTable = document.getElementById('resultsTable');
    const resultsBody = document.getElementById('resultsBody');
    const rawJsonEl = document.getElementById('rawJson');
    const summaryEl = document.getElementById('summary');

    function setStatus(message, type) {
      statusEl.textContent = message || '';
      statusEl.className = 'status ' + (type || '');
    }

    function setLoading(loading) {
      scanBtn.disabled = loading;
      scanLabel.textContent = loading ? 'Scanning…' : 'Scan Dockerfile';
    }

    function severityOrder(sev) {
      const map = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
      return map[sev] || 0;
    }

    scanBtn.addEventListener('click', async () => {
      const file = fileInput.files[0];
      if (!file) {
        setStatus('Please choose a Dockerfile first.', 'error');
        return;
      }

      const formData = new FormData();
      formData.append('dockerfile', file);

      setLoading(true);
      setStatus('Running Trivy scan, please wait…', '');
      resultsBody.innerHTML = '';
      resultsTable.style.display = 'none';
      summaryEl.textContent = '';

      try {
        const res = await fetch('/scan', {
          method: 'POST',
          body: formData
        });

        const data = await res.json();
        rawJsonEl.textContent = JSON.stringify(data.raw_trivy_output, null, 2);

        if (!res.ok) {
          setStatus(data.error || 'Scan failed.', 'error');
          return;
        }

        const findings = data.findings || [];

        if (!findings.length) {
          setStatus('No findings reported by Trivy for this Dockerfile.', 'success');
          summaryEl.textContent = '0 findings.';
          return;
        }

        findings.sort((a, b) => severityOrder(b.severity) - severityOrder(a.severity));

        const counts = findings.reduce((acc, f) => {
          acc[f.severity] = (acc[f.severity] || 0) + 1;
          return acc;
        }, {});

        summaryEl.innerHTML = Object.entries(counts)
          .sort((a, b) => severityOrder(b[0]) - severityOrder(a[0]))
          .map(([sev, count]) =>
            '<span class="severity-' + sev + '">' + sev + ': ' + count + '</span>'
          )
          .join('');

        resultsBody.innerHTML = findings.map(f => {
          const sevClass = 'severity-' + (f.severity || 'UNKNOWN');
          const location = [f.target, f.file, f.line ? 'line ' + f.line : '']
            .filter(Boolean)
            .join(' ');
          return `
            <tr>
              <td><span class="badge ${sevClass}">${f.severity || 'UNKNOWN'}</span></td>
              <td><code>${(f.id || '').replace(/</g, '&lt;')}</code></td>
              <td>${(f.message || '').replace(/</g, '&lt;')}</td>
              <td><code>${location.replace(/</g, '&lt;')}</code></td>
            </tr>
          `;
        }).join('');

        resultsTable.style.display = '';
        setStatus('Scan completed.', 'success');
      } catch (err) {
        console.error(err);
        setStatus('Error while calling the backend.', 'error');
      } finally {
        setLoading(false);
      }
    });
  </script>
</body>
</html>
"""


def run_trivy_config(dockerfile_path: Path):
  """
  Run `trivy config` on the given Dockerfile and return parsed JSON.
  """
  cmd = [
      "trivy",
      "config",
      "--quiet",
      "--format",
      "json",
      str(dockerfile_path),
  ]

  try:
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
    )
  except FileNotFoundError:
    return {
        "error": "Trivy is not installed or not found on PATH.",
        "raw": None,
    }

  raw_output = completed.stdout.strip() or "{}"

  try:
    data = json.loads(raw_output)
  except json.JSONDecodeError:
    data = {}

  if completed.returncode not in (0, 1):
    # Trivy returns 0 (no issues) or 1 (issues found). Other codes mean real errors.
    return {
        "error": completed.stderr.strip() or "Trivy returned a non-zero exit code.",
        "raw": data,
    }

  return {
      "error": None,
      "raw": data,
  }


def extract_findings(trivy_json):
  """
  Extract a simple list of findings from Trivy config JSON output.
  Each finding: {severity, id, message, target, file, line}
  """
  if not isinstance(trivy_json, dict):
    return []

  findings = []

  results = trivy_json.get("Results", []) or trivy_json.get("results", [])
  for result in results:
    target = result.get("Target") or result.get("target")

    misconfigs = result.get("Misconfigurations") or result.get("misconfigurations") or []
    for m in misconfigs:
      findings.append(
          {
              "severity": (m.get("Severity") or m.get("severity") or "UNKNOWN").upper(),
              "id": m.get("ID") or m.get("id") or "",
              "message": m.get("Message") or m.get("message") or "",
              "target": target or "",
              "file": m.get("CauseMetadata", {}).get("File") or "",
              "line": m.get("CauseMetadata", {}).get("StartLine") or None,
          }
      )

  return findings


@app.route("/", methods=["GET"])
def index():
  return render_template_string(INDEX_HTML)


@app.route("/scan", methods=["POST"])
def scan():
  if "dockerfile" not in request.files:
    return jsonify({"error": "No file part named 'dockerfile' in request."}), 400

  file = request.files["dockerfile"]
  if file.filename == "":
    return jsonify({"error": "No file selected."}), 400

  try:
    with tempfile.TemporaryDirectory() as tmpdir:
      tmp_path = Path(tmpdir) / "Dockerfile"
      file.save(tmp_path)

      trivy_result = run_trivy_config(tmp_path)
      raw = trivy_result["raw"]
      error = trivy_result["error"]

      findings = extract_findings(raw) if raw else []

      status_code = 200 if error is None else 500

      return (
          jsonify(
              {
                  "error": error,
                  "findings": findings,
                  "raw_trivy_output": raw,
              }
          ),
          status_code,
      )
  except Exception as exc:  # noqa: BLE001
    return jsonify({"error": f"Unexpected server error: {exc}", "raw_trivy_output": None}), 500


if __name__ == "__main__":
  app.run(debug=True)

