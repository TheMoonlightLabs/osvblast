// OSV.dev Dependency & CVE Blast-Radius Explorer (Cloudflare Worker)
// Zero-friction interactive security visualizer + /api/scan + /llms.txt + /SKILL.md + /openapi.json

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";

export function parseManifest(type, raw) {
  if (!raw || typeof raw !== "string") return [];
  const text = raw.trim();
  if (!text) return [];

  const pkgs = [];
  const seen = new Set();
  const add = (name, version, ecosystem) => {
    const cleanName = (name || "").trim();
    const cleanVer = (version || "").trim().replace(/^[\^~>=<v\s]+/, "").split(/\s+/)[0];
    if (!cleanName || !cleanVer || cleanVer === "*" || cleanVer === "latest") return;
    const key = `${ecosystem}:${cleanName}:${cleanVer}`;
    if (seen.has(key)) return;
    seen.add(key);
    pkgs.push({ name: cleanName, version: cleanVer, ecosystem });
  };

  if (type === "package.json" || (type === "auto" && text.startsWith("{"))) {
    try {
      const json = JSON.parse(text);
      const deps = { ...(json.dependencies || {}), ...(json.devDependencies || {}) };
      for (const [name, ver] of Object.entries(deps)) {
        if (typeof ver === "string") add(name, ver, "npm");
      }
      return pkgs.slice(0, 100);
    } catch {
      if (type === "package.json") return [];
    }
  }

  if (type === "Cargo.toml" || (type === "auto" && /\[dependencies\]/i.test(text))) {
    let inDeps = false;
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (trimmed.startsWith("[")) {
        inDeps = /^\[(dev-)?dependencies\]/i.test(trimmed);
        continue;
      }
      if (!inDeps) continue;
      const m1 = trimmed.match(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/);
      if (m1) { add(m1[1], m1[2], "crates.io"); continue; }
      const m2 = trimmed.match(/^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/);
      if (m2) add(m2[1], m2[2], "crates.io");
    }
    return pkgs.slice(0, 100);
  }

  // Default: requirements.txt
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.split("#")[0].trim();
    if (!trimmed || trimmed.startsWith("-")) continue;
    const m = trimmed.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([A-Za-z0-9_.*+-]+)/);
    if (m) add(m[1], m[2], "PyPI");
  }
  return pkgs.slice(0, 100);
}

export function extractSeverityAndFix(vuln, pkgName) {
  let severity = "UNKNOWN";
  const dbSev = vuln?.database_specific?.severity;
  if (typeof dbSev === "string" && dbSev) {
    severity = dbSev.toUpperCase();
  } else if (Array.isArray(vuln?.severity) && vuln.severity.length > 0) {
    const s = vuln.severity[0]?.score || "";
    if (typeof s === "string" && s.startsWith("CVSS:")) severity = "HIGH";
  }

  let fixedVersion = null;
  for (const aff of vuln?.affected || []) {
    if (aff?.package?.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) continue;
    for (const r of aff?.ranges || []) {
      for (const ev of r?.events || []) {
        if (ev.fixed) {
          fixedVersion = ev.fixed;
          break;
        }
      }
      if (fixedVersion) break;
    }
    if (fixedVersion) break;
  }

  const aliases = Array.isArray(vuln?.aliases) ? vuln.aliases : [];
  const cve = aliases.find((a) => a.startsWith("CVE-")) || null;
  return {
    id: vuln.id,
    cve,
    severity,
    summary: vuln.summary || vuln.details?.slice(0, 160) || "No summary provided by OSV.",
    fixedVersion,
    url: `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
  };
}

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
    },
  });
}

function textRes(body, contentType = "text/plain; charset=utf-8", status = 200) {
  const headers = {
    "content-type": contentType,
    "access-control-allow-origin": "*",
    "x-content-type-options": "nosniff",
  };
  if (contentType.startsWith("text/html")) {
    headers["content-security-policy"] = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'";
    headers["strict-transport-security"] = "max-age=31536000; includeSubDomains";
    headers["x-frame-options"] = "DENY";
  }
  return new Response(body, { status, headers });
}

const HTML_PAGE = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OSV Blast — Dependency & CVE Blast-Radius Explorer</title>
  <style>
    :root {
      --bg: #f7f6f2;
      --surface: #ffffff;
      --ink: #171717;
      --muted: #5c5c57;
      --border: #e2dfd7;
      --accent: #0f62fe;
      --crit: #b91c1c;
      --high: #c2410c;
      --med: #b45309;
      --low: #1d4ed8;
      --ok: #15803d;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 28px 20px 64px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 12px; margin-bottom: 24px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
    h1 { margin: 0; font-size: 1.75rem; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 0.95rem; margin-top: 4px; }
    .links a { color: var(--muted); text-decoration: none; font-size: 0.85rem; margin-left: 12px; border: 1px solid var(--border); padding: 4px 8px; border-radius: 6px; background: var(--surface); }
    .links a:hover { color: var(--ink); border-color: var(--ink); }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
    @media (max-width: 820px) { .grid { grid-template-columns: 1fr; } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; align-items: center; }
    select, button {
      font: inherit; font-size: 0.88rem; padding: 7px 12px; border-radius: 7px;
      border: 1px solid var(--border); background: var(--surface); color: var(--ink); cursor: pointer;
    }
    button.primary { background: var(--accent); color: #fff; border-color: var(--accent); font-weight: 600; }
    button.primary:disabled { opacity: 0.6; cursor: wait; }
    button.sample { background: #f1efe9; }
    button.sample:hover { border-color: var(--ink); }
    textarea {
      width: 100%; height: 220px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.82rem; padding: 12px; border: 1px solid var(--border); border-radius: 8px;
      background: #fbfaf8; color: var(--ink); resize: vertical;
    }
    .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }
    .stat { border: 1px solid var(--border); border-radius: 8px; padding: 10px; background: #fbfaf8; }
    .stat .v { font-size: 1.35rem; font-weight: 700; }
    .stat .k { font-size: 0.78rem; color: var(--muted); }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; color: #fff; }
    .sev-CRITICAL { background: var(--crit); }
    .sev-HIGH { background: var(--high); }
    .sev-MODERATE, .sev-MEDIUM { background: var(--med); }
    .sev-LOW { background: var(--low); }
    .sev-UNKNOWN { background: #6b7280; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; margin-top: 12px; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.03em; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82em; background: #f1efe9; padding: 2px 5px; border-radius: 4px; }
    .err { color: var(--crit); font-size: 0.9rem; margin-top: 8px; }
    #viz { width: 100%; height: 150px; border: 1px solid var(--border); border-radius: 8px; background: #fbfaf8; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>OSV Blast — Dependency &amp; CVE Blast-Radius Explorer</h1>
        <div class="sub">Live <code>api.osv.dev</code> batch scanner. Paste a manifest or click a sample to see fixable CVEs in &lt;10s.</div>
      </div>
      <div class="links">
        <a href="/SKILL.md">SKILL.md</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="/openapi.json">openapi.json</a>
      </div>
    </header>

    <div class="grid">
      <div class="card">
        <div class="toolbar">
          <select id="manifestType">
            <option value="auto">Auto-detect</option>
            <option value="package.json">package.json (npm)</option>
            <option value="requirements.txt">requirements.txt (PyPI)</option>
            <option value="Cargo.toml">Cargo.toml (crates.io)</option>
          </select>
          <button class="sample" onclick="loadSample('npm')">Sample: Node/Express</button>
          <button class="sample" onclick="loadSample('pypi')">Sample: Python/FastAPI</button>
          <button class="sample" onclick="loadSample('cargo')">Sample: Rust/Tokio</button>
        </div>
        <textarea id="manifestInput" placeholder="Paste package.json, requirements.txt, or Cargo.toml here..."></textarea>
        <div class="toolbar" style="margin-top:10px; margin-bottom:0; justify-content: space-between;">
          <button class="primary" id="scanBtn" onclick="runScan()">Scan Blast Radius</button>
          <div>
            <button onclick="exportMarkdown()" id="mdBtn" disabled>Copy Markdown</button>
            <button onclick="exportSarif()" id="sarifBtn" disabled>Download SARIF</button>
          </div>
        </div>
        <div id="errBox" class="err"></div>
      </div>

      <div class="card">
        <div class="stats">
          <div class="stat"><div class="v" id="stPkgs">-</div><div class="k">Packages</div></div>
          <div class="stat"><div class="v" id="stVulns">-</div><div class="k">Total CVEs</div></div>
          <div class="stat"><div class="v" id="stFixable" style="color:var(--ok)">-</div><div class="k">Fixable Now</div></div>
          <div class="stat"><div class="v" id="stCrit" style="color:var(--crit)">-</div><div class="k">Critical/High</div></div>
        </div>
        <svg id="viz" viewBox="0 0 460 150" aria-label="Severity and Fixability Matrix"></svg>
      </div>
    </div>

    <div class="card" style="margin-top: 20px;">
      <div class="toolbar" style="justify-content: space-between;">
        <strong>Affected Packages &amp; Upgrade Paths</strong>
        <span id="scanMeta" class="sub">Run a scan to inspect vulnerabilities.</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>Package</th>
            <th>Installed</th>
            <th>Severity</th>
            <th>Advisory</th>
            <th>Fix / Upgrade Command</th>
          </tr>
        </thead>
        <tbody id="resultsBody">
          <tr><td colspan="5" style="color:var(--muted)">No scan run yet. Click a sample above and hit <strong>Scan Blast Radius</strong>.</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <script>
    const SAMPLES = {
      npm: JSON.stringify({
        name: "demo-express-api",
        dependencies: {
          "lodash": "4.17.20",
          "axios": "0.21.1",
          "express": "4.17.1",
          "minimist": "1.2.5"
        }
      }, null, 2),
      pypi: "fastapi==0.65.0\\nurllib3==1.26.4\\npyyaml==5.3.1\\nrequests==2.25.1",
      cargo: "[package]\\nname = \\"demo-rust\\"\\n[dependencies]\\nchrono = \\"0.4.19\\"\\nregex = \\"1.5.4\\"\\nhyper = \\"0.14.10\\""
    };

    let lastReport = null;

    function loadSample(kind) {
      document.getElementById("manifestType").value = kind === "npm" ? "package.json" : kind === "pypi" ? "requirements.txt" : "Cargo.toml";
      document.getElementById("manifestInput").value = SAMPLES[kind];
    }

    function renderViz(findings) {
      const svg = document.getElementById("viz");
      const counts = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0, UNKNOWN: 0 };
      let fixable = 0;
      for (const f of findings) {
        const s = counts[f.severity] !== undefined ? f.severity : "UNKNOWN";
        counts[s]++;
        if (f.fixedVersion) fixable++;
      }
      const total = Math.max(1, findings.length);
      const bars = [
        { label: "CRIT", val: counts.CRITICAL, color: "#b91c1c" },
        { label: "HIGH", val: counts.HIGH, color: "#c2410c" },
        { label: "MED", val: counts.MODERATE, color: "#b45309" },
        { label: "LOW", val: counts.LOW, color: "#1d4ed8" },
        { label: "FIXABLE", val: fixable, color: "#15803d" }
      ];
      let out = "";
      bars.forEach((b, i) => {
        const y = 16 + i * 26;
        const w = Math.round((b.val / total) * 280);
        out += \`<text x="10" y="\${y + 13}" font-size="11" font-family="monospace" fill="#5c5c57">\${b.label}</text>\`;
        out += \`<rect x="78" y="\${y}" width="\${Math.max(4, w)}" height="16" rx="4" fill="\${b.color}" />\`;
        out += \`<text x="\${86 + Math.max(4, w)}" y="\${y + 13}" font-size="11" font-family="monospace" fill="#171717">\${b.val}</text>\`;
      });
      svg.innerHTML = out;
    }

    async function runScan() {
      const btn = document.getElementById("scanBtn");
      const err = document.getElementById("errBox");
      err.textContent = "";
      btn.disabled = true;
      btn.textContent = "Scanning OSV.dev...";
      try {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            type: document.getElementById("manifestType").value,
            manifest: document.getElementById("manifestInput").value
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Scan failed");
        lastReport = data;
        document.getElementById("mdBtn").disabled = false;
        document.getElementById("sarifBtn").disabled = false;
        document.getElementById("stPkgs").textContent = data.packagesScanned;
        document.getElementById("stVulns").textContent = data.findings.length;
        document.getElementById("stFixable").textContent = data.findings.filter(f => f.fixedVersion).length;
        document.getElementById("stCrit").textContent = data.findings.filter(f => f.severity === "CRITICAL" || f.severity === "HIGH").length;
        document.getElementById("scanMeta").textContent = \`Scanned \${data.packagesScanned} packages in \${data.durationMs}ms via api.osv.dev\`;
        renderViz(data.findings);

        const tbody = document.getElementById("resultsBody");
        if (data.findings.length === 0) {
          tbody.innerHTML = '<tr><td colspan="5" style="color:var(--ok)">Zero known vulnerabilities found in OSV.dev for these exact versions.</td></tr>';
        } else {
          tbody.innerHTML = data.findings.map(f => {
            const cmd = f.fixedVersion
              ? (f.ecosystem === "npm" ? \`npm i \${f.package}@\${f.fixedVersion}\` : f.ecosystem === "PyPI" ? \`pip install "\${f.package}>=\${f.fixedVersion}"\` : \`cargo update -p \${f.package}\`)
              : "No upstream fix";
            return \`<tr>
              <td><strong>\${f.package}</strong><br><span class="sub">\${f.ecosystem}</span></td>
              <td><code>\${f.version}</code></td>
              <td><span class="badge sev-\${f.severity}">\${f.severity}</span></td>
              <td><a href="\${f.url}" target="_blank" rel="noopener">\${f.cve || f.id}</a><br><span class="sub">\${f.summary}</span></td>
              <td><code>\${cmd}</code></td>
            </tr>\`;
          }).join("");
        }
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.disabled = false;
        btn.textContent = "Scan Blast Radius";
      }
    }

    function exportMarkdown() {
      if (!lastReport) return;
      const lines = [
        "# OSV Blast-Radius Report",
        \`- Packages scanned: \${lastReport.packagesScanned}\`,
        \`- Findings: \${lastReport.findings.length}\`,
        "",
        "| Package | Version | Severity | Advisory | Fixed |",
        "|---|---|---|---|---|",
        ...lastReport.findings.map(f => \`| \${f.package} | \${f.version} | \${f.severity} | \${f.cve || f.id} | \${f.fixedVersion || "None"} |\`)
      ];
      navigator.clipboard.writeText(lines.join("\\n"));
      document.getElementById("mdBtn").textContent = "Copied!";
      setTimeout(() => document.getElementById("mdBtn").textContent = "Copy Markdown", 1500);
    }

    function exportSarif() {
      if (!lastReport) return;
      const sarif = {
        version: "2.1.0",
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        runs: [{
          tool: { driver: { name: "OSV Blast", version: "0.2.0", informationUri: "https://an-milo-osvblast.moonlightlabs.workers.dev" } },
          results: lastReport.findings.map(f => ({
            ruleId: f.cve || f.id,
            level: (f.severity === "CRITICAL" || f.severity === "HIGH") ? "error" : "warning",
            message: { text: \`\${f.package}@\${f.version} (\${f.ecosystem}): \${f.summary}\${f.fixedVersion ? " Fix: " + f.fixedVersion : ""}\` }
          }))
        }]
      };
      const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: "application/sarif+json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "osvblast-report.sarif.json";
      a.click();
    }

    loadSample("npm");
  </script>
</body>
</html>`;

const SKILL_MD = `# OSV Blast — Dependency & CVE Blast-Radius Explorer
Base URL: \`/\`

## Endpoints
- \`POST /api/scan\`: Body \`{"type": "auto|package.json|requirements.txt|Cargo.toml", "manifest": "<raw text>"}\`. Returns \`{ packagesScanned, durationMs, findings: [{ package, version, ecosystem, id, cve, severity, summary, fixedVersion, url }] }\`.
- \`GET /health\`: Returns \`{"ok": true, "service": "osvblast"}\`.
- \`GET /openapi.json\`: OpenAPI 3.0 specification.
- \`GET /llms.txt\`: Concise LLM discovery summary.
`;

const LLMS_TXT = `# OSV Blast
> Interactive OSV.dev Dependency & CVE Blast-Radius Explorer.
- Web UI: GET /
- Scan API: POST /api/scan (accepts package.json, requirements.txt, Cargo.toml)
- OpenAPI: GET /openapi.json
- Skill doc: GET /SKILL.md
`;

const OPENAPI_JSON = {
  openapi: "3.0.3",
  info: { title: "OSV Blast API", version: "0.1.0" },
  paths: {
    "/api/scan": {
      post: {
        summary: "Scan a dependency manifest against OSV.dev",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["manifest"],
                properties: {
                  type: { type: "string", enum: ["auto", "package.json", "requirements.txt", "Cargo.toml"] },
                  manifest: { type: "string" },
                },
              },
            },
          },
        },
        responses: { "200": { description: "Scan results" }, "400": { description: "Invalid manifest" } },
      },
    },
    "/health": { get: { summary: "Health check", responses: { "200": { description: "OK" } } } },
  },
};

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type",
        },
      });
    }

    if (request.method === "GET" && url.pathname === "/") return textRes(HTML_PAGE, "text/html; charset=utf-8");
    if (request.method === "GET" && url.pathname === "/health") return jsonRes({ ok: true, service: "osvblast" });
    if (request.method === "GET" && url.pathname === "/SKILL.md") return textRes(SKILL_MD, "text/markdown; charset=utf-8");
    if (request.method === "GET" && url.pathname === "/llms.txt") return textRes(LLMS_TXT, "text/plain; charset=utf-8");
    if (request.method === "GET" && url.pathname === "/openapi.json") return jsonRes(OPENAPI_JSON);

    if (request.method === "POST" && url.pathname === "/api/scan") {
      const t0 = Date.now();
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonRes({ error: "Invalid JSON body" }, 400);
      }

      const pkgs = parseManifest(body?.type || "auto", body?.manifest || "");
      if (pkgs.length === 0) {
        return jsonRes({ error: "No valid dependencies found. Provide package.json, requirements.txt, or Cargo.toml." }, 400);
      }

      try {
        const batchRes = await fetch(OSV_BATCH_URL, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            queries: pkgs.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })),
          }),
          signal: AbortSignal.timeout(8000),
        });
        if (!batchRes.ok) {
          return jsonRes({ error: `OSV.dev upstream returned ${batchRes.status}` }, 502);
        }
        const batchData = await batchRes.json();
        const rawPairs = [];
        const uniqueIds = new Set();
        (batchData.results || []).forEach((r, idx) => {
          const pkg = pkgs[idx];
          for (const v of r.vulns || []) {
            rawPairs.push({ pkg, id: v.id });
            if (uniqueIds.size < 25) uniqueIds.add(v.id);
          }
        });

        const vulnMap = new Map();
        await Promise.allSettled(
          Array.from(uniqueIds).map(async (id) => {
            const vr = await fetch(`${OSV_VULN_URL}/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(5000) });
            if (vr.ok) vulnMap.set(id, await vr.json());
          })
        );

        const findings = rawPairs.slice(0, 50).map(({ pkg, id }) => {
          const full = vulnMap.get(id) || { id };
          const info = extractSeverityAndFix(full, pkg.name);
          return { package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem, ...info };
        });

        return jsonRes({ packagesScanned: pkgs.length, durationMs: Date.now() - t0, findings });
      } catch (err) {
        return jsonRes({ error: `Upstream OSV.dev request failed: ${err?.message || "timeout"}` }, 502);
      }
    }

    return jsonRes({ error: "Not found" }, 404);
  },
};
