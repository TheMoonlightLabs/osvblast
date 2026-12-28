# OSV Blast — Dependency & CVE Blast-Radius Explorer

**Live App:** [https://app-osvblast.sorcora.com](https://app-osvblast.sorcora.com)

Zero-install interactive OSV.dev dependency & CVE blast-radius explorer. Paste `package.json`, `requirements.txt`, or `Cargo.toml` (or click one of 3 built-in samples) to visualize severity distribution, fixable vs. unfixable CVEs, exact upgrade commands, and export **SARIF 2.1.0** or **Markdown** reports in `<10s`.

## Features
- **Live OSV.dev Batch Scanning:** Queries `https://api.osv.dev/v1/querybatch` and hydrates top advisories (`/v1/vulns/:id`) with CVE aliases and upstream `fixed` versions.
- **Interactive SVG Matrix:** Visualizes Critical / High / Medium / Low / Fixable counts.
- **One-Click Exports:** Download `osvblast-report.sarif.json` (SARIF 2.1.0) or copy a Markdown table.
- **Dual-Audience Endpoints:**
  - `GET /` — Interactive Web UI
  - `POST /api/scan` — JSON API (`{"type": "auto|package.json|requirements.txt|Cargo.toml", "manifest": "..."}`)
  - `GET /SKILL.md` — Agent skill specification
  - `GET /llms.txt` — LLM discovery summary
  - `GET /openapi.json` — OpenAPI 3.0 spec
  - `GET /health` — Health check

## Quick CLI / CI Usage
```bash
curl -sS -X POST https://app-osvblast.sorcora.com/api/scan \
  -H "content-type: application/json" \
  -d '{"type":"package.json","manifest":"{\"dependencies\":{\"lodash\":\"4.17.20\"}}"}' | jq .
```

## Local Tests
```bash
node test_worker.mjs
```
