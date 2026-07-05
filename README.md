# Byakugan

> *"Even in the deepest shadows of minified code, nothing stays hidden."*

```
        .-""""""-.
      /   O    O   \        B Y A K U G A N
     |      __       |      All-Seeing JS Reconnaissance Engine
      \   '----'    /
        '-........-'
```

**Byakugan** (formerly `js-analyser-go`) is a fast, zero-dependency JavaScript reconnaissance and static analysis engine, written in Go. It crawls a target (or reads a local file/directory), pulls in every JavaScript file it can find, and scans it for hardcoded secrets, discoverable API endpoints, network indicators, and vulnerability heuristics — turning a pile of minified production JS into an actionable report in seconds.

* **Version:** 1.0.0
* **Author:** naruto

---

## Performance

* **Up to 50x faster** than the original Python implementation: CPU-bound static scanning takes milliseconds, even on large (60MB+) minified JS files.
* **Bounded, anchor-based matching**: vulnerability heuristics locate a trigger keyword with a cheap regex, then inspect only a small bounded window around it — no scanner ever operates on a full "line," which for minified bundles can be the entire multi-megabyte file.
* **Concurrent by default**: downloading, scanning, and per-document work within the heaviest scanner are all parallelized across goroutines.
* **Zero dependencies**: compiles into a single standalone binary. No runtime, virtual environment, or package manager required.

---

## Installation

### Prerequisites
* Go 1.20 or higher.

### Build
From the root of this project, run:
```bash
go build -o byakugan ./cmd/js-analyser
```

---

## Usage

```bash
byakugan <target> [options]
```

Flags can be placed before or after the target.

### Core options

* **`-l` / `--local`**: Force scanning target as a local directory or file path.
* **`-t` / `--types <scanners>`**: Comma-separated list of scanners to run (`secrets`, `endpoints`, `network`, `vulns`).
* **`-s` / `--severity <level>`**: Minimum vulnerability severity level to report (`info`, `low`, `medium`, `high`).
* **`-d` / `--dir <path>`**: Project directory to store downloaded files and reports (prompts if omitted).
* **`-o` / `--output <file>`**: Path to save the primary findings file (defaults to `<project_dir>/scan.json`).
* **`--version`**: Print name, version, description, and author, then exit.

### Output formats

* **`--format <json|ndjson|markdown|sarif>`**: Primary findings format.
  * `json` (default) — full structured `scan.json`.
  * `ndjson` — one finding per line on stdout (and `scan.ndjson`), for `jq`-style pipelines.
  * `markdown` — a structured summary table written to `report.md`.
  * `sarif` — SARIF 2.1.0 (`results.sarif`), uploadable directly to GitHub Code Scanning, GitLab Security, or DefectDojo.
* **`report.html`** is always generated in addition to the above — a self-contained, dark-theme dashboard with stat cards, category tabs, and a search box. Pass **`--no-html`** to skip it.

### Pipeline / recon integrations

* **Stdin piping**: `cat targets.txt | byakugan` (no positional target needed) chains with tools like `gau`, `katana`, or `subfinder` that emit URLs on stdin — mix page URLs and direct `.js` URLs freely.
* **`--generate-curls`**: Also writes `request_templates.sh` — one ready-to-run `curl` command per discovered endpoint, with placeholder auth header and query params.
* **`--llm-context`**: Also writes `llm_context.md` — the enclosing code block (up to ~50 lines) around each secret/vulnerability finding, formatted for pasting straight into an LLM prompt instead of the whole file.
* **`schema.json`** (repo root): a tool-calling manifest describing this CLI's inputs/outputs as JSON Schema, for LLM function-calling / agent frameworks.

### Automation & CI

* **`--fail-on <severity>`**: Exit with code **2** if any vulnerability (by severity) or secret (by confidence) meets or exceeds `info|low|medium|high` — lets a scan gate a CI build. (Exit codes: `0` clean, `1` runtime error, `2` findings gate tripped, `130` interrupted.)
* **`--baseline <scan.json>`**: Report only findings that are *new* relative to a prior scan — for CI (don't re-fail on accepted findings) and continuous monitoring (alert only on new). Findings are matched by a deterministic SHA-256 `id` fingerprint, also present on every finding in the JSON output and emitted as SARIF `partialFingerprints` for cross-commit tracking in GitHub Code Scanning.
* **`--config <path>`**: Load extra secret signatures from a JSON config (auto-detects `./byakugan.json`). Update rules without recompiling:
  ```json
  { "secret_patterns": [ { "name": "acme_internal_key", "regex": "INTERNAL-[A-Z]{3}-[0-9a-f]{16}", "confidence": 90 } ] }
  ```
* **`--verify`**: Actively verify discovered secrets against their provider API (GitHub, Slack, Stripe) via live network calls. Only keys confirmed live are marked `verified: true` — turning a wall of maybe-secrets into a triaged list of real ones. Off by default (opt-in, since it makes third-party calls).

### Coverage (source maps & SPA chunks)

* **Source maps**: when a `.js.map` is found (inline `data:` URI, declared `sourceMappingURL`, or a sibling file), findings are reported against the **original** TypeScript/ES source path and line instead of the minified column — dramatically easier to triage.
* **Webpack/Vite chunk discovery**: the crawler reconstructs lazy-loaded chunk URLs from the bundler runtime's chunk map, so it scans the whole SPA rather than just the entry scripts.

### Network hardening

* **`--user-agent <string>`**: Custom User-Agent for crawling/downloading (default: a recent Chrome UA).
* **`--proxy <url>`**: Route crawling/downloading through an upstream proxy, e.g. `http://127.0.0.1:8080` (Burp/mitmproxy).
* **`--delay <ms>`**: Politeness delay (plus jitter) before each request, and automatic retry-with-backoff on `429`/`5xx` (honoring `Retry-After`), to avoid WAF/rate-limit blocks.

### Resilience

* **Graceful interrupt**: Ctrl+C stops cleanly — in-flight work finishes, whatever findings exist are written to disk (`metadata.status: "interrupted"`), and a checkpoint is saved.
* **Resume**: re-running the same command against the same project directory picks up from that checkpoint instead of rescanning from scratch.

### Output layout

Each target gets its own stable project directory (derived from the target's host or local file/folder name), and **every run within that project gets its own timestamped subfolder** — re-scanning the same target never overwrites a previous scan:

```
Scan_myapp.js/                     <- stable per-target project dir
├── .scan_state.json               <- resume checkpoint (only present if the last run was interrupted)
├── 2026-07-04_16-00-37/           <- run 1
│   ├── scan.json
│   └── report.html
└── 2026-07-04_16-05-12/           <- run 2 (nothing from run 1 was touched)
    ├── scan.json
    └── report.html
```

For remote targets, the project dir also holds `js/` — the downloaded JS cache, reused across runs so re-scanning doesn't re-fetch everything (you'll be prompted to reuse or refetch). An interrupted run's resume continues writing into its *original* timestamped folder rather than starting a new one.

### Examples

```bash
# Scan a remote URL (downloads JS and scans)
byakugan https://example.com

# Scan a local folder directly
byakugan /path/to/js/src

# Run secrets scanner only
byakugan /path/to/js/src -t secrets

# Chain from a recon pipeline, get NDJSON on stdout
cat urls.txt | byakugan --format ndjson | jq 'select(.category=="secret")'

# CI: upload SARIF to GitHub Code Scanning
byakugan /path/to/js/src --format sarif -o results.sarif

# Generate an LLM-ready context pack alongside curl PoCs
byakugan https://example.com --llm-context --generate-curls
```

---

## Developing Byakugan

See [DEVELOPMENT.md](DEVELOPMENT.md) for architecture, how to add a new scanner or output format, performance/optimization notes, and the current roadmap.
