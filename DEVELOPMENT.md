# Developing Byakugan

This is the internals doc: architecture, extension points, performance notes, and the current roadmap. For CLI usage and installation, see [README.md](README.md).

## Contents

1. [Design principles](#design-principles)
2. [Project layout](#project-layout)
3. [Core concepts](#core-concepts)
4. [Request lifecycle](#request-lifecycle)
5. [How to add a new scanner](#how-to-add-a-new-scanner)
6. [How to add a new output format](#how-to-add-a-new-output-format)
7. [Performance notes and known bottlenecks](#performance-notes-and-known-bottlenecks)
8. [Network hardening internals](#network-hardening-internals)
9. [Build, vet, and test workflow](#build-vet-and-test-workflow)
10. [Versioning and branding](#versioning-and-branding)
11. [Known gaps and roadmap](#known-gaps-and-roadmap)

---

## Design principles

These aren't arbitrary style preferences — each one exists because an earlier version of this tool broke without it:

1. **Never operate on a full "line" for content.** A minified JS bundle is frequently a single multi-megabyte "line" (no newlines). Any code that does `doc.Lines[n]` and then runs further string operations on it (`strings.Contains`, `strings.Split`, regex, etc.) is doing O(file size) work *per match*, which is exactly what made the original vulnerability scanner unusable on large files. Every scanner instead works from a byte offset into `doc.Text` and uses `doc.Snippet(offset, radius)` (bounded, cheap) whenever it needs surrounding context. `doc.GetLineNumber(offset)` (binary search) is the only cheap thing you're allowed to pull out of line structure.
2. **Bound every wildcard.** Regexes that need to capture "the rest of an expression" use `{1,150}?`-style bounded repetition, never open `.*?`/`[^'"]+?`. Go's RE2 engine is immune to catastrophic backtracking, but an unbounded quantifier can still mean scanning enormous spans of a huge single-line file per match attempt.
3. **Cheap anchor, expensive check only on a match.** The vulnerability scanner locates a trigger keyword with a fast, simple regex, then only runs argument-extraction/dynamic-value logic on a small window right after that anchor — not a single complex regex trying to do both jobs over the whole file at once. This is the same "coarse filter, then fine match" idea tools like ripgrep/semgrep use.
4. **Everything is resumable and interruptible.** Any new scanner or long-running step should cooperate with `context.Context` cancellation and report progress per unit of work — see [Core concepts](#core-concepts).
5. **Zero external dependencies.** The whole tool builds from the Go standard library. Think hard before reaching for a third-party package; it changes the install story and the "single static binary" pitch.

---

## Project layout

```
cmd/js-analyser/main.go        CLI entrypoint: flag parsing, arg reordering, stdin targets, signal handling
pkg/
├── version/          Name/Version/Author/Description/Quote/Banner constants
├── console/          ANSI colors, step/progress printing (Out is swappable for stdout/stderr routing)
├── models/           JSDocument (raw text + line index + Snippet), the ScanResult/Secret/Endpoint/... JSON schema
├── httpclient/       Shared HTTP client: UA, cookie jar, proxy, politeness delay, retry+backoff
├── crawler/          BFS site crawler (script tags, import maps, inline loaders) → discovers JS URLs
├── downloader/       Concurrent (16-way) download of discovered JS URLs
├── scanners/
│   ├── scanner.go        Scanner interface + RunContext (progress/cancellation/resume)
│   ├── secrets/           Regex + Shannon-entropy secret detection
│   ├── endpoints/         Route/endpoint extraction + curl template generation
│   ├── network/           IP/URL/internal-hostname extraction
│   └── vulns/             Anchor+window vulnerability heuristics (SSRF, XSS, SQLi, ...)
└── core/
    ├── engine.go          Orchestrator: crawl/download → scan → write reports → checkpoint
    ├── checkpoint.go      Resume-state load/save
    ├── report.go          Shared reportFinding normalizer + Markdown + SARIF writers
    ├── html_report.go     Self-contained dashboard (report.html) writer
    └── llmcontext.go      Enclosing-block extraction + llm_context.md writer
schema.json             Static tool-calling manifest (input/output JSON Schema) for LLM function-calling
```

---

## Core concepts

### `models.JSDocument` (`pkg/models/document.go`)

Built once per file (local or downloaded) via `NewJSDocument`/`JSDocumentFromFile`. Holds:
- `Text string` — the raw file content, the only thing scanners should run regexes/searches against.
- `Lines []string` — present for cases that genuinely need whole-line semantics (there are very few; think twice before adding a new one).
- `LineOffsets []int` — precomputed line-start byte offsets, enabling `GetLineNumber(charIndex)` via binary search (`sort.Search`), O(log lines).
- `Snippet(charIndex, radius) string` — bounded slice of `Text` centered on an offset. **This is the method almost everything should use** instead of `Lines[n]`.
- `Minified bool` — heuristic (average line length > 500 bytes) used for reporting only; scanners must be safe regardless of this flag, not branch on it.

### `scanners.Scanner` interface (`pkg/scanners/scanner.go`)

```go
type Scanner interface {
    Name() string
    Scan(documents []*models.JSDocument, rc RunContext) interface{}
}
```

`RunContext` bundles everything a scanner needs beyond the document list:

| Field/Method | Purpose |
|---|---|
| `Ctx context.Context` | Cancellation signal (Ctrl+C). Check via `rc.Cancelled()`. |
| `rc.Cancelled() bool` | Stop picking up new documents; let in-flight work finish. |
| `rc.Done(sha256) bool` | This document was already scanned by this scanner in a prior, interrupted run — skip it. |
| `rc.MarkDone(sha256)` | Call once a document is genuinely finished (not on the skip/cancel branches) — this is what gets checkpointed. |
| `rc.OnProgress()` | Call once per document handled (done, skipped, or cancelled) — drives the aggregate progress bar. |

The standard per-document loop shape (see any scanner for the concrete version):

```go
for _, doc := range documents {
    if rc.Done(doc.SHA256) {
        rc.MarkDone(doc.SHA256)
        rc.OnProgress()
        continue
    }
    if rc.Cancelled() {
        rc.OnProgress()
        continue
    }
    // ... do the actual work ...
    rc.MarkDone(doc.SHA256)
    rc.OnProgress()
}
```

`vulns.Scan` additionally fans this loop out across a small worker pool (`runtime.NumCPU()`-bounded) since its per-document cost is the highest of the four — see [Performance notes](#performance-notes-and-known-bottlenecks).

### `core.Engine` (`pkg/core/engine.go`)

Constructed via `NewEngine(Config)` (a struct, not positional args — the option count long ago exceeded what a constructor signature should carry) and run via `Run(ctx)`. Owns:
- **`ProjectDir`** — stable identity for a target (e.g. `Scan_myapp.js/` or `Project_example.com/`). Used for the checkpoint file and, for remote targets, the downloaded `js/` cache. Never changes across repeated runs of the same target.
- **`RunDir`** — a fresh timestamped subfolder of `ProjectDir` created per invocation (`ProjectDir/2026-07-04_16-00-37/`), where every report file actually gets written. Resuming an interrupted run reuses the *same* `RunDir` (carried in the checkpoint) instead of minting a new one. This is what makes "re-scan the same target" non-destructive — see the README's "Output layout" section for the concrete directory tree.

### Checkpoint / resume (`pkg/core/checkpoint.go`)

`.scan_state.json` inside `ProjectDir` (not `RunDir`) records, per scanner name, which document SHA256s are already done, plus the partial `ScanResult` so far, plus the `RunDir` to resume into. `loadCheckpoint(projectDir, target)` returns `nil` if there's nothing to resume or the target string doesn't match (a project dir shared by two different targets — rare, but possible with `-d` — won't cross-contaminate resume state). On a clean (non-interrupted) completion, the checkpoint is deleted.

---

## Request lifecycle

1. `main.go` parses flags (reordered so flags work before *or* after the positional target — the stdlib `flag` package normally stops at the first non-flag token), resolves the target (local path vs. URL vs. stdin-piped list), and resolves the project directory.
2. `Engine.Run(ctx)`:
   - **Local mode**: `filepath.WalkDir` collects `.js`/`.mjs` files, builds a `JSDocument` per file.
   - **Remote mode**: `crawler.Crawl` (BFS over script tags / import maps / inline loaders) discovers JS URLs across all targets (positional + stdin), then `downloader.DownloadAll` fetches them concurrently (16-way semaphore).
   - Loads any existing checkpoint, resolves `RunDir`.
   - Dispatches the four scanners as goroutines, each given a `RunContext` wired to a shared progress counter and per-scanner "already done" set.
   - Aggregates findings into a `models.ScanResult`, applies the severity filter to vulns.
   - Writes the primary format (`json`/`ndjson`/`markdown`/`sarif`), the HTML dashboard (unless `--no-html`), optionally `request_templates.sh` and `llm_context.md`.
   - Saves or deletes the checkpoint depending on whether `ctx` was cancelled mid-run.

---

## How to add a new scanner

1. Create `pkg/scanners/yourscanner/yourscanner.go`. Define a struct + `NewYourScanner()` constructor + `Name() string` + `Scan(documents []*models.JSDocument, rc scanners.RunContext) interface{}`.
2. Follow the per-document loop shape from [Core concepts](#core-concepts) — `rc.Done`/`rc.Cancelled`/`rc.MarkDone`/`rc.OnProgress` on every document, no exceptions, or resume and progress reporting silently break for your scanner.
3. If your scanner needs "argument after a keyword" style extraction (like SSRF/SQLi in `vulns.go`), copy the anchor-then-window pattern: a cheap trigger regex, then `doc.Text[matchEnd : matchEnd+windowSize]`, then a bounded parse of that window. Don't run a complex regex over the whole `doc.Text`.
4. Add a corresponding finding type to `pkg/models/models.go` (with proper `json` tags) and a field on `ScanResult`.
5. Register it in `pkg/core/engine.go`'s `allScanners` slice, and add a `case "yourscanner":` in the results-aggregation switch inside `Run`.
6. Add it to `buildReportFindings` in `pkg/core/report.go` so it shows up in Markdown/SARIF/HTML automatically.
7. Update `schema.json`'s `output_schema` and the `types` enum in both `schema.json` and `main.go`'s `-t/--types` flag description.

## How to add a new output format

All three human-facing formats (`report.go`'s Markdown/SARIF, `html_report.go`'s dashboard) build on the same `buildReportFindings(result) []reportFinding` normalizer — a flattened, severity-sorted view over the four finding arrays. To add a new format:

1. Write `func (eng *Engine) writeYourFormat(result *models.ScanResult) error` in a new `pkg/core/yourformat.go`, using `buildReportFindings` as the data source.
2. Decide whether it writes to a fixed filename in `eng.RunDir` (like Markdown/HTML do) or should honor `eng.OutputFile` (like NDJSON/SARIF do, so `-o` overrides it). Fixed-name formats should also be reflected in `resultsPath()` if you want the closing "Results written to" summary line to be accurate.
3. Add the case to the `switch eng.Format` block in `Run()`, and to the `--format` flag's description in `main.go`.

If your embedded content might include text from arbitrary scanned JavaScript (finding context, matched values, file paths), remember [html_report.go](pkg/core/html_report.go)'s rule: render via `textContent`, never `innerHTML`, and if you embed a JSON blob into a `<script>` tag, rely on `encoding/json`'s default HTML-escaping (don't disable it with `SetEscapeHTML(false)`) — otherwise a `</script>` sitting in scanned JS content can break out of the tag.

---

## Performance notes and known bottlenecks

Measured against a real 10.4MB / ~175K-line production bundle (all four scanners, single file):

| Scanner | Time | Why |
|---|---|---|
| secrets | ~5.8s | Runs **15 separate full-file regex passes**, one per pattern in `patterns.go`. This is the current bottleneck. |
| vulns | ~5.4s | Anchor+window per heuristic, parallelized across documents. |
| endpoints | ~2.7s | Five regex passes, snippet-bounded param extraction. |
| network | ~1.5s | Two regex passes (URL, IP). |

**Open optimization**: the secrets scanner's O(patterns × file size) cost is the next legitimate target, unlike vulns' old bug (unbounded wildcards + full-line context) it isn't a correctness bug — it's an architectural cost. Two viable approaches, neither implemented yet:
- A cheap combined literal pre-filter (e.g. one `strings.Contains`/simple regex checking for *any* pattern's distinctive substring) before running each pattern's full regex, skipping patterns that can't possibly match.
- Fan out the 15 patterns across a small worker pool per document (mirrors what `vulns.Scan` already does across documents) — most effective when there are few, very large documents (exactly the minified-bundle case), since per-document parallelism alone doesn't help when there's only one huge file.

**Historical bug, fixed** (worth understanding so it doesn't regress): the vulnerability scanner used to pull `doc.Lines[lineno-1]` for context on every match. For a minified file, `Lines[0]` can be the *entire file* — so every match triggered an O(file size) string operation, and with many matches this dominated runtime far more than the regex engine itself did. The fix was `doc.Snippet()` plus the anchor+window rewrite (see `pkg/scanners/vulns/vulns.go`). Any new scanner that reaches for `doc.Lines[n]` for content (not just line numbers) is reintroducing this exact class of bug.

---

## Network hardening internals

`pkg/httpclient` is the single shared client used by both `crawler` and `downloader`:
- Realistic Chrome User-Agent by default (overridable via `--user-agent`) plus `Accept`/`Accept-Language` headers.
- A `cookiejar.Jar` so WAF "challenge passed" cookies persist across requests within a scan.
- `--proxy` wires into `http.Transport.Proxy` (Burp/mitmproxy).
- `--delay` applies a politeness delay with ~33% jitter before every request.
- Automatic retry with exponential backoff on `429`/`5xx`, honoring a numeric `Retry-After` header when present, capped at `MaxRetries` (default 3) and 30s backoff.
- All requests are built with `http.NewRequestWithContext(ctx, ...)`, so cancellation (Ctrl+C) stops in-flight retries/backoff sleeps promptly.

If you need to add another anti-blocking mechanism (custom headers, auth tokens, scope allowlisting), it belongs here, not duplicated into `crawler.go`/`downloader.go`.

---

## Build, vet, and test workflow

```bash
go build -o byakugan ./cmd/js-analyser
go vet ./...
```

**There is currently no automated test suite.** This is the single biggest OSS-credibility gap in the project. If you're picking up testing work, prioritize in this order:
1. A true-positive/false-positive corpus for `secrets` and `vulns` (the two regex-heavy, false-positive-prone scanners) — this is what "we test our own detectors" looks like for a security tool.
2. A round-trip test for checkpoint save → load → resume (skip-already-done + merge-findings behavior) — this logic is easy to silently break during refactors.
3. A regression test asserting no scanner ever touches `doc.Lines[n]` for content on a synthetic single-huge-line input within a time budget (guards the core design principle above).
4. HTML dashboard: a test that a `context` value containing `</script>` survives round-trip through `writeHTML` without breaking the page (guards the JSON-escaping assumption in html_report.go).

## Versioning and branding

`pkg/version` is the single source of truth for `Name`, `Version`, `Author`, `Description`, `Quote`, and the startup `Banner`. `engine.go` and `main.go`'s `--version` flag both read from it — don't hardcode the version string anywhere else. Bump `Version` there for releases.

## Known gaps and roadmap

### Tier 1 "Force Multipliers" — DELIVERED

- **Source map parsing** — `pkg/sourcemap` (v3 JSON + base64-VLQ decode + `OriginalPosition`); findings resolve to original source via `JSDocument.Origin()`.
- **Webpack/Vite chunk discovery** — `pkg/crawler/chunks.go` reconstructs lazy-loaded chunk URLs from the bundler runtime.
- **Automation trio** — deterministic finding IDs (`pkg/models/fingerprint.go`), `--baseline` diff, `--fail-on` exit-code gate (exit 2), SARIF `partialFingerprints`.
- **Config file** — `pkg/config` (JSON; TOML deliberately avoided to keep zero-dep), `--config` + auto-detected `byakugan.json`, custom secret patterns merged via `secrets.NewSecretScanner(extra)`.
- **Secret verification** — `pkg/scanners/secrets/verify.go`, `--verify`, live checks for GitHub/Slack/Stripe; `Secret.Verified` populated. Add a validator by registering a `Validator` in the `validators` map (only for single-token secrets with an unambiguous check endpoint — paired-key secrets like AWS are intentionally excluded).
- Unit tests exist for `sourcemap`, `crawler`, `models` (fingerprint/baseline/fail-on), `config`, and `secrets`.

### Still open

- **AST-based scanning** — would reduce false positives on vulnerability sinks further than the anchor+window heuristic can, at the cost of the zero-dependency pitch (any real JS parser is a dependency). Scope as optional/vendored, not a hard requirement. (Tier 3.)
- **Secrets scanner optimization** (see [Performance notes](#performance-notes-and-known-bottlenecks)) — now the biggest per-scan cost; 15 full-file regex passes.
- **No CI workflow, no LICENSE file** — tests now exist, but there's no CI runner wiring or license; both block a "professional OSS" claim.
- **GitHub Action + GoReleaser** — the install story is still "clone and `go build`"; cross-platform release binaries + a composite Action are the two things that most affect adoption.
- **Tier 2 detection depth** (from the earlier gap analysis): expanded secret ruleset (Firebase/GCP/Azure), `postMessage`/DOM-source→sink XSS, more secret validators.
