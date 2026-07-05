package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"js-analyser-go/pkg/console"
	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/version"
)

type htmlStats struct {
	JSFiles    int     `json:"js_files"`
	TotalLines int     `json:"total_lines"`
	Secrets    int     `json:"secrets"`
	Vulns      int     `json:"vulns"`
	Endpoints  int     `json:"endpoints"`
	Network    int     `json:"network"`
	Duration   float64 `json:"duration"`
}

type htmlDashboardData struct {
	ToolName string          `json:"tool_name"`
	Version  string          `json:"version"`
	Target   string          `json:"target"`
	Scanned  string          `json:"scanned"`
	Status   string          `json:"status"`
	Stats    htmlStats       `json:"stats"`
	Findings []reportFinding `json:"findings"`
}

// writeHTML renders a self-contained dark-theme dashboard (report.html):
// stat cards, category tabs, and a search box, entirely inline CSS/JS with
// zero external requests. Every finding field is inserted via textContent
// on the client side (never innerHTML) since finding content comes from
// arbitrary scanned JavaScript and must never be interpreted as markup —
// the one exception is the embedded JSON data blob itself, which relies on
// encoding/json's default HTML-escaping of "<", ">", "&" to stay inert
// inside a <script> tag.
func (eng *Engine) writeHTML(result *models.ScanResult) error {
	data := htmlDashboardData{
		ToolName: version.Name,
		Version:  version.Version,
		Target:   result.Target,
		Scanned:  result.Metadata.Completed,
		Status:   result.Metadata.Status,
		Stats: htmlStats{
			JSFiles:    result.Statistics.JSFiles,
			TotalLines: result.Statistics.TotalLines,
			Secrets:    len(result.Secrets),
			Vulns:      len(result.Vulns),
			Endpoints:  len(result.Endpoints),
			Network:    len(result.Network),
			Duration:   result.Statistics.ScanTime,
		},
		Findings: buildReportFindings(result),
	}

	// json.Marshal HTML-escapes '<', '>' and '&' in string values by default
	// (unlike a raw json.Encoder with SetEscapeHTML(false)) — that default
	// is exactly what keeps a "</script>" inside scanned JS context text
	// from breaking out of the <script> block below.
	dataJSON, err := json.Marshal(data)
	if err != nil {
		return err
	}

	html := strings.Replace(htmlTemplate, "/*__BYAKUGAN_DATA__*/", string(dataJSON), 1)

	path := filepath.Join(eng.RunDir, "report.html")
	if err := os.WriteFile(path, []byte(html), 0644); err != nil {
		return err
	}
	console.PrintStep(fmt.Sprintf("Generated HTML dashboard: %s", path), "+")
	return nil
}

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Byakugan Scan Report</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  :root {
    --bg: #0d1117;
    --card-bg: #161b22;
    --border: #30363d;
    --text: #c9d1d9;
    --muted: #8b949e;
    --accent: #58a6ff;
    --high: #f85149;
    --medium: #d29922;
    --low: #58a6ff;
    --info: #8b949e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    padding: 24px;
  }
  .mono { font-family: 'SFMono-Regular', Consolas, Menlo, monospace; font-size: 13px; }
  header { margin-bottom: 24px; }
  header h1 { margin: 0 0 4px 0; font-size: 22px; }
  header .meta { color: var(--muted); font-size: 13px; }
  .status-badge {
    display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px;
    font-weight: 600; margin-left: 8px; vertical-align: middle;
  }
  .status-completed { background: #23863633; color: #3fb950; }
  .status-interrupted { background: #d2992233; color: var(--medium); }

  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .card .n { font-size: 26px; font-weight: 700; }
  .card .l { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }

  .controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    margin-bottom: 14px;
  }
  .tabs { display: flex; gap: 6px; flex-wrap: wrap; }
  .tab {
    background: var(--card-bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 6px 12px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 13px;
  }
  .tab.active { background: var(--accent); border-color: var(--accent); color: #0d1117; font-weight: 600; }
  #search {
    background: var(--card-bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 7px 10px;
    border-radius: 6px;
    font-size: 13px;
    flex: 1;
    min-width: 180px;
  }
  #shown-count { color: var(--muted); font-size: 12px; margin-left: auto; }

  .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th { color: var(--muted); font-weight: 600; position: sticky; top: 0; background: var(--card-bg); }
  td.detail { max-width: 480px; overflow: hidden; text-overflow: ellipsis; }
  tr:hover td { background: #1c2129; }

  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }
  .badge-high { background: #f8514933; color: var(--high); }
  .badge-medium { background: #d2992233; color: var(--medium); }
  .badge-low { background: #58a6ff33; color: var(--low); }
  .badge-info { background: #8b949e33; color: var(--info); }

  footer { margin-top: 20px; color: var(--muted); font-size: 12px; }
  footer a { color: var(--accent); }
</style>
</head>
<body>

<header>
  <h1 id="title"></h1>
  <div class="meta">
    <span id="target"></span> &middot; scanned <span id="scanned"></span>
    <span id="status" class="status-badge"></span>
  </div>
</header>

<div class="cards" id="cards"></div>

<div class="controls">
  <div class="tabs" id="tabs"></div>
  <input id="search" type="text" placeholder="Search file, type, or detail...">
  <span id="shown-count"></span>
</div>

<div class="table-wrap">
  <table>
    <thead>
      <tr><th>Severity</th><th>Category</th><th>Type</th><th>Location</th><th>Detail</th></tr>
    </thead>
    <tbody id="findings-body"></tbody>
  </table>
</div>

<footer>Generated by <span id="footer-tool"></span></footer>

<script>
var DATA = /*__BYAKUGAN_DATA__*/;

function el(tag, cls, text) {
  var e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}

function renderHeader() {
  document.getElementById('title').textContent = DATA.tool_name + ' v' + DATA.version + ' — Scan Report';
  document.getElementById('target').textContent = DATA.target;
  document.getElementById('scanned').textContent = DATA.scanned;
  var status = document.getElementById('status');
  status.textContent = DATA.status;
  status.className = 'status-badge status-' + DATA.status;
  document.getElementById('footer-tool').textContent = DATA.tool_name + ' v' + DATA.version;
}

function renderCards() {
  var cards = [
    ['Secrets', DATA.stats.secrets],
    ['Vulnerabilities', DATA.stats.vulns],
    ['Endpoints', DATA.stats.endpoints],
    ['Network', DATA.stats.network],
    ['JS Files', DATA.stats.js_files],
    ['Duration (s)', DATA.stats.duration.toFixed(2)]
  ];
  var container = document.getElementById('cards');
  cards.forEach(function (c) {
    var card = el('div', 'card');
    card.appendChild(el('div', 'n', String(c[1])));
    card.appendChild(el('div', 'l', c[0]));
    container.appendChild(card);
  });
}

var CATEGORIES = ['all', 'secret', 'vuln', 'endpoint', 'network'];
var state = { category: 'all', search: '' };

function renderTabs() {
  var container = document.getElementById('tabs');
  CATEGORIES.forEach(function (cat) {
    var btn = el('button', 'tab' + (cat === 'all' ? ' active' : ''), cat === 'all' ? 'All' : cat + 's');
    btn.setAttribute('data-category', cat);
    btn.addEventListener('click', function () {
      document.querySelectorAll('.tab').forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      state.category = cat;
      renderRows();
    });
    container.appendChild(btn);
  });
}

function renderRows() {
  var tbody = document.getElementById('findings-body');
  tbody.innerHTML = '';
  var q = state.search.toLowerCase();
  var shown = 0;

  DATA.findings.forEach(function (f) {
    if (state.category !== 'all' && f.category !== state.category) return;
    var haystack = (f.title + ' ' + f.file + ' ' + f.detail).toLowerCase();
    if (q && haystack.indexOf(q) === -1) return;
    shown++;

    var tr = el('tr');
    var tdSev = el('td');
    tdSev.appendChild(el('span', 'badge badge-' + f.severity, f.severity.toUpperCase()));
    tr.appendChild(tdSev);
    tr.appendChild(el('td', null, f.category));
    tr.appendChild(el('td', null, f.title));
    tr.appendChild(el('td', 'mono', f.file + ':' + f.line));
    tr.appendChild(el('td', 'mono detail', f.detail));
    tbody.appendChild(tr);
  });

  document.getElementById('shown-count').textContent = shown + ' / ' + DATA.findings.length + ' findings';
}

document.getElementById('search').addEventListener('input', function (e) {
  state.search = e.target.value;
  renderRows();
});

renderHeader();
renderCards();
renderTabs();
renderRows();
</script>
</body>
</html>
`
