package vulns

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/scanners"
)

// windowSize bounds how far past a trigger keyword we look for its argument.
// Real call arguments/redirect targets never legitimately run longer than
// this, so capping it turns "scan the rest of the file" into "scan ~200
// chars" for every candidate — the key fix for slow scans on minified
// bundles, which are often a single multi-megabyte "line".
const windowSize = 200

// contextRadius bounds the stored finding snippet for the same reason:
// doc.Lines[n] can be the entire file for minified input, so findings must
// never embed a full line as "context".
const contextRadius = 80

// Trigger regexes only locate the call/assignment site itself — no argument
// capture, no unbounded wildcards — so the (relatively) expensive "is this
// argument dynamic" check only ever runs on a small bounded window right
// after a real hit, instead of a full-document regex pass per heuristic.
var (
	ssrfAnchorRe      = regexp.MustCompile(`(?i)\b(fetch|axios|request|http\.request)\s*\(`)
	xssSinkRe         = regexp.MustCompile(`(?i)\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval)\b`)
	sqliAnchorRe      = regexp.MustCompile(`(?i)\b(?:db|conn|connection|sequelize|prisma|client)\.(?:query|execute|raw|execute_query)\s*\(`)
	sqliKeywordRe     = regexp.MustCompile(`(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|AND|OR)\b`)
	redirectAnchorRe  = regexp.MustCompile(`(?i)\b(?:window\.)?location\.(?:href|assign|replace)\s*(=|\()`)
	weakCryptoRe      = regexp.MustCompile(`(?i)\b(md5|sha1|rc4|des)\b|\bcreateHash\s*\(\s*['"](md5|sha1|rc4|des)['"]\s*\)`)
	insecureStorageRe = regexp.MustCompile(`(?i)\b(local|session)Storage\.setItem\s*\(\s*['"](?:auth|token|session|password|secret|creds)[^'"]{0,150}['"]`)
	prototypePollRe   = regexp.MustCompile(`(?i)\b__proto__\b|\bconstructor\.prototype\b`)
)

type VulnScanner struct{}

func NewVulnScanner() *VulnScanner {
	return &VulnScanner{}
}

func (s *VulnScanner) Name() string {
	return "vulns"
}

func (s *VulnScanner) Scan(documents []*models.JSDocument, rc scanners.RunContext) interface{} {
	perDoc := make([][]models.VulnFlag, len(documents))

	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, doc := range documents {
		if rc.Done(doc.SHA256) {
			rc.MarkDone(doc.SHA256)
			rc.OnProgress()
			continue
		}
		if rc.Cancelled() {
			rc.OnProgress()
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, d *models.JSDocument) {
			defer wg.Done()
			defer func() { <-sem }()
			perDoc[idx] = scanDocument(d)
			rc.MarkDone(d.SHA256)
			rc.OnProgress()
		}(i, doc)
	}
	wg.Wait()

	var findings []models.VulnFlag
	for _, f := range perDoc {
		findings = append(findings, f...)
	}
	return findings
}

func scanDocument(doc *models.JSDocument) []models.VulnFlag {
	var findings []models.VulnFlag
	seen := make(map[string]bool)

	addFinding := func(vulnType, sink string, charIndex int, severity string) {
		file, lineno := doc.Origin(charIndex)
		key := fmt.Sprintf("%s:%s:%d", vulnType, sink, lineno)
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, models.VulnFlag{
			Type:     vulnType,
			Sink:     sink,
			File:     file,
			Line:     lineno,
			Context:  doc.Snippet(charIndex, contextRadius),
			Severity: severity,
		})
	}

	window := func(from int) string {
		end := from + windowSize
		if end > len(doc.Text) {
			end = len(doc.Text)
		}
		if from >= end {
			return ""
		}
		return doc.Text[from:end]
	}

	// 1. SSRF: fetch/axios/request(<dynamic url>)
	for _, m := range ssrfAnchorRe.FindAllStringSubmatchIndex(doc.Text, -1) {
		sink := doc.Text[m[2]:m[3]]
		arg := extractArg(window(m[1]), ",)")
		if arg != "" && !isStaticLiteral(arg) {
			addFinding("ssrf", sink, m[0], "medium")
		}
	}

	// 2. XSS: eval/document.write (always dangerous), innerHTML-family (only
	// when assigned/passed a non-literal value).
	for _, m := range xssSinkRe.FindAllStringSubmatchIndex(doc.Text, -1) {
		sink := doc.Text[m[2]:m[3]]
		if sink == "eval" || strings.EqualFold(sink, "document.write") {
			addFinding("xss", sink, m[0], "high")
			continue
		}
		w := strings.TrimLeft(window(m[1]), " \t")
		var arg string
		switch {
		case strings.HasPrefix(w, "="):
			arg = extractArg(w[1:], ";\n")
		case strings.HasPrefix(w, "("):
			arg = extractArg(w[1:], ",)")
		}
		if arg != "" && !isStaticLiteral(arg) {
			// Refined Check for DOM-based XSS False Positives:
			// Require the presence of a known "tainted source" in the snippet
			// like location, url, document.cookie, URLSearchParams, window.name, etc.
			// to avoid flagging every single dynamic DOM manipulation.
			snippet := strings.ToLower(doc.Snippet(m[0], contextRadius))
			taintedSources := []string{"location.hash", "location.search", "location.href", "urlsearchparams", "document.cookie", "window.name", "postmessage"}
			hasTaint := false
			for _, taint := range taintedSources {
				if strings.Contains(snippet, taint) {
					hasTaint = true
					break
				}
			}
			if hasTaint {
				addFinding("xss", sink, m[0], "medium")
			}
		}
	}

	// 3. SQL Injection: db.query/execute(<string with SQL keywords built via
	// concatenation or template interpolation>). Deliberately does NOT flag
	// every db.query(...) call with an opaque argument — only ones that
	// visibly build a SQL string dynamically.
	for _, m := range sqliAnchorRe.FindAllStringIndex(doc.Text, -1) {
		arg := extractArg(window(m[1]), ",)")
		if arg == "" {
			continue
		}
		hasKeyword := sqliKeywordRe.MatchString(arg)
		isDynamic := strings.Contains(arg, "+") || strings.Contains(arg, "${")
		if hasKeyword && isDynamic {
			addFinding("sqli", "db_query", m[0], "high")
		}
	}

	// 4. Open Redirect: location.href/assign/replace = or (<dynamic target>)
	for _, m := range redirectAnchorRe.FindAllStringSubmatchIndex(doc.Text, -1) {
		delim := doc.Text[m[2]:m[3]]
		terms := ",)"
		if delim == "=" {
			terms = ";\n"
		}
		arg := extractArg(window(m[1]), terms)
		if arg != "" && !isStaticLiteral(arg) {
			addFinding("open_redirect", "location_redirect", m[0], "medium")
		}
	}

	// 5. Weak Cryptography
	for _, m := range weakCryptoRe.FindAllStringSubmatchIndex(doc.Text, -1) {
		alg := ""
		if m[2] != -1 {
			alg = doc.Text[m[2]:m[3]]
		} else if len(m) >= 6 && m[4] != -1 {
			alg = doc.Text[m[4]:m[5]]
		}
		if alg != "" {
			addFinding("weak_crypto", fmt.Sprintf("crypto_%s", strings.ToLower(alg)), m[0], "medium")
		}
	}

	// 6. Insecure Storage of credentials
	for _, m := range insecureStorageRe.FindAllStringIndex(doc.Text, -1) {
		addFinding("insecure_storage", "localStorage_credentials", m[0], "low")
	}

	// 7. Prototype Pollution
	for _, m := range prototypePollRe.FindAllStringIndex(doc.Text, -1) {
		// Refined Check for Prototype Pollution:
		// Just finding __proto__ is too noisy. We need to check if it's being used 
		// in a vulnerable pattern, such as assignment or Object.assign merging.
		snippet := doc.Snippet(m[0], 40) // check small window around the match
		if strings.Contains(snippet, "=") || strings.Contains(snippet, "Object.assign") || strings.Contains(snippet, "merge(") {
			addFinding("prototype_pollution", "property_pollution", m[0], "medium")
		}
	}

	return findings
}

// extractArg scans window (text immediately following a call's opening
// paren or an assignment operator) and returns the first top-level
// argument/expression, stopping at any byte in terminators while tracking
// paren and backtick-template nesting so a nested call or template literal
// isn't cut short.
func extractArg(window string, terminators string) string {
	depth := 0
	inTemplate := false
	for i := 0; i < len(window); i++ {
		c := window[i]
		if c == '`' {
			inTemplate = !inTemplate
			continue
		}
		if inTemplate {
			continue
		}
		if c == '(' {
			depth++
			continue
		}
		if c == ')' {
			if depth == 0 && strings.IndexByte(terminators, c) >= 0 {
				return strings.TrimSpace(window[:i])
			}
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && strings.IndexByte(terminators, c) >= 0 {
			return strings.TrimSpace(window[:i])
		}
	}
	return strings.TrimSpace(window)
}

func isStaticLiteral(arg string) bool {
	if arg == "" {
		return false
	}
	if (strings.HasPrefix(arg, `"`) && strings.HasSuffix(arg, `"`)) ||
		(strings.HasPrefix(arg, `'`) && strings.HasSuffix(arg, `'`)) {
		return true
	}
	if strings.HasPrefix(arg, "`") && strings.HasSuffix(arg, "`") && !strings.Contains(arg, "${") {
		return true
	}
	return false
}
