package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"js-analyser-go/pkg/console"
	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/version"
)

const (
	llmContextMaxLines = 50
	// llmContextMaxChars bounds how far the brace-matching walk looks in
	// each direction, so a minified file (often a single multi-megabyte
	// "line") can't turn one snippet extraction into an O(file size) scan.
	llmContextMaxChars = 6000
)

// extractEnclosingBlock returns roughly the enclosing function/block around
// line in the given file (re-read from disk, since scan results only carry
// file+line, not the live in-memory document). This is a brace-counting
// heuristic, not a parser: it walks backward to the nearest '{' within the
// character budget, then forward to that brace's match, and finally caps
// the result to llmContextMaxLines lines.
func extractEnclosingBlock(path string, line int) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	doc := models.NewJSDocument(path, "", string(data))
	if line < 1 || line > len(doc.LineOffsets) {
		return "", fmt.Errorf("line %d out of range for %s", line, path)
	}
	lineStart := doc.LineOffsets[line-1]

	backStart := lineStart - llmContextMaxChars
	if backStart < 0 {
		backStart = 0
	}
	braceIdx := strings.LastIndexByte(doc.Text[backStart:lineStart], '{')
	if braceIdx < 0 {
		// No brace precedes the line within the budget — it's top-level
		// code (or a minified file with nothing nearby). Don't guess at an
		// unrelated block further down the file; just take a bounded
		// character window around the finding instead.
		return doc.Snippet(lineStart, llmContextMaxChars/2), nil
	}
	blockStart := backStart + braceIdx

	forwardEnd := lineStart + llmContextMaxChars
	if forwardEnd > len(doc.Text) {
		forwardEnd = len(doc.Text)
	}
	blockEnd := forwardEnd
	depth := 0
scan:
	for i := blockStart; i < forwardEnd; i++ {
		switch doc.Text[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth <= 0 && i >= lineStart {
				blockEnd = i + 1
				break scan
			}
		}
	}

	snippet := doc.Text[blockStart:blockEnd]
	lines := strings.Split(snippet, "\n")
	if len(lines) > llmContextMaxLines {
		snippet = strings.Join(lines[:llmContextMaxLines], "\n") + "\n// ... truncated ..."
	}
	return strings.TrimSpace(snippet), nil
}

// writeLLMContext emits llm_context.md: a token-efficient Markdown packet
// with, for each secret/vuln finding, just its enclosing code block —
// designed to be pasted straight into an LLM prompt instead of the whole
// (possibly multi-megabyte) source file.
func (eng *Engine) writeLLMContext(result *models.ScanResult) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s LLM Context Pack\n\n", version.Name)
	fmt.Fprintf(&sb, "Target: %s\n\n", result.Target)

	appendFinding := func(category, typ, severity, file string, line int) {
		snippet, err := extractEnclosingBlock(file, line)
		if err != nil || snippet == "" {
			return
		}
		fmt.Fprintf(&sb, "## [%s] %s — %s:%d\n\n", strings.ToUpper(category), typ, filepath.Base(file), line)
		if severity != "" {
			fmt.Fprintf(&sb, "Severity/Confidence: %s\n\n", severity)
		}
		sb.WriteString("```javascript\n")
		sb.WriteString(snippet)
		sb.WriteString("\n```\n\n")
	}

	for _, s := range result.Secrets {
		appendFinding("secret", s.Type, s.Confidence, s.File, s.Line)
	}
	for _, v := range result.Vulns {
		appendFinding("vuln", v.Type, v.Severity, v.File, v.Line)
	}

	path := filepath.Join(eng.RunDir, "llm_context.md")
	if err := os.WriteFile(path, []byte(sb.String()), 0644); err != nil {
		return err
	}
	console.PrintStep(fmt.Sprintf("Generated LLM context pack: %s", path), "+")
	return nil
}
