package models

import (
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strings"

	"js-analyser-go/pkg/sourcemap"
)

type JSDocument struct {
	Path        string
	URL         string
	Text        string
	Lines       []string
	SHA256      string
	Size        int64
	LineCount   int
	Minified    bool
	LineOffsets []int

	// SourceMap is attached (by the engine) when a .js.map was found for this
	// file. When present, Origin() translates finding offsets back to the
	// original source path/line instead of the compiled file.
	SourceMap *sourcemap.SourceMap
}

func NewJSDocument(path string, url string, text string) *JSDocument {
	lines := strings.Split(text, "\n")
	lineCount := len(lines)

	// Precompute line offsets for fast line number lookup via binary search
	offsets := []int{}
	// Find line start boundaries in the string
	for i := 0; i < len(text); {
		offsets = append(offsets, i)
		idx := strings.Index(text[i:], "\n")
		if idx == -1 {
			break
		}
		i += idx + 1
	}

	hash := sha256.Sum256([]byte(text))
	sha256Str := fmt.Sprintf("%x", hash)

	return &JSDocument{
		Path:        path,
		URL:         url,
		Text:        text,
		Lines:       lines,
		SHA256:      sha256Str,
		Size:        int64(len(text)),
		LineCount:   lineCount,
		Minified:    isMinified(lines),
		LineOffsets: offsets,
	}
}

func isMinified(lines []string) bool {
	if len(lines) == 0 {
		return false
	}
	totalLength := 0
	for _, l := range lines {
		totalLength += len(l)
	}
	avg := float64(totalLength) / float64(len(lines))
	return avg > 500
}

// Snippet returns a bounded slice of the raw text centered on charIndex.
// Minified bundles are frequently a single multi-megabyte "line", so
// scanners must use this instead of doc.Lines[n] whenever they only need
// local context — indexing the full line there can mean copying/scanning
// the entire file per match.
func (doc *JSDocument) Snippet(charIndex int, radius int) string {
	start := charIndex - radius
	if start < 0 {
		start = 0
	}
	end := charIndex + radius
	if end > len(doc.Text) {
		end = len(doc.Text)
	}
	if start >= end {
		return ""
	}
	return strings.TrimSpace(doc.Text[start:end])
}

// Origin returns the source location a finding at charIndex should be
// reported under. When a source map is attached and covers the position, that
// is the original source file and 1-based original line; otherwise it falls
// back to this document's own path and generated line number.
func (doc *JSDocument) Origin(charIndex int) (file string, line int) {
	genLine := doc.GetLineNumber(charIndex)
	if doc.SourceMap != nil {
		if src, origLine, ok := doc.SourceMap.OriginalPosition(genLine, doc.column(charIndex, genLine)); ok {
			return src, origLine
		}
	}
	return doc.Path, genLine
}

// column returns the 0-based byte column of charIndex within its (1-based)
// line. For the ASCII-dominant JS this tool scans, byte column matches the
// UTF-16 column source maps use closely enough for reverse lookup.
func (doc *JSDocument) column(charIndex, lineNo int) int {
	if lineNo-1 < 0 || lineNo-1 >= len(doc.LineOffsets) {
		return charIndex
	}
	return charIndex - doc.LineOffsets[lineNo-1]
}

func (doc *JSDocument) GetLineNumber(charIndex int) int {
	if len(doc.LineOffsets) == 0 {
		return 1
	}
	// Binary search to find line number
	idx := sort.Search(len(doc.LineOffsets), func(i int) bool {
		return doc.LineOffsets[i] > charIndex
	})
	if idx == 0 {
		return 1
	}
	return idx
}

func JSDocumentFromFile(path string, url string) (*JSDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return NewJSDocument(path, url, string(data)), nil
}
