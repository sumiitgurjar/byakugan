// Package sourcemap parses Source Map v3 files (the JSON produced alongside
// minified/compiled JS) and maps a position in the generated file back to the
// original source file and line. This lets scanner findings point at the real
// TypeScript/ES source location instead of an opaque minified column.
//
// It implements only what's needed for that reverse lookup: JSON parsing plus
// base64-VLQ decoding of the "mappings" field. Zero external dependencies.
package sourcemap

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// base64 alphabet used by the VLQ encoding in source maps (RFC 4648 order).
const b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

var errBadVLQ = errors.New("sourcemap: malformed VLQ segment")

// declaredURLRe matches a `//# sourceMappingURL=...` (or legacy `//@`) comment.
var declaredURLRe = regexp.MustCompile(`//[#@]\s*sourceMappingURL=(\S+)`)

// SourceMap is a parsed Source Map v3 document plus the decoded per-line
// segment index used for reverse position lookup.
type SourceMap struct {
	Version        int      `json:"version"`
	File           string   `json:"file"`
	SourceRoot     string   `json:"sourceRoot"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
	Names          []string `json:"names"`
	Mappings       string   `json:"mappings"`

	// lineSegments[i] holds the decoded segments for generated line i (0-based),
	// in ascending generated-column order.
	lineSegments [][]segment
}

type segment struct {
	genCol   int
	srcIdx   int // -1 if this segment carries no source mapping
	origLine int // 0-based
	origCol  int // 0-based
}

// Parse decodes a .js.map JSON document and pre-computes its segment index.
func Parse(data []byte) (*SourceMap, error) {
	var sm SourceMap
	if err := json.Unmarshal(data, &sm); err != nil {
		return nil, err
	}
	sm.buildIndex()
	return &sm, nil
}

// DeclaredURL returns the sourceMappingURL declared in a JS file's content,
// or "" if none is present. When several are present (rare), the last wins,
// matching browser behavior.
func DeclaredURL(jsContent string) string {
	m := declaredURLRe.FindAllStringSubmatch(jsContent, -1)
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1][1]
}

// DecodeDataURI extracts the JSON bytes from an inline `data:` source map URL
// (`//# sourceMappingURL=data:application/json;base64,...`). Returns nil if the
// URL isn't a data URI this function can decode.
func DecodeDataURI(dataURI string) []byte {
	if !strings.HasPrefix(dataURI, "data:") {
		return nil
	}
	comma := strings.IndexByte(dataURI, ',')
	if comma < 0 {
		return nil
	}
	meta, payload := dataURI[5:comma], dataURI[comma+1:]
	if strings.Contains(meta, "base64") {
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return nil
		}
		return decoded
	}
	// Non-base64 data URIs are percent-encoded.
	if unescaped, err := url.QueryUnescape(payload); err == nil {
		return []byte(unescaped)
	}
	return []byte(payload)
}

// OriginalPosition maps a 1-based generated line and 0-based generated column
// to the original source file and 1-based original line. ok is false when no
// mapping covers that position.
func (sm *SourceMap) OriginalPosition(genLine, genColumn int) (source string, origLine int, ok bool) {
	li := genLine - 1
	if li < 0 || li >= len(sm.lineSegments) {
		return "", 0, false
	}
	segs := sm.lineSegments[li]
	if len(segs) == 0 {
		return "", 0, false
	}

	// Segments are in ascending genCol order: binary-search the last one whose
	// generated column is <= genColumn.
	lo, hi, best := 0, len(segs)-1, 0
	for lo <= hi {
		mid := (lo + hi) / 2
		if segs[mid].genCol <= genColumn {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}

	s := segs[best]
	if s.srcIdx < 0 || s.srcIdx >= len(sm.Sources) {
		return "", 0, false
	}
	src := sm.Sources[s.srcIdx]
	if sm.SourceRoot != "" {
		src = strings.TrimRight(sm.SourceRoot, "/") + "/" + strings.TrimLeft(src, "/")
	}
	return src, s.origLine + 1, true
}

// buildIndex decodes the VLQ "mappings" string into per-line segment slices.
// Per the spec, the generated column resets to 0 at the start of each line,
// while source index / original line / original column are running totals
// carried across the entire file.
func (sm *SourceMap) buildIndex() {
	lines := strings.Split(sm.Mappings, ";")
	sm.lineSegments = make([][]segment, len(lines))

	srcIdx, origLine, origCol := 0, 0, 0
	for li, line := range lines {
		if line == "" {
			continue
		}
		genCol := 0
		for _, segStr := range strings.Split(line, ",") {
			vals, err := decodeSegment(segStr)
			if err != nil || len(vals) == 0 {
				continue
			}
			genCol += vals[0]
			s := segment{genCol: genCol, srcIdx: -1}
			if len(vals) >= 4 {
				srcIdx += vals[1]
				origLine += vals[2]
				origCol += vals[3]
				s.srcIdx = srcIdx
				s.origLine = origLine
				s.origCol = origCol
			}
			sm.lineSegments[li] = append(sm.lineSegments[li], s)
		}
	}
}

// decodeSegment decodes all base64-VLQ integers packed into one mapping segment.
func decodeSegment(seg string) ([]int, error) {
	var out []int
	for i := 0; i < len(seg); {
		value, shift := 0, 0
		for {
			if i >= len(seg) {
				return nil, errBadVLQ
			}
			digit := strings.IndexByte(b64chars, seg[i])
			if digit < 0 {
				return nil, errBadVLQ
			}
			i++
			continuation := digit&32 != 0
			value += (digit & 31) << shift
			shift += 5
			if !continuation {
				break
			}
		}
		// The least-significant bit of the assembled value is the sign.
		negative := value&1 == 1
		value >>= 1
		if negative {
			value = -value
		}
		out = append(out, value)
	}
	return out, nil
}
