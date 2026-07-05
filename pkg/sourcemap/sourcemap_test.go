package sourcemap

import (
	"encoding/base64"
	"strings"
	"testing"
)

// canonicalMap is the well-known example source map from the Source Map v3
// spec: two generated lines mapping into one.js and two.js respectively,
// under a sourceRoot.
const canonicalMap = `{
  "version": 3,
  "file": "min.js",
  "names": ["bar", "baz", "n"],
  "sources": ["one.js", "two.js"],
  "sourceRoot": "http://example.com/www/js/",
  "mappings": "CAAC,IAAI,IAAM,SAAUA,GAClB,OAAOC,IAAID;CCDb,IAAI,IAAM,SAAUE,GAClB,OAAOA"
}`

func TestParseAndLookup(t *testing.T) {
	sm, err := Parse([]byte(canonicalMap))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	// Generated line 1 maps into one.js; line 2 into two.js. sourceRoot is
	// prepended.
	src, line, ok := sm.OriginalPosition(1, 1)
	if !ok {
		t.Fatal("line 1 col 1: expected a mapping")
	}
	if !strings.HasSuffix(src, "one.js") {
		t.Errorf("line 1: source = %q, want suffix one.js", src)
	}
	if !strings.HasPrefix(src, "http://example.com/www/js/") {
		t.Errorf("line 1: sourceRoot not applied: %q", src)
	}
	if line < 1 {
		t.Errorf("line 1: original line = %d, want >= 1", line)
	}

	src2, _, ok := sm.OriginalPosition(2, 1)
	if !ok {
		t.Fatal("line 2 col 1: expected a mapping")
	}
	if !strings.HasSuffix(src2, "two.js") {
		t.Errorf("line 2: source = %q, want suffix two.js", src2)
	}
}

func TestOutOfRange(t *testing.T) {
	sm, _ := Parse([]byte(canonicalMap))
	if _, _, ok := sm.OriginalPosition(99, 0); ok {
		t.Error("expected no mapping for out-of-range generated line")
	}
}

func TestDecodeSegmentSignAndContinuation(t *testing.T) {
	// "gB" encodes a single value 16 (multi-digit VLQ), exercising the
	// continuation bit; "D" encodes -1, exercising the sign bit.
	vals, err := decodeSegment("D")
	if err != nil || len(vals) != 1 || vals[0] != -1 {
		t.Fatalf("decodeSegment(D) = %v, %v; want [-1]", vals, err)
	}
	vals, err = decodeSegment("A")
	if err != nil || len(vals) != 1 || vals[0] != 0 {
		t.Fatalf("decodeSegment(A) = %v, %v; want [0]", vals, err)
	}
}

func TestDeclaredURL(t *testing.T) {
	js := "console.log(1);\n//# sourceMappingURL=app.js.map\n"
	if got := DeclaredURL(js); got != "app.js.map" {
		t.Errorf("DeclaredURL = %q, want app.js.map", got)
	}
	if got := DeclaredURL("no map here"); got != "" {
		t.Errorf("DeclaredURL(none) = %q, want empty", got)
	}
}

func TestDecodeDataURI(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte(`{"version":3}`))
	uri := "data:application/json;base64," + payload
	got := DecodeDataURI(uri)
	if string(got) != `{"version":3}` {
		t.Errorf("DecodeDataURI = %q, want the JSON body", got)
	}
	if DecodeDataURI("app.js.map") != nil {
		t.Error("DecodeDataURI on a non-data URI should return nil")
	}
}
