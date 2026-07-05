package crawler

import (
	"sort"
	"strings"
	"testing"
)

func TestExtractWebpackChunks_CRAStyle(t *testing.T) {
	// A representative Create-React-App / webpack runtime snippet: publicPath
	// "/", a chunk-filename template, and a two-entry id->hash map.
	bundle := `!function(){var e={};n.p="/";` +
		`n.u=function(e){return"static/js/"+e+"."+{179:"8b3405ef",481:"c0affe12"}[e]+".chunk.js"}}();`

	got := extractWebpackChunks(bundle, "https://example.com/static/js/main.abc123.js")
	sort.Strings(got)

	want := []string{
		"https://example.com/static/js/179.8b3405ef.chunk.js",
		"https://example.com/static/js/481.c0affe12.chunk.js",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d chunks %v, want %d %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("chunk[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestExtractWebpackChunks_PublicPathSubdir(t *testing.T) {
	// publicPath is a subdirectory; chunk URLs must resolve under it, not
	// under the entry bundle's own directory.
	bundle := `r.p="/app/";r.u=e=>"js/"+e+"."+{5:"aaaa"}[e]+".js"`
	got := extractWebpackChunks(bundle, "https://site.test/app/static/main.js")
	if len(got) != 1 || got[0] != "https://site.test/app/js/5.aaaa.js" {
		t.Fatalf("got %v, want [https://site.test/app/js/5.aaaa.js]", got)
	}
}

func TestExtractWebpackChunks_NoTemplate(t *testing.T) {
	if got := extractWebpackChunks(`console.log("hello world");`, "https://example.com/main.js"); got != nil {
		t.Errorf("expected nil for a non-webpack bundle, got %v", got)
	}
}

func TestExtractWebpackChunks_BoundedMap(t *testing.T) {
	// Ensure a huge minified line with a valid template still resolves without
	// pathological behavior, and only real entries are picked up.
	bundle := strings.Repeat("x", 200000) +
		`;t.p="";t.u=function(t){return"static/js/"+t+"."+{9:"deadbeef"}[t]+".chunk.js"};` +
		strings.Repeat("y", 200000)
	got := extractWebpackChunks(bundle, "https://cdn.example.com/main.js")
	if len(got) != 1 || got[0] != "https://cdn.example.com/static/js/9.deadbeef.chunk.js" {
		t.Fatalf("got %v, want single deadbeef chunk", got)
	}
}
