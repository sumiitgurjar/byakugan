package core

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"js-analyser-go/pkg/console"
	"js-analyser-go/pkg/httpclient"
	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/sourcemap"
)

// attachSourceMaps tries to locate and parse a .js.map for each document and,
// on success, attaches it so scanner findings resolve to the original source
// path/line. client may be nil for local scans (maps are read from disk).
// Best-effort: any failure to find/parse a map just leaves the document
// reporting compiled positions.
func (eng *Engine) attachSourceMaps(ctx context.Context, docs []*models.JSDocument, client *httpclient.Client) {
	attached := 0
	for _, doc := range docs {
		if ctx.Err() != nil {
			break
		}
		data := eng.loadSourceMapBytes(ctx, doc, client)
		if data == nil {
			continue
		}
		sm, err := sourcemap.Parse(data)
		if err != nil {
			continue
		}
		doc.SourceMap = sm
		attached++
	}
	if attached > 0 {
		console.PrintStep(fmt.Sprintf("Recovered %d source map(s); findings will point at original source.", attached), "+")
	}
}

// loadSourceMapBytes returns the raw .js.map JSON for a document, or nil if
// none can be found. Resolution order: an inline data: URI, then a declared
// sourceMappingURL, then a sibling "<file>.map".
func (eng *Engine) loadSourceMapBytes(ctx context.Context, doc *models.JSDocument, client *httpclient.Client) []byte {
	declared := sourcemap.DeclaredURL(doc.Text)

	if inline := sourcemap.DecodeDataURI(declared); inline != nil {
		return inline
	}

	// Local file: resolve relative to the file's directory, or try a sibling.
	if client == nil {
		mapPath := doc.Path + ".map"
		if declared != "" && !isRemote(declared) {
			mapPath = filepath.Join(filepath.Dir(doc.Path), declared)
		}
		if data, err := os.ReadFile(mapPath); err == nil {
			return data
		}
		return nil
	}

	// Remote file: resolve the map URL against the JS URL, or try a sibling.
	base := doc.URL
	if base == "" {
		return nil
	}
	mapURL := base + ".map"
	if declared != "" {
		if resolved := resolveURL(base, declared); resolved != "" {
			mapURL = resolved
		}
	}
	if data, err := client.GetBytes(ctx, mapURL); err == nil {
		return data
	}
	return nil
}

func isRemote(u string) bool {
	return len(u) > 7 && (u[:7] == "http://" || (len(u) > 8 && u[:8] == "https://"))
}

func resolveURL(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return b.ResolveReference(r).String()
}
