package crawler

import (
	"net/url"
	"regexp"
	"strings"
)

// Modern SPAs lazy-load most of their code as webpack/Vite "chunks" that never
// appear as <script src> tags — they're fetched at runtime from a filename
// built by the bundler's runtime. This file reconstructs those chunk URLs by
// reading the runtime's own chunk-filename template + id→hash map out of the
// entry bundle, raising scan coverage from the handful of entry scripts to the
// whole application.
var (
	// The webpack/CRA chunk-filename template, e.g.
	//   "static/js/" + e + "." + {179:"8b34",481:"c0af"}[e] + ".chunk.js"
	// Captures: prefix, the id→hash map object, and the suffix (ends in .js).
	// The map body is [^{}] only, so it can't run away on a minified line.
	chunkTemplateRe = regexp.MustCompile(`"([^"]*?)"\s*\+\s*[\w$]+\s*\+\s*"\."\s*\+\s*(\{[^{}]*\})\s*\[\s*[\w$]+\s*\]\s*\+\s*"([^"]*\.js)"`)

	// Individual id:"hash" entries inside the chunk map. Keys may be bare
	// numbers (invalid JSON) or quoted names, so this is parsed by regex
	// rather than encoding/json.
	chunkMapEntryRe = regexp.MustCompile(`"?([\w.~/@-]+)"?\s*:\s*"([\w.~/@-]+)"`)

	// The webpack runtime publicPath assignment, e.g. `n.p="/"` — the base
	// every chunk filename is resolved against.
	publicPathRe = regexp.MustCompile(`[\w$]+\.p\s*=\s*["']([^"']*)["']`)
)

// extractWebpackChunks reconstructs lazy-loaded chunk URLs declared in a
// bundle's runtime, resolved against the bundle's origin + publicPath.
// Returns nil when no chunk template is present (i.e. not a webpack runtime).
func extractWebpackChunks(js, baseURL string) []string {
	templates := chunkTemplateRe.FindAllStringSubmatch(js, -1)
	if len(templates) == 0 {
		return nil
	}

	base := chunkBase(js, baseURL)
	if base == "" {
		return nil
	}

	seen := make(map[string]bool)
	var out []string
	for _, t := range templates {
		prefix, mapObj, suffix := t[1], t[2], t[3]
		for _, e := range chunkMapEntryRe.FindAllStringSubmatch(mapObj, -1) {
			id, hash := e[1], e[2]
			name := prefix + id + "." + hash + suffix
			full := resolveChunkURL(base, name)
			if full != "" && !seen[full] {
				seen[full] = true
				out = append(out, full)
			}
		}
	}
	return out
}

// chunkBase returns the absolute base URL (origin + publicPath) that chunk
// filenames resolve against. Defaults to the origin root when no publicPath
// is declared.
func chunkBase(js, baseURL string) string {
	b, err := url.Parse(baseURL)
	if err != nil || b.Host == "" {
		return ""
	}
	origin := b.Scheme + "://" + b.Host

	p := "/"
	if m := publicPathRe.FindStringSubmatch(js); m != nil {
		if strings.HasPrefix(m[1], "http") {
			return strings.TrimRight(m[1], "/") + "/"
		}
		p = m[1]
	}
	p = "/" + strings.Trim(p, "/")
	if p == "/" {
		return origin + "/"
	}
	return origin + p + "/"
}

func resolveChunkURL(base, ref string) string {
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
