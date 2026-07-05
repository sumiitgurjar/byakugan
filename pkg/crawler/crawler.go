package crawler

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"js-analyser-go/pkg/httpclient"
)

var (
	// Matches standard import/export statements in Javascript
	ImportRe = regexp.MustCompile(`(?:import|export).*?['"]([^'"]+\.m?js[^'"]*)['"]`)

	// Matches <script src="..."> tags
	ScriptSrcRe = regexp.MustCompile("(?i)<script\\s+[^>]*src=[\"'`]([^\"'`]+)[\"'`]")

	// Matches SystemJS import maps script blocks
	SystemJSMapRe = regexp.MustCompile(`(?i)<script\s+[^>]*type=["']systemjs-importmap["'][^>]*>(.*?)</script>`)

	// Matches inline string literals containing absolute JS URLs
	InlineJSRe = regexp.MustCompile("['\"`](https?://[a-zA-Z0-9_\\-\\./\\?&%=~+:]+\\.js)['\"`]")
)

type JSCrawler struct {
	Client *httpclient.Client
}

// NewJSCrawler builds a crawler using the given httpclient options (User-Agent,
// proxy, politeness delay, retry/backoff). Pass httpclient.DefaultOptions()
// for the previous zero-config behavior.
func NewJSCrawler(opts httpclient.Options) (*JSCrawler, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	client, err := httpclient.New(opts)
	if err != nil {
		return nil, err
	}
	return &JSCrawler{Client: client}, nil
}

// Crawl performs a BFS over script tags/import maps/inline loaders starting
// at target, returning every JS URL discovered. It stops picking up new URLs
// as soon as ctx is cancelled, returning whatever was already found.
func (c *JSCrawler) Crawl(ctx context.Context, target string) []string {
	visited := make(map[string]bool)
	var discovered []string
	var queue []string

	html, err := c.get(ctx, target)
	if err != nil {
		return nil
	}

	for _, script := range c.extractScripts(html, target) {
		queue = append(queue, script)
	}

	for len(queue) > 0 {
		if ctx.Err() != nil {
			break
		}

		jsURL := queue[0]
		queue = queue[1:]

		if visited[jsURL] {
			continue
		}

		visited[jsURL] = true
		discovered = append(discovered, jsURL)

		jsContent, err := c.get(ctx, jsURL)
		if err != nil {
			continue
		}

		for _, child := range c.extractImports(jsContent, jsURL) {
			if !visited[child] {
				queue = append(queue, child)
			}
		}

		// Reconstruct webpack/Vite lazy-loaded chunk URLs from the runtime's
		// chunk map so the bulk of a modern SPA's code gets scanned too.
		for _, chunk := range extractWebpackChunks(jsContent, jsURL) {
			if !visited[chunk] {
				queue = append(queue, chunk)
			}
		}
	}

	return discovered
}

func (c *JSCrawler) get(ctx context.Context, targetURL string) (string, error) {
	resp, err := c.Client.Get(ctx, targetURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func (c *JSCrawler) extractScripts(html string, base string) []string {
	var urls []string

	// 1. Standard script src tags
	matches := ScriptSrcRe.FindAllStringSubmatch(html, -1)
	for _, m := range matches {
		if len(m) > 1 {
			urls = append(urls, urlJoin(base, m[1]))
		}
	}

	// 2. Parse SystemJS Import Maps
	mapMatches := SystemJSMapRe.FindAllStringSubmatch(html, -1)
	for _, m := range mapMatches {
		if len(m) > 1 {
			var mapData struct {
				Imports map[string]string `json:"imports"`
			}
			if err := json.Unmarshal([]byte(m[1]), &mapData); err == nil {
				for _, urlVal := range mapData.Imports {
					urls = append(urls, urlJoin(base, urlVal))
				}
			}
		}
	}

	// 3. Parse inline dynamic script loading strings (like loadScript('url'))
	inlineMatches := InlineJSRe.FindAllStringSubmatch(html, -1)
	for _, m := range inlineMatches {
		if len(m) > 1 {
			urls = append(urls, m[1])
		}
	}

	// Remove duplicates while preserving order
	seen := make(map[string]bool)
	var uniqueUrls []string
	for _, u := range urls {
		if !seen[u] {
			seen[u] = true
			uniqueUrls = append(uniqueUrls, u)
		}
	}

	return uniqueUrls
}

func (c *JSCrawler) extractImports(js string, base string) []string {
	var urls []string
	matches := ImportRe.FindAllStringSubmatch(js, -1)
	for _, m := range matches {
		if len(m) > 1 {
			matchVal := m[1]
			if strings.HasPrefix(matchVal, "http://") || strings.HasPrefix(matchVal, "https://") {
				urls = append(urls, matchVal)
			} else {
				urls = append(urls, urlJoin(base, matchVal))
			}
		}
	}
	return urls
}

func urlJoin(base string, ref string) string {
	baseUrl, err := url.Parse(base)
	if err != nil {
		return ref
	}
	refUrl, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return baseUrl.ResolveReference(refUrl).String()
}
