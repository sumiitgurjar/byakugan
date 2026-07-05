package endpoints

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/scanners"
)

// snippetRadius bounds how much surrounding text method/param extraction
// looks at. Minified bundles are frequently a single multi-megabyte "line",
// so this must come from doc.Snippet (offset-bound) rather than
// doc.Lines[n], which could be the entire file.
const snippetRadius = 100

var (
	FetchCallRe   = regexp.MustCompile("(?i)\\b(fetch|axios|request|http\\.request)\\s*\\(\\s*['\"\\`](/[^\\s'\"\\`]*)['\"\\`]")
	AxiosMethodRe = regexp.MustCompile("(?i)\\baxios\\.(get|post|put|delete|patch|options|head)\\s*\\(\\s*['\"\\`](/[^\\s'\"\\`]*)['\"\\`]")
	RouterRe      = regexp.MustCompile("(?i)\\b(?:app|router|route)\\.(get|post|put|delete|patch|options|head|all|use)\\s*\\(\\s*['\"\\`](/[^\\s'\"\\`]*)['\"\\`]")
	RouteConfigRe = regexp.MustCompile("(?i)\\bpath\\s*:\\s*['\"\\`](/[^\\s'\"\\`]*)['\"\\`]")
	GenericApiRe  = regexp.MustCompile("(?i)['\"\\`](/(?:api|v\\d+|auth|login|signup|users|posts|settings|checkout|billing)[a-zA-Z0-9_\\-\\./:]*)['\"\\`]")
	ParamTokenRe  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\b`)
)

type EndpointScanner struct{}

func NewEndpointScanner() *EndpointScanner {
	return &EndpointScanner{}
}

func (s *EndpointScanner) Name() string {
	return "endpoints"
}

func (s *EndpointScanner) Scan(documents []*models.JSDocument, rc scanners.RunContext) interface{} {
	var findings []models.Endpoint

	for _, doc := range documents {
		if rc.Done(doc.SHA256) {
			rc.MarkDone(doc.SHA256)
			rc.OnProgress()
			continue
		}
		if rc.Cancelled() {
			rc.OnProgress()
			continue
		}

		seen := make(map[string]bool)

		addFinding := func(path string, method string, charIndex int, snippet string) {
			file, lineno := doc.Origin(charIndex)
			key := fmt.Sprintf("%s:%s:%d", path, method, lineno)
			if !seen[key] {
				seen[key] = true
				params := s.extractParams(snippet, path)
				ep := models.Endpoint{
					Path:   path,
					Method: method,
					Params: params,
					File:   file,
					Line:   lineno,
				}
				ep.Curl = ep.BuildCurl()
				findings = append(findings, ep)
			}
		}

		// 1. Fetch calls
		matches := FetchCallRe.FindAllStringSubmatchIndex(doc.Text, -1)
		for _, m := range matches {
			if len(m) >= 6 {
				snippet := doc.Snippet(m[0], snippetRadius)
				path := doc.Text[m[4]:m[5]]
				method := s.extractMethod(snippet)
				if method == "" {
					method = "GET"
				}
				addFinding(path, method, m[0], snippet)
			}
		}

		// 2. Axios method calls
		matches = AxiosMethodRe.FindAllStringSubmatchIndex(doc.Text, -1)
		for _, m := range matches {
			if len(m) >= 6 {
				snippet := doc.Snippet(m[0], snippetRadius)
				method := strings.ToUpper(doc.Text[m[2]:m[3]])
				path := doc.Text[m[4]:m[5]]
				addFinding(path, method, m[0], snippet)
			}
		}

		// 3. Router route registrations
		matches = RouterRe.FindAllStringSubmatchIndex(doc.Text, -1)
		for _, m := range matches {
			if len(m) >= 6 {
				snippet := doc.Snippet(m[0], snippetRadius)
				method := strings.ToUpper(doc.Text[m[2]:m[3]])
				if method == "ALL" || method == "USE" {
					method = "GET"
				}
				path := doc.Text[m[4]:m[5]]
				addFinding(path, method, m[0], snippet)
			}
		}

		// 4. Router configs
		matches = RouteConfigRe.FindAllStringSubmatchIndex(doc.Text, -1)
		for _, m := range matches {
			if len(m) >= 4 {
				snippet := doc.Snippet(m[0], snippetRadius)
				path := doc.Text[m[2]:m[3]]
				method := s.extractMethod(snippet)
				if method == "" {
					method = "GET"
				}
				addFinding(path, method, m[0], snippet)
			}
		}

		// 5. Generic API patterns
		matches = GenericApiRe.FindAllStringSubmatchIndex(doc.Text, -1)
		for _, m := range matches {
			if len(m) >= 4 {
				path := doc.Text[m[2]:m[3]]
				if strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".png") || strings.HasSuffix(path, ".jpg") || strings.HasSuffix(path, ".jpeg") || strings.HasSuffix(path, ".svg") || strings.HasSuffix(path, ".ico") {
					continue
				}
				snippet := doc.Snippet(m[0], snippetRadius)
				method := s.extractMethod(snippet)
				if method == "" {
					method = "GET"
				}
				addFinding(path, method, m[0], snippet)
			}
		}

		rc.MarkDone(doc.SHA256)
		rc.OnProgress()
	}

	return findings
}

func (s *EndpointScanner) extractMethod(snippet string) string {
	methodRe := regexp.MustCompile("(?i)\\bmethod\\s*:\\s*['\"\\`]([A-Za-z]+)['\"\\`]")
	m := methodRe.FindStringSubmatch(snippet)
	if len(m) > 1 {
		return strings.ToUpper(m[1])
	}

	verbsRe := regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b`)
	m2 := verbsRe.FindString(snippet)
	if m2 != "" {
		return strings.ToUpper(m2)
	}
	return ""
}

func (s *EndpointScanner) extractParams(snippet string, path string) []string {
	paramsMap := make(map[string]bool)

	// Route path params
	routeParamRe1 := regexp.MustCompile(`:([A-Za-z0-9_]+)`)
	for _, m := range routeParamRe1.FindAllStringSubmatch(path, -1) {
		if len(m) > 1 {
			paramsMap[m[1]] = true
		}
	}
	routeParamRe2 := regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
	for _, m := range routeParamRe2.FindAllStringSubmatch(path, -1) {
		if len(m) > 1 {
			paramsMap[m[1]] = true
		}
	}

	// Query params
	if strings.Contains(path, "?") {
		parts := strings.SplitN(path, "?", 2)
		if len(parts) > 1 {
			for _, pair := range strings.Split(parts[1], "&") {
				if strings.Contains(pair, "=") {
					k := strings.SplitN(pair, "=", 2)[0]
					if regexp.MustCompile(`^[A-Za-z0-9_]+$`).MatchString(k) {
						paramsMap[k] = true
					}
				}
			}
		}
	}

	// Dynamic tokens in the surrounding snippet
	for _, token := range ParamTokenRe.FindAllString(snippet, -1) {
		lowerToken := strings.ToLower(token)
		if isKeyword(lowerToken) {
			continue
		}
		paramsMap[token] = true
	}

	var params []string
	for p := range paramsMap {
		params = append(params, p)
	}
	sort.Strings(params)
	if len(params) > 8 {
		params = params[:8]
	}
	return params
}

func isKeyword(s string) bool {
	keywords := map[string]bool{
		"fetch": true, "axios": true, "request": true, "method": true, "post": true, "get": true, "put": true, "delete": true, "patch": true,
		"const": true, "let": true, "var": true, "function": true, "return": true, "true": true, "false": true, "null": true, "undefined": true,
		"path": true, "url": true, "headers": true, "body": true, "params": true, "data": true, "options": true, "config": true, "response": true,
	}
	return keywords[s]
}
