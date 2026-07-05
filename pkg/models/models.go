package models

import (
	"fmt"
	"strings"
)

type Secret struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Match      string `json:"match"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Confidence string `json:"confidence"` // low | medium | high
	Context    string `json:"context"`
	// Verified is nil when verification wasn't attempted, and non-nil (true
	// live / false rejected) once --verify has actively tested the key.
	Verified *bool `json:"verified,omitempty"`
}

type Endpoint struct {
	ID     string   `json:"id"`
	Path   string   `json:"path"`
	Method string   `json:"method"`
	Params []string `json:"params"`
	File   string   `json:"file"`
	Line   int      `json:"line"`
	Curl   string   `json:"curl"`
}

func (e *Endpoint) BuildCurl() string {
	method := strings.ToUpper(e.Method)
	if method == "" {
		method = "GET"
	}
	if method == "GET" {
		var qsParts []string
		for _, p := range e.Params {
			qsParts = append(qsParts, p+"=VALUE")
		}
		qs := strings.Join(qsParts, "&")
		url := e.Path
		if qs != "" {
			url = e.Path + "?" + qs
		}
		return fmt.Sprintf(`curl -X GET "%s" -H "Authorization: Bearer <TOKEN>"`, url)
	}
	var dataParts []string
	for _, p := range e.Params {
		dataParts = append(dataParts, p+"=VALUE")
	}
	data := strings.Join(dataParts, "&")
	return fmt.Sprintf(`curl -X %s "%s" -H "Authorization: Bearer <TOKEN>" -H "Content-Type: application/json" -d '%s'`, method, e.Path, data)
}

type NetworkIndicator struct {
	ID    string `json:"id"`
	Type  string `json:"type"` // ip | url | internal_hostname
	Value string `json:"value"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

type VulnFlag struct {
	ID       string `json:"id"`
	Type     string `json:"type"` // ssrf | xss | sqli | etc.
	Sink     string `json:"sink"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Context  string `json:"context"`
	Severity string `json:"severity"` // info | low | medium | high
}

type JavaScriptFile struct {
	URL       string `json:"url"`
	LocalPath string `json:"local_path"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Lines     int    `json:"lines"`
	Minified  bool   `json:"minified"`
	Sourcemap bool   `json:"sourcemap"`
}

type Statistics struct {
	JSFiles    int     `json:"js_files"`
	TotalLines int     `json:"total_lines"`
	URLs       int     `json:"urls"`
	Endpoints  int     `json:"endpoints"`
	Secrets    int     `json:"secrets"`
	Comments   int     `json:"comments"`
	ScanTime   float64 `json:"scan_time"`
}

type ScanMetadata struct {
	Version   string  `json:"version"`
	Started   string  `json:"started"`
	Completed string  `json:"completed"`
	Duration  float64 `json:"duration"`
	// Status is "completed" or "interrupted" (Ctrl+C mid-scan, with partial
	// results saved and the run resumable via the project dir's checkpoint).
	Status string `json:"status"`
}

type ScanResult struct {
	Target          string           `json:"target"`
	ProjectDir      string           `json:"project_dir"`
	Secrets         []Secret         `json:"secrets"`
	Endpoints       []Endpoint       `json:"endpoints"`
	Network         []NetworkIndicator `json:"network"`
	Vulns           []VulnFlag       `json:"vulns"`
	SchemaVersion   string           `json:"schema_version"`
	Metadata        ScanMetadata     `json:"metadata"`
	Statistics      Statistics       `json:"statistics"`
	JavaScriptFiles []JavaScriptFile `json:"javascript_files"`
}
