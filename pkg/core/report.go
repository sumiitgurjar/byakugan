package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"js-analyser-go/pkg/console"
	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/version"
)

// reportFinding normalizes the four differently-shaped finding types into
// one view so the human-facing report writers (Markdown, SARIF, HTML) share
// a single rendering path instead of four near-duplicate ones.
type reportFinding struct {
	ID       string `json:"id"`       // stable per-finding fingerprint (SARIF partialFingerprints)
	Category string `json:"category"` // secret | vuln | endpoint | network
	RuleID   string `json:"rule_id"`  // stable id for SARIF rules / grouping, e.g. "secret-aws_access_key"
	Title    string `json:"title"`    // human label, e.g. "aws access key" or "ssrf"
	Severity string `json:"severity"` // high | medium | low | info — normalized across categories
	File     string `json:"file"`
	Line     int    `json:"line"`
	Detail   string `json:"detail"`            // short one-line extra info (matched sink, method+path, value, etc.)
	Context  string `json:"context,omitempty"` // surrounding source snippet, when available
}

func confidenceToSeverity(confidence string) string {
	switch strings.ToLower(confidence) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	default:
		return "low"
	}
}

// buildReportFindings flattens a ScanResult's four finding arrays into one
// normalized, severity-sorted list for the human-facing report formats.
func buildReportFindings(result *models.ScanResult) []reportFinding {
	var findings []reportFinding

	for _, s := range result.Secrets {
		findings = append(findings, reportFinding{
			ID:       s.ID,
			Category: "secret",
			RuleID:   "secret-" + s.Type,
			Title:    strings.ReplaceAll(s.Type, "_", " "),
			Severity: confidenceToSeverity(s.Confidence),
			File:     s.File,
			Line:     s.Line,
			Detail:   s.Match,
			Context:  s.Context,
		})
	}
	for _, v := range result.Vulns {
		findings = append(findings, reportFinding{
			ID:       v.ID,
			Category: "vuln",
			RuleID:   "vuln-" + v.Type,
			Title:    strings.ReplaceAll(v.Type, "_", " "),
			Severity: strings.ToLower(v.Severity),
			File:     v.File,
			Line:     v.Line,
			Detail:   v.Sink,
			Context:  v.Context,
		})
	}
	for _, e := range result.Endpoints {
		findings = append(findings, reportFinding{
			ID:       e.ID,
			Category: "endpoint",
			RuleID:   "endpoint-discovered",
			Title:    "discovered endpoint",
			Severity: "info",
			File:     e.File,
			Line:     e.Line,
			Detail:   fmt.Sprintf("%s %s", e.Method, e.Path),
		})
	}
	for _, n := range result.Network {
		findings = append(findings, reportFinding{
			ID:       n.ID,
			Category: "network",
			RuleID:   "network-" + n.Type,
			Title:    "network indicator",
			Severity: "info",
			File:     n.File,
			Line:     n.Line,
			Detail:   fmt.Sprintf("[%s] %s", n.Type, n.Value),
		})
	}

	order := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	sort.SliceStable(findings, func(i, j int) bool {
		return order[findings[i].Severity] < order[findings[j].Severity]
	})

	return findings
}

// writeMarkdown renders a structured Markdown summary table to report.md —
// readable directly on GitHub/GitLab or pasted into a ticket/PR description.
func (eng *Engine) writeMarkdown(result *models.ScanResult) error {
	findings := buildReportFindings(result)

	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s Scan Report\n\n", version.Name)
	fmt.Fprintf(&sb, "**Target:** %s  \n", result.Target)
	fmt.Fprintf(&sb, "**Scanned:** %s  \n", result.Metadata.Completed)
	fmt.Fprintf(&sb, "**Duration:** %.2fs  \n", result.Statistics.ScanTime)
	fmt.Fprintf(&sb, "**JS Files:** %d (%d lines)\n\n", result.Statistics.JSFiles, result.Statistics.TotalLines)

	sb.WriteString("| Secrets | Vulnerabilities | Endpoints | Network Indicators |\n")
	sb.WriteString("|---|---|---|---|\n")
	fmt.Fprintf(&sb, "| %d | %d | %d | %d |\n\n", len(result.Secrets), len(result.Vulns), len(result.Endpoints), len(result.Network))

	if len(findings) == 0 {
		sb.WriteString("No findings.\n")
	} else {
		sb.WriteString("| Severity | Category | Type | File | Line | Detail |\n")
		sb.WriteString("|---|---|---|---|---|---|\n")
		for _, f := range findings {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %d | %s |\n",
				strings.ToUpper(f.Severity), f.Category, f.Title, filepath.Base(f.File), f.Line, markdownEscape(f.Detail))
		}
	}

	path := filepath.Join(eng.RunDir, "report.md")
	if err := os.WriteFile(path, []byte(sb.String()), 0644); err != nil {
		return err
	}
	console.PrintStep(fmt.Sprintf("Generated markdown report: %s", path), "+")
	return nil
}

func markdownEscape(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// --- SARIF 2.1.0 ---
// Minimal subset of the spec needed for GitHub Code Scanning / GitLab
// Security / DefectDojo to ingest findings: one rule per distinct
// category+type, one result per finding with a file:line location.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	ShortDescription sarifText `json:"shortDescription"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID             string            `json:"ruleId"`
	Level              string            `json:"level"`
	Message            sarifText         `json:"message"`
	Locations          []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func severityToSarifLevel(sev string) string {
	switch sev {
	case "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func (eng *Engine) writeSARIF(result *models.ScanResult) error {
	findings := buildReportFindings(result)

	seenRules := map[string]bool{}
	var rules []sarifRule
	var results []sarifResult

	for _, f := range findings {
		if !seenRules[f.RuleID] {
			seenRules[f.RuleID] = true
			rules = append(rules, sarifRule{ID: f.RuleID, ShortDescription: sarifText{Text: f.Title}})
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   severityToSarifLevel(f.Severity),
			Message: sarifText{Text: fmt.Sprintf("%s: %s", f.Title, f.Detail)},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: filepath.ToSlash(f.File)},
					Region:           sarifRegion{StartLine: line},
				},
			}},
		}
		if f.ID != "" {
			// Lets GitHub Code Scanning track a finding across commits even
			// when its line moves.
			res.PartialFingerprints = map[string]string{"byakugan/v1": f.ID}
		}
		results = append(results, res)
	}

	log := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: version.Name, Version: version.Version, Rules: rules}},
			Results: results,
		}},
	}

	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(eng.OutputFile, data, 0644)
}
