package models

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strconv"
)

// Fingerprint returns a deterministic SHA-256 hex digest identifying a
// finding by its rule, source location, and matched value. Paths are made
// relative to baseDir first so the ID is stable across machines and working
// directories — enabling de-duplication and baseline/diff comparisons.
func Fingerprint(ruleID, file string, line int, match, baseDir string) string {
	rel := relPath(baseDir, file)
	sum := sha256.Sum256([]byte(ruleID + "\x00" + rel + "\x00" + strconv.Itoa(line) + "\x00" + match))
	return hex.EncodeToString(sum[:])
}

func relPath(baseDir, file string) string {
	if baseDir != "" {
		if r, err := filepath.Rel(baseDir, file); err == nil {
			return filepath.ToSlash(r)
		}
	}
	return filepath.ToSlash(file)
}

// AssignIDs populates the deterministic ID of every finding in the result.
// Call once after all scanners have aggregated, before writing output or
// doing baseline/diff comparison.
func (r *ScanResult) AssignIDs(baseDir string) {
	for i := range r.Secrets {
		s := &r.Secrets[i]
		s.ID = Fingerprint("secret-"+s.Type, s.File, s.Line, s.Match, baseDir)
	}
	for i := range r.Vulns {
		v := &r.Vulns[i]
		v.ID = Fingerprint("vuln-"+v.Type, v.File, v.Line, v.Sink, baseDir)
	}
	for i := range r.Endpoints {
		e := &r.Endpoints[i]
		e.ID = Fingerprint("endpoint", e.File, e.Line, e.Method+" "+e.Path, baseDir)
	}
	for i := range r.Network {
		n := &r.Network[i]
		n.ID = Fingerprint("network-"+n.Type, n.File, n.Line, n.Value, baseDir)
	}
}

// FindingIDs returns the set of all finding IDs in the result.
func (r *ScanResult) FindingIDs() map[string]bool {
	ids := make(map[string]bool)
	for _, s := range r.Secrets {
		ids[s.ID] = true
	}
	for _, v := range r.Vulns {
		ids[v.ID] = true
	}
	for _, e := range r.Endpoints {
		ids[e.ID] = true
	}
	for _, n := range r.Network {
		ids[n.ID] = true
	}
	return ids
}

// FilterNewAgainst drops every finding whose ID already appears in the given
// baseline set, retaining only findings introduced since the baseline scan.
// Returns the number of findings suppressed. IDs must be assigned first.
func (r *ScanResult) FilterNewAgainst(baseline map[string]bool) int {
	before := len(r.Secrets) + len(r.Vulns) + len(r.Endpoints) + len(r.Network)

	secrets := r.Secrets[:0]
	for _, s := range r.Secrets {
		if !baseline[s.ID] {
			secrets = append(secrets, s)
		}
	}
	r.Secrets = secrets

	vulns := r.Vulns[:0]
	for _, v := range r.Vulns {
		if !baseline[v.ID] {
			vulns = append(vulns, v)
		}
	}
	r.Vulns = vulns

	endpoints := r.Endpoints[:0]
	for _, e := range r.Endpoints {
		if !baseline[e.ID] {
			endpoints = append(endpoints, e)
		}
	}
	r.Endpoints = endpoints

	network := r.Network[:0]
	for _, n := range r.Network {
		if !baseline[n.ID] {
			network = append(network, n)
		}
	}
	r.Network = network

	after := len(r.Secrets) + len(r.Vulns) + len(r.Endpoints) + len(r.Network)
	return before - after
}

// severityRank orders severities so thresholds can be compared numerically.
// Secret "confidence" values share this scale (high confidence == high).
func severityRank(s string) int {
	switch s {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default: // "info" and anything unrecognized
		return 0
	}
}

// HasFindingAtOrAbove reports whether any vulnerability (by severity) or
// secret (by confidence) meets or exceeds the given threshold. Endpoints and
// network indicators are informational and never trip the gate. Used by the
// --fail-on CI exit-code contract.
func (r *ScanResult) HasFindingAtOrAbove(threshold string) bool {
	min := severityRank(threshold)
	for _, v := range r.Vulns {
		if severityRank(v.Severity) >= min {
			return true
		}
	}
	for _, s := range r.Secrets {
		if severityRank(s.Confidence) >= min {
			return true
		}
	}
	return false
}
