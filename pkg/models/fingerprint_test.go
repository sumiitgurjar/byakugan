package models

import "testing"

func TestFingerprintDeterministic(t *testing.T) {
	a := Fingerprint("secret-aws", "/proj/app.js", 10, "AKIA0", "/proj")
	b := Fingerprint("secret-aws", "/proj/app.js", 10, "AKIA0", "/proj")
	if a != b {
		t.Fatal("fingerprint is not deterministic for identical input")
	}
	if len(a) != 64 {
		t.Errorf("expected a 64-char SHA-256 hex digest, got %d chars", len(a))
	}
	if c := Fingerprint("secret-aws", "/proj/app.js", 11, "AKIA0", "/proj"); a == c {
		t.Error("a different line should change the fingerprint")
	}
	if c := Fingerprint("secret-aws", "/proj/app.js", 10, "AKIA1", "/proj"); a == c {
		t.Error("a different match value should change the fingerprint")
	}
}

func TestFingerprintBaseRelative(t *testing.T) {
	// The same file relative to different project roots must fingerprint the
	// same, so IDs are stable across machines/working directories.
	a := Fingerprint("r", "/home/x/proj/app.js", 1, "m", "/home/x/proj")
	b := Fingerprint("r", "/srv/ci/proj/app.js", 1, "m", "/srv/ci/proj")
	if a != b {
		t.Error("base-relative paths should fingerprint equally")
	}
}

func TestAssignIDsAndFilterNew(t *testing.T) {
	r := &ScanResult{
		Secrets: []Secret{{Type: "aws", Match: "AKIA", File: "a.js", Line: 1}},
		Vulns:   []VulnFlag{{Type: "xss", Sink: "eval", File: "a.js", Line: 2, Severity: "high"}},
	}
	r.AssignIDs("")
	if r.Secrets[0].ID == "" || r.Vulns[0].ID == "" {
		t.Fatal("AssignIDs left an empty ID")
	}

	// Filtering against a baseline containing the result's own IDs suppresses
	// everything (nothing is new).
	suppressed := r.FilterNewAgainst(r.FindingIDs())
	if suppressed != 2 {
		t.Errorf("expected 2 findings suppressed, got %d", suppressed)
	}
	if len(r.Secrets) != 0 || len(r.Vulns) != 0 {
		t.Error("expected all findings filtered out against their own baseline")
	}
}

func TestFilterNewKeepsGenuinelyNew(t *testing.T) {
	r := &ScanResult{Secrets: []Secret{{Type: "aws", Match: "AKIA", File: "a.js", Line: 1}}}
	r.AssignIDs("")
	// Baseline with an unrelated ID keeps our finding.
	if suppressed := r.FilterNewAgainst(map[string]bool{"deadbeef": true}); suppressed != 0 {
		t.Errorf("expected 0 suppressed, got %d", suppressed)
	}
	if len(r.Secrets) != 1 {
		t.Error("a finding absent from the baseline should be retained")
	}
}

func TestHasFindingAtOrAbove(t *testing.T) {
	r := &ScanResult{
		Vulns:   []VulnFlag{{Severity: "medium"}},
		Secrets: []Secret{{Confidence: "low"}},
	}
	if !r.HasFindingAtOrAbove("medium") {
		t.Error("a medium vuln should meet a medium threshold")
	}
	if !r.HasFindingAtOrAbove("low") {
		t.Error("a lower threshold should be met")
	}
	if r.HasFindingAtOrAbove("high") {
		t.Error("no high-severity finding is present")
	}

	// Secret confidence participates in the gate too.
	hi := &ScanResult{Secrets: []Secret{{Confidence: "high"}}}
	if !hi.HasFindingAtOrAbove("high") {
		t.Error("a high-confidence secret should meet a high threshold")
	}

	// Endpoints/network are informational and never trip the gate above info.
	info := &ScanResult{Endpoints: []Endpoint{{Path: "/x"}}, Network: []NetworkIndicator{{Value: "1.2.3.4"}}}
	if info.HasFindingAtOrAbove("low") {
		t.Error("informational findings should not trip a low threshold")
	}
}
