package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndDiscover(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "byakugan.json")
	body := `{"secret_patterns":[{"name":"x","regex":"abc[0-9]+","confidence":50,"requires_entropy_check":true}]}`
	if err := os.WriteFile(p, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	if got := Discover(dir); got != p {
		t.Errorf("Discover = %q, want %q", got, p)
	}

	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.SecretPatterns) != 1 {
		t.Fatalf("got %d patterns, want 1", len(c.SecretPatterns))
	}
	got := c.SecretPatterns[0]
	if got.Name != "x" || got.Regex != "abc[0-9]+" || got.Confidence != 50 || !got.RequiresEntropyCheck {
		t.Errorf("parsed pattern = %+v", got)
	}
}

func TestDiscoverNone(t *testing.T) {
	if got := Discover(t.TempDir()); got != "" {
		t.Errorf("Discover on empty dir = %q, want empty", got)
	}
}

func TestLoadBadJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte(`{not valid json`), 0644)
	if _, err := Load(p); err == nil {
		t.Error("expected an error loading malformed JSON")
	}
}
