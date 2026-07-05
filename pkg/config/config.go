// Package config loads an optional JSON config file so signatures and
// settings can be updated without recompiling. JSON (not TOML) is used
// deliberately: the project is zero-dependency by design, and Go's standard
// library ships a JSON parser but no TOML parser.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// SecretPattern is a user-supplied secret signature. It mirrors the built-in
// pattern shape but lives here (neutral, dependency-free) so the CLI and
// engine can pass it around without importing the secrets scanner.
type SecretPattern struct {
	Name                 string `json:"name"`
	Regex                string `json:"regex"`
	Confidence           int    `json:"confidence"`
	RequiresEntropyCheck bool   `json:"requires_entropy_check"`
}

// Config is the on-disk configuration. Additional sections (vuln rules,
// ignore lists, setting overrides) can be added here as the roadmap advances.
type Config struct {
	SecretPatterns []SecretPattern `json:"secret_patterns"`
}

// DefaultNames are the filenames auto-detected in the working directory when
// no explicit --config path is given.
var DefaultNames = []string{"byakugan.json", ".byakugan.json"}

// Discover returns the path to a config file in dir matching one of the
// default names, or "" if none exists.
func Discover(dir string) string {
	for _, name := range DefaultNames {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// Load reads and parses a config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
