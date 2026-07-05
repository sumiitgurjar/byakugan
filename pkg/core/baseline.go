package core

import (
	"encoding/json"
	"os"

	"js-analyser-go/pkg/models"
)

// loadBaselineIDs reads a prior scan.json report and returns the set of
// finding IDs it contains, for --baseline diffing. The baseline must have
// been produced by a version that assigns IDs (schema with "id" fields);
// findings missing an ID contribute an empty-string key, which harmlessly
// never matches a freshly-fingerprinted finding.
func loadBaselineIDs(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var prior models.ScanResult
	if err := json.Unmarshal(data, &prior); err != nil {
		return nil, err
	}
	return prior.FindingIDs(), nil
}
