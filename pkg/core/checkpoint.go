package core

import (
	"encoding/json"
	"os"
	"path/filepath"

	"js-analyser-go/pkg/models"
)

const checkpointFileName = ".scan_state.json"

// checkpointState is persisted when a scan is interrupted so a later run
// against the same project dir + target can skip already-scanned documents
// per scanner and pick up where it left off, instead of starting over.
type checkpointState struct {
	Target string `json:"target"`
	// RunDir is the timestamped output folder the interrupted run was
	// writing reports into; resuming continues in that same folder instead
	// of starting a new one.
	RunDir    string                     `json:"run_dir"`
	Completed map[string]map[string]bool `json:"completed"` // scanner name -> file sha256 -> done
	Partial   models.ScanResult          `json:"partial_result"`
}

func checkpointPath(projectDir string) string {
	return filepath.Join(projectDir, checkpointFileName)
}

// loadCheckpoint returns a previously saved checkpoint for this exact
// target, or nil if there isn't one (nothing to resume, or it belongs to a
// different target that happens to share a project dir).
func loadCheckpoint(projectDir string, target string) *checkpointState {
	data, err := os.ReadFile(checkpointPath(projectDir))
	if err != nil {
		return nil
	}
	var state checkpointState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil
	}
	if state.Target != target {
		return nil
	}
	return &state
}

func saveCheckpoint(projectDir string, state *checkpointState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(checkpointPath(projectDir), data, 0644)
}

func deleteCheckpoint(projectDir string) {
	os.Remove(checkpointPath(projectDir))
}
