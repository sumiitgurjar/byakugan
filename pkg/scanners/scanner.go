package scanners

import (
	"context"

	"js-analyser-go/pkg/models"
)

// RunContext bundles the per-run inputs every scanner needs beyond the
// document list itself: a cancellation signal for graceful interrupts, a
// progress callback for per-document visibility, and the set of documents
// (keyed by SHA256) this scanner already finished in a prior, interrupted
// run so resumed scans don't redo completed work.
type RunContext struct {
	Ctx            context.Context
	OnProgress     func()
	MarkDone       func(sha256 string)
	AlreadyDone    map[string]bool
	TargetBaseDomain string
}

// Done reports whether a document (by content hash) was already scanned by
// this scanner in a previous run and should be skipped on resume.
func (rc RunContext) Done(sha256 string) bool {
	return rc.AlreadyDone != nil && rc.AlreadyDone[sha256]
}

// Cancelled reports whether the run's context has been cancelled (e.g. the
// user hit Ctrl+C), so a scanner's per-document loop can stop early.
func (rc RunContext) Cancelled() bool {
	return rc.Ctx != nil && rc.Ctx.Err() != nil
}

type Scanner interface {
	Name() string
	Scan(documents []*models.JSDocument, rc RunContext) interface{}
}
