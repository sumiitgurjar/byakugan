package secrets

import (
	"context"
	"testing"

	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/scanners"
)

func noopRunContext() scanners.RunContext {
	return scanners.RunContext{
		Ctx:        context.Background(),
		OnProgress: func() {},
		MarkDone:   func(string) {},
	}
}

func scanText(sc *SecretScanner, text string) []models.Secret {
	doc := models.NewJSDocument("t.js", "", text)
	out := sc.Scan([]*models.JSDocument{doc}, noopRunContext())
	return out.([]models.Secret)
}

func TestCustomPatternDetected(t *testing.T) {
	sc := NewSecretScanner(map[string]PatternInfo{
		"acme_key": {Regex: "ACME-[0-9]{6}", Confidence: 90},
	})
	found := false
	for _, s := range scanText(sc, `var k = "ACME-123456";`) {
		if s.Type == "acme_key" {
			found = true
		}
	}
	if !found {
		t.Error("custom config pattern was not detected by the scanner")
	}
}

func TestBuiltinPatternStillDetectedWithNilExtra(t *testing.T) {
	sc := NewSecretScanner(nil)
	found := false
	for _, s := range scanText(sc, `const k = "AKIAABCDEFGHIJKLMNOP";`) {
		if s.Type == "aws_access_key" {
			found = true
		}
	}
	if !found {
		t.Error("built-in aws_access_key pattern should still be detected with nil extra patterns")
	}
}

func TestEntropyGateRejectsLowRandomness(t *testing.T) {
	sc := NewSecretScanner(nil)
	// generic_secret requires an entropy check; an all-zero value is low
	// entropy and must be dropped.
	for _, s := range scanText(sc, `var c = {api_key: "0000000000000000"};`) {
		if s.Type == "generic_secret" {
			t.Error("low-entropy generic secret should have been filtered out")
		}
	}
}
