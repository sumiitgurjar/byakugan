package secrets

import (
	"math"
	"regexp"
	"strings"

	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/scanners"
)

// minSecretEntropy is the minimum Shannon entropy (bits/char) a captured
// value must have to be treated as a plausible random secret rather than
// placeholder/test text (e.g. "0000000000000000000000000000000000000000").
const minSecretEntropy = 3.0

// contextRadius bounds how much surrounding text is read for a match's
// context/confidence check. Minified bundles are frequently a single
// multi-megabyte "line", so this must come from doc.Snippet (offset-bound)
// rather than doc.Lines[n], which could be the entire file.
const contextRadius = 100

type SecretScanner struct {
	patterns map[string]*regexp.Regexp
	// info carries the merged (built-in + custom) pattern metadata so Scan
	// resolves confidence/entropy settings from the scanner's own set rather
	// than the global DefaultPatterns map — custom patterns aren't in there.
	info map[string]PatternInfo
}

// NewSecretScanner builds a scanner from the built-in patterns plus any extra
// patterns supplied (e.g. loaded from a config file). An extra pattern with
// the same name as a built-in overrides it.
func NewSecretScanner(extra map[string]PatternInfo) *SecretScanner {
	merged := make(map[string]PatternInfo, len(DefaultPatterns)+len(extra))
	for name, info := range DefaultPatterns {
		merged[name] = info
	}
	for name, info := range extra {
		merged[name] = info
	}

	compiled := make(map[string]*regexp.Regexp)
	for name, info := range merged {
		if re, err := regexp.Compile(info.Regex); err == nil {
			compiled[name] = re
		}
	}
	return &SecretScanner{patterns: compiled, info: merged}
}

func (s *SecretScanner) Name() string {
	return "secrets"
}

func (s *SecretScanner) Scan(documents []*models.JSDocument, rc scanners.RunContext) interface{} {
	var findings []models.Secret

	for _, doc := range documents {
		if rc.Done(doc.SHA256) {
			rc.MarkDone(doc.SHA256)
			rc.OnProgress()
			continue
		}
		if rc.Cancelled() {
			rc.OnProgress()
			continue
		}

		for name, re := range s.patterns {
			matches := re.FindAllStringIndex(doc.Text, -1)
			for _, match := range matches {
				start := match[0]
				end := match[1]
				matchedText := doc.Text[start:end]

				if s.info[name].RequiresEntropyCheck {
					if shannonEntropy(extractQuotedValue(matchedText)) < minSecretEntropy {
						continue
					}
				}

				file, line := doc.Origin(start)
				contextStr := doc.Snippet(start, contextRadius)
				confidence := s.evaluateConfidence(s.info[name].Confidence, matchedText, contextStr)

				findings = append(findings, models.Secret{
					Type:       name,
					Match:      matchedText,
					File:       file,
					Line:       line,
					Confidence: confidence,
					Context:    contextStr,
				})
			}
		}
		rc.MarkDone(doc.SHA256)
		rc.OnProgress()
	}

	return findings
}

func (s *SecretScanner) evaluateConfidence(baseConfidence int, matchText string, context string) string {
	score := baseConfidence
	contextLower := strings.ToLower(context)

	testKeywords := []string{"test", "mock", "dummy", "placeholder", "example", "fake", "demo", "sample"}
	for _, kw := range testKeywords {
		if strings.Contains(contextLower, kw) {
			return "low"
		}
	}

	// Secret indicators increase confidence
	secretKeywords := []string{"key", "secret", "password", "token", "auth", "credential", "private", "cert"}
	for _, kw := range secretKeywords {
		if strings.Contains(contextLower, kw) {
			score += 15
			break
		}
	}

	// Unique character ratio check
	if len(matchText) > 8 {
		uniqueChars := make(map[rune]bool)
		for _, r := range matchText {
			uniqueChars[r] = true
		}
		uniqueRatio := float64(len(uniqueChars)) / float64(len(matchText))
		if uniqueRatio > 0.4 {
			score += 10
		} else if uniqueRatio < 0.2 {
			score -= 20
		}
	}

	if score >= 80 {
		return "high"
	} else if score >= 40 {
		return "medium"
	}
	return "low"
}

// extractQuotedValue pulls the value between the first and last quote
// characters out of a full pattern match like `api_key: "AbCd1234..."`,
// so entropy is measured on the secret itself rather than its keyword prefix.
func extractQuotedValue(match string) string {
	start := strings.IndexAny(match, `"'`)
	if start == -1 {
		return match
	}
	end := strings.LastIndexByte(match, match[start])
	if end <= start {
		return match
	}
	return match[start+1 : end]
}

// shannonEntropy returns the Shannon entropy of s in bits per character.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int)
	for _, r := range s {
		freq[r]++
	}
	length := float64(len(s))
	var entropy float64
	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}
