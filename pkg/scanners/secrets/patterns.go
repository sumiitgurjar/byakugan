package secrets

type PatternInfo struct {
	Regex      string
	Confidence int
	// RequiresEntropyCheck marks loose, catch-all patterns whose captured
	// value must pass a Shannon entropy threshold before being reported,
	// since their char classes also match low-randomness placeholder text.
	RequiresEntropyCheck bool
}

var DefaultPatterns = map[string]PatternInfo{
	"aws_access_key": {
		Regex:      `AKIA[0-9A-Z]{16}`,
		Confidence: 95,
	},
	"aws_secret_key": {
		Regex:                `(?i)(?:aws_secret_access_key|aws_secret|secret_key)\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']`,
		Confidence:           85,
		RequiresEntropyCheck: true,
	},
	"github_pat": {
		Regex:      `ghp_[A-Za-z0-9]{20,}`,
		Confidence: 100,
	},
	"jwt": {
		Regex:      `eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`,
		Confidence: 80,
	},
	"google_api": {
		Regex:      `AIza[0-9A-Za-z\-_]{35}`,
		Confidence: 95,
	},
	"slack_token": {
		Regex:      `xox[bapr]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}`,
		Confidence: 95,
	},
	"stripe_key": {
		Regex:      `sk_(?:live|test)_[0-9a-zA-Z]{24}`,
		Confidence: 95,
	},
	"slack_webhook": {
		Regex:      `https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}`,
		Confidence: 100,
	},
	"google_oauth": {
		Regex:      `[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`,
		Confidence: 90,
	},
	"mailgun_key": {
		Regex:      `key-[0-9a-zA-Z]{32}`,
		Confidence: 90,
	},
	"twilio_sid": {
		Regex:      `AC[a-f0-9]{32}`,
		Confidence: 85,
	},
	"twilio_auth": {
		Regex:      `(?i)twilio.*[a-f0-9]{32}`,
		Confidence: 80,
	},
	"private_key": {
		Regex:      `-----BEGIN [A-Z ]+ PRIVATE KEY-----`,
		Confidence: 100,
	},
	"sendgrid_key": {
		Regex:      `SG\.[a-zA-Z0-9_\-\.]{64}`,
		Confidence: 95,
	},
	"generic_secret": {
		Regex:                `(?i)(?:api_key|apikey|client_secret|db_password)\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']`,
		Confidence:           60,
		RequiresEntropyCheck: true,
	},
	"authorization_token": {
		Regex:      `(?i)(?:authorization|auth|token|bearer|signature)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']`,
		Confidence: 75,
	},
}
