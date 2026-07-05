package secrets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"js-analyser-go/pkg/httpclient"
	"js-analyser-go/pkg/models"
)

// verifyConcurrency bounds simultaneous provider API calls during --verify.
const verifyConcurrency = 8

// Validator actively checks whether a raw secret value is live by calling its
// provider's API. It returns true only on positive confirmation; any error,
// timeout, or negative response yields false.
type Validator func(ctx context.Context, client *httpclient.Client, secret string) bool

// validators maps a secret pattern type to its live-check. Only single-token
// secrets with a cheap, unambiguous verification endpoint are included here.
// Keys that require a *paired* secret to sign a request (e.g. an AWS access
// key needs its secret key) can't be verified from the token alone and are
// intentionally omitted rather than guessed at.
var validators = map[string]Validator{
	"github_pat":  verifyGitHub,
	"slack_token": verifySlack,
	"stripe_key":  verifyStripe,
}

// HasValidator reports whether a given secret type can be verified.
func HasValidator(secretType string) bool {
	_, ok := validators[secretType]
	return ok
}

// VerifySecrets concurrently verifies every secret whose type has a validator,
// setting its Verified field (true = live, false = rejected). Secrets with no
// validator are left with Verified == nil (unknown). Only ever called when the
// user passes --verify, since it makes live network calls to third parties.
func VerifySecrets(ctx context.Context, client *httpclient.Client, secrets []models.Secret) {
	sem := make(chan struct{}, verifyConcurrency)
	var wg sync.WaitGroup

	for i := range secrets {
		validator, ok := validators[secrets[i].Type]
		if !ok {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, fn Validator) {
			defer wg.Done()
			defer func() { <-sem }()
			live := fn(ctx, client, secrets[idx].Match)
			secrets[idx].Verified = &live
		}(i, validator)
	}
	wg.Wait()
}

func verifyGitHub(ctx context.Context, client *httpclient.Client, secret string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func verifySlack(ctx context.Context, client *httpclient.Client, secret string) bool {
	body := strings.NewReader("token=" + url.QueryEscape(secret))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/auth.test", body)
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var out struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false
	}
	return out.OK
}

func verifyStripe(ctx context.Context, client *httpclient.Client, secret string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.stripe.com/v1/charges?limit=1", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
