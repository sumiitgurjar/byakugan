package secrets

import (
	"context"
	"testing"

	"js-analyser-go/pkg/models"
)

func TestHasValidator(t *testing.T) {
	if !HasValidator("github_pat") {
		t.Error("github_pat should have a validator")
	}
	if !HasValidator("stripe_key") {
		t.Error("stripe_key should have a validator")
	}
	// AWS access keys can't be verified from the token alone (they need the
	// paired secret to sign a request), so they intentionally have none.
	if HasValidator("aws_access_key") {
		t.Error("aws_access_key should not have a single-token validator")
	}
}

func TestVerifySecretsSkipsUnknownTypes(t *testing.T) {
	// A secret whose type has no validator must be left Verified==nil and must
	// trigger no network call — a nil client here would panic if one were made.
	secrets := []models.Secret{{Type: "aws_access_key", Match: "AKIA0000"}}
	VerifySecrets(context.Background(), nil, secrets)
	if secrets[0].Verified != nil {
		t.Error("a type with no validator should remain unverified (nil)")
	}
}

func TestVerifySecretsCancelledContext(t *testing.T) {
	// With an already-cancelled context, verification should short-circuit and
	// not dereference the nil client.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	secrets := []models.Secret{{Type: "github_pat", Match: "ghp_x"}}
	VerifySecrets(ctx, nil, secrets)
	if secrets[0].Verified != nil {
		t.Error("cancelled context should skip verification, leaving nil")
	}
}
