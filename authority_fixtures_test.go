package authentication_test

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
)

func fixtureConfig(t *testing.T) (auth.AuthorityConfig, *authoritySource, *authorityClock, ed25519.PrivateKey, auth.AccessTokenClaims) {
	t.Helper()
	_, source, clock, key, c := authorityFixture(t)
	pub := key.Public().(ed25519.PublicKey)
	return auth.AuthorityConfig{Issuer: c.Issuer, Environment: c.Environment, Audience: c.Audience, Algorithm: "EdDSA", Profile: "shared-issuer-v1", AccessKeys: []auth.AuthorityKey{{ID: "key", PublicKey: pub}}, EvidenceKeys: []auth.AuthorityKey{{ID: "key", PublicKey: pub}}, Source: source, Clock: clock, ReadTimeout: time.Second, ClockUncertainty: time.Second, MaximumDelegationDepth: 4, RequiredScopes: []string{"read"}}, source, clock, key, c
}

type externalAuthority struct{ called bool }

func (a *externalAuthority) Authenticate(context.Context, auth.Credential) (auth.Result, error) {
	a.called = true
	return auth.Result{}, nil
}

func (a *externalAuthority) IssuePermanentAccountProof(context.Context, auth.PermanentAccountProofSpec) (auth.PermanentAccountProof, error) {
	a.called = true
	return auth.PermanentAccountProof{}, nil
}
