package oidc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authoidc "github.com/faustbrian/go-authentication/oidc/v2"
	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authentication/v3/authtest"
)

// This is also the signature-only collaborator shape consumed by enterprise
// OAuth/OIDC. The downstream validator must still enforce all token claims.
type signatureVerifier interface {
	VerifySignature(context.Context, string) ([]byte, error)
}

func TestPublicRemoteKeySetRotatesAndRefusesStaleKeys(t *testing.T) {
	first, second := rsaKey(t), rsaKey(t)
	state := &oidcServerState{keyID: "first", publicKey: &first.PublicKey}
	server := httptest.NewServer(http.HandlerFunc(state.handler))
	t.Cleanup(server.Close)
	state.issuer = server.URL
	clock := authtest.NewClock(oidcNow)
	config := authoidc.Config{
		Issuer: server.URL, ClientID: "client", Algorithms: []string{"RS256"},
		Clock: clock, InsecureHTTP: true, HTTPClient: server.Client(),
		MinRefreshInterval: time.Second, MaxRefreshInterval: time.Second,
		MaxHTTPBodyBytes: 32 * 1024, MaxKeys: 8, MaxTokenBytes: 4096,
	}
	keys, err := authoidc.NewRemoteKeySet(t.Context(), config)
	if err != nil {
		t.Fatal("construct bounded signature collaborator", err)
	}
	var signatures signatureVerifier = keys
	claims := map[string]any{"sub": "user", "iss": server.URL, "aud": "client",
		"iat": oidcNow.Unix(), "exp": oidcNow.Add(time.Hour).Unix()}
	expected, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	firstToken := signIDTokenWithKeyID(t, first, "first", claims)
	if payload, err := signatures.VerifySignature(t.Context(), firstToken); err != nil || !bytes.Equal(payload, expected) {
		t.Fatal("initial signature did not return the exact signed payload", err)
	}
	validator, err := authoidc.NewWithKeySet(config, keys)
	if err != nil {
		t.Fatal("compose existing claim validator", err)
	}
	if _, err := validator.ValidateBearer(t.Context(), firstToken); err != nil {
		t.Fatal("initial trusted key did not reach the existing validator", err)
	}

	state.set("second", &second.PublicKey, http.StatusOK)
	clock.Advance(time.Second)
	secondToken := signIDTokenWithKeyID(t, second, "second", claims)
	if _, err := validator.ValidateBearer(t.Context(), secondToken); err != nil {
		t.Fatal("rotated key did not reach the existing validator", err)
	}
	if payload, err := signatures.VerifySignature(t.Context(), firstToken); err == nil || payload != nil {
		t.Fatal("retired key remained accepted after rotation")
	}

	claims["iss"] = server.URL + "/another-issuer"
	wrongIssuer := signIDTokenWithKeyID(t, second, "second", claims)
	if _, err := validator.ValidateBearer(t.Context(), wrongIssuer); !errors.Is(err, authentication.ErrCredentialsRejected) {
		t.Fatal("signature-only composition bypassed exact issuer validation", err)
	}
	state.set("second", &second.PublicKey, http.StatusServiceUnavailable)
	if payload, err := signatures.VerifySignature(t.Context(), secondToken); err != nil || !bytes.Equal(payload, expected) {
		t.Fatal("fresh cached key was lost during an outage", err)
	}
	clock.Advance(time.Second)
	if payload, err := signatures.VerifySignature(t.Context(), secondToken); err == nil || payload != nil {
		t.Fatal("expired key authenticated through a failed refresh")
	}
	state.set("second", &second.PublicKey, http.StatusOK)
	state.mutex.Lock()
	state.issuer = server.URL + "/another-issuer"
	state.mutex.Unlock()
	clock.Advance(time.Second)
	if payload, err := signatures.VerifySignature(t.Context(), secondToken); err == nil || payload != nil {
		t.Fatal("metadata refresh changed the trusted issuer")
	}
}

func TestPublicRemoteKeySetBoundsDirectSignatureInputs(t *testing.T) {
	private := rsaKey(t)
	state := &oidcServerState{keyID: "current", publicKey: &private.PublicKey}
	server := httptest.NewServer(http.HandlerFunc(state.handler))
	t.Cleanup(server.Close)
	state.issuer = server.URL
	keys, err := authoidc.NewRemoteKeySet(t.Context(), authoidc.Config{
		Issuer: server.URL, ClientID: "client", Algorithms: []string{"RS256"},
		Clock: authtest.NewClock(oidcNow), InsecureHTTP: true, HTTPClient: server.Client(), MaxTokenBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	valid := signIDTokenWithKeyID(t, private, "current", map[string]any{"sub": "signed"})
	if payload, err := keys.VerifySignature(ctx, valid); !errors.Is(err, context.Canceled) || payload != nil {
		t.Fatal("fresh cached key ignored caller cancellation", err)
	}
	oversized := signIDTokenWithKeyID(t, private, "current", map[string]any{"sub": strings.Repeat("a", 1024)})
	for _, raw := range []string{"", "malformed", oversized} {
		if payload, err := keys.VerifySignature(t.Context(), raw); err == nil || payload != nil {
			t.Fatal("invalid or oversized direct signature input was accepted")
		}
	}
	//glippy:ignore nil-context -- Intentional invalid input verifies the public signature verifier rejects a nil context.
	if payload, err := keys.VerifySignature(nil, valid); err == nil || payload != nil {
		t.Fatal("nil direct signature context was accepted")
	}
}

func TestPublicRemoteKeySetRejectsWrongDiscoveryIssuer(t *testing.T) {
	state := &oidcServerState{issuer: "https://another-issuer.example"}
	server := httptest.NewServer(http.HandlerFunc(state.handler))
	t.Cleanup(server.Close)
	config := authoidc.Config{
		Issuer: server.URL, ClientID: "client", Algorithms: []string{"RS256"},
		Clock: authtest.NewClock(oidcNow), InsecureHTTP: true, HTTPClient: server.Client(),
	}
	if keys, err := authoidc.NewRemoteKeySet(t.Context(), config); !errors.Is(err, authentication.ErrInvalidConfiguration) || keys != nil {
		t.Fatal("discovery selected a different issuer", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if keys, err := authoidc.NewRemoteKeySet(ctx, config); !errors.Is(err, context.Canceled) || keys != nil {
		t.Fatal("canceled construction returned a key collaborator", err)
	}
	if keys, err := authoidc.NewRemoteKeySet(t.Context(), authoidc.Config{}); !errors.Is(err, authentication.ErrInvalidConfiguration) || keys != nil {
		t.Fatal("invalid configuration returned a key collaborator", err)
	}
	//glippy:ignore nil-context -- Intentional invalid input verifies the public constructor rejects a nil context.
	if keys, err := authoidc.NewRemoteKeySet(nil, config); !errors.Is(err, authentication.ErrInvalidConfiguration) || keys != nil {
		t.Fatal("nil constructor context returned a key collaborator", err)
	}
}
