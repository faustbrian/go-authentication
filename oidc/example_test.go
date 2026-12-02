package oidc_test

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	upstreamoidc "github.com/coreos/go-oidc/v3/oidc"
	authoidc "github.com/faustbrian/go-authentication/oidc/v2"
	"github.com/faustbrian/go-authentication/v3/authtest"
	jose "github.com/go-jose/go-jose/v4"
)

func ExampleNewWithKeySet() {
	private := externalRSAFixture.keys[0]
	keys := &upstreamoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&private.PublicKey}}
	now := time.Unix(1_800_000_000, 0).UTC()
	validator, err := authoidc.NewWithKeySet(authoidc.Config{
		Issuer: "https://issuer.example.test", ClientID: "client",
		Algorithms: []string{"RS256"}, Clock: authtest.NewClock(now),
	}, keys)
	if err != nil {
		panic(err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: private},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "key"),
	)
	if err != nil {
		panic(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"sub": "user", "iss": "https://issuer.example.test", "aud": "client",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	signed, err := signer.Sign(payload)
	if err != nil {
		panic(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		panic(err)
	}
	principal, err := validator.ValidateBearer(context.Background(), compact)
	fmt.Println(err, principal.Subject())
	// Output: <nil> user
}
