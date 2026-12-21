# OIDC ID-token validation

`oidc` discovers an OpenID Provider and validates signed OpenID Connect ID
tokens. It owns the authentication trust boundary only: applications retain
OAuth authorization flows, redirects, sessions, cookies, middleware, nonce
storage, and authorization policy.

The module implements the OpenID Connect Core 1.0 ID-token validation rules and
OpenID Connect Discovery 1.0 provider metadata rules. It supports the
authorization-code, implicit, and hybrid ID-token profiles with asymmetric
`RS*`, `PS*`, `ES*`, and `EdDSA` signatures. The provider MUST advertise every
configured algorithm and MUST advertise `RS256`, as required by Discovery.
Symmetric client-secret signatures, encrypted ID tokens, distributed claims,
OAuth flow execution, UserInfo, logout, dynamic registration, and access-token
validation are deliberately excluded.

Google's two documented ID-token issuer forms are available only through the
explicit `NewGoogleAccounts` or `NewGoogleAccountsWithKeySet` constructors.
They preserve strict canonical HTTPS configuration/discovery and project one
canonical issuer after full original-token validation. Existing constructors
remain strict. See the [selected Google issuer policy](docs/google-accounts.md).

## Install

```sh
go get github.com/faustbrian/go-authentication/oidc/v2@v2.0.0
```

Version 2 composes with root v3 (`github.com/faustbrian/go-authentication/v3`) and removed
the deprecated `Clock` alias; pass a `clock.Clock`. The v1 module remains
published for root v1 but receives no further releases.

## Quick start

```go
validator, err := oidc.New(ctx, oidc.Config{
	Issuer:     "https://accounts.example.com/tenant",
	ClientID:   "web-client",
	Algorithms: []string{"RS256"},
	Clock:      clock.System{},
	NonceValidator: oidc.NonceValidatorFunc(
		func(ctx context.Context, nonce string) error {
			return nonceStore.Consume(ctx, nonce)
		},
	),
})
if err != nil {
	return err
}

principal, err := validator.ValidateIDToken(ctx, rawIDToken, oidc.TokenBinding{
	AccessToken:       accessToken,
	AuthorizationCode: authorizationCode,
})
```

The compiling examples in this module contain complete imports and setup.

## Shared bounded signing keys

`NewRemoteKeySet(ctx, config)` exposes the same discovery-backed, bounded key
cache used by `New` as the existing `coreos/go-oidc` `KeySet` interface. Reuse
that collaborator across command-scoped ID-token validators, or pass it to an
OAuth/OIDC consumer accepting `VerifySignature(context.Context, string)`.
It retains synchronized rotation, freshness expiry and retired-key history,
starts no worker and requires no close operation. The configured HTTP transport
still owns deployment-specific origin, DNS and address restrictions.

This verifies signatures only, not token issuer, audience, times, nonce or
hash bindings. Keep the consuming protocol's full ID-token validation; within
this module use `NewWithKeySet(config, keys)`. Direct calls enforce
`MaxTokenBytes` and cancellation before parsing, and expose the original signed
payload only after successful verification. Neither the payload nor tokens
should be logged.

## Guarantees and limitations

The [complete guide](docs/reference.md) defines ownership, failure semantics,
bounds, concurrency, security, and unsupported behavior. Do not infer
additional guarantees beyond the documented module boundary.

## Documentation

- [Documentation index](docs/README.md)
- [Complete technical guide](docs/reference.md)
- [Specification decision register](docs/specification-decisions.md)
- [Go API reference](https://pkg.go.dev/github.com/faustbrian/go-authentication/oidc/v2)
- [Parent package documentation](../docs/README.md)

## Compatibility and support

This module follows Semantic Versioning. Report vulnerabilities through the
[parent security policy](../SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
