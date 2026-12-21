# Changelog

All notable changes to this module are documented here.

## Unreleased

### Added

- `NewRemoteKeySet` exposes the existing bounded discovery-backed signature
  verifier for explicit reuse by OAuth/OIDC consumers. The shared cache retains
  rotation, freshness and retired-key policy; direct calls enforce token size
  and cancellation. Full ID-token claim validation remains with the consumer.

- Explicit Google Accounts discovery-backed and caller-keyed constructors that
  accept only Google's two documented signed ID-token issuer forms and project
  one canonical issuer/subject identity. Existing constructors remain strict;
  signature/claims/nonce/hash checks and discovery/key/resource policy are
  unchanged. This is issuer compatibility, not a Google OAuth flow or catalog.

## 2.0.0 - 2026-10-28

### Changed

- Move the module to `github.com/faustbrian/go-authentication/oidc/v2` on root
  `github.com/faustbrian/go-authentication/v3`, so validators return root v3
  principals and failures. Principals are now admitted under the root v3
  default limits on per-string and total string bytes, identity entries and
  claim nodes, so tokens whose claims exceed them are rejected. Only the latest
  major receives security fixes.

### Removed

- Remove the deprecated `Clock` alias; pass a `clock.Clock`.

## 1.1.0 - 2026-10-22

### Changed

- Publish schema-v2 cohesion metadata for OIDC discovery and validation, with
  an immutable Golib ecosystem-index entry point.
- Reconcile `go-authentication` and `go-clock` v1.0.0 with their public SumDB
  identities and adopt the shared v1.4.0 W14 validation contract.

### Documentation

- Clarify source ownership, callback/provider obligations and actual admission/
  lifecycle limits without changing executable behavior or published bindings.

- Link ecosystem and Service edge family guidance to the immutable v1.4.0
  documentation release.
- Record the behavior-neutral review of reported RFC 9110 Erratum 9162 without
  changing remote-refresh lifecycle decisions.
- Move detailed module guidance behind a concise README and documentation index.
- Use human-oriented section names and package-owned documentation links.
- Make the current [OIDC specification decisions](docs/specification-decisions.md)
  machine-auditable and preserve their content identities below.
- OIDC-DEC-013 sha256:7862568bda041be5351e305d4c0b0601915881f607cdf07778192a06040d6580
- OIDC-DEC-014 sha256:d8eaa1a9269ebed0d7a32f7c5d8ee3db0ca5411d1d23286e90a07d17f467d35b
- OIDC-DEC-015 sha256:8a730e1092d800d5ff9cf762c62275fa10972ff6624ce6313878008cd2107158
- OIDC-DEC-016 sha256:d9d2d340034d6ac47885e392f47bcbe6c761c5db3a06e7e638d907a98b2be2e4
- OIDC-DEC-016 sha256:df4330289370532d844d6ffb21970987e0e9ac44dd5bb2430f8eff9316ec0e57
- OIDC-DEC-017 sha256:10222ec1a08f1bf2f6f22ecdf6d4ba0384ec1506078b053db6dd2b2d02600837
- OIDC-DEC-017 sha256:0daaa9acad410d09786280051445fc9ca34f43977f5cca33c0021b7eb153dc8c
- OIDC-DEC-018 sha256:39a63d7aa2684d1e0fcb9fb25b35b37e1f653a85745495f95417730654f84292
- OIDC-DEC-019 sha256:890c583c8ffe0866484e6e3ab12fde81122e8a961fb46c4fceee61ebbebab579
- OIDC-DEC-020 sha256:fb171717c43a00340aa7f6bad8cb6bd95d8ed5f547006448cfddc2a239cfe638
- OIDC-DEC-021 sha256:fb29adf4b5479787e3fc8638c0d0876e3db34528dba44b52df1225bf7df54de4
- OIDC-DEC-021 sha256:67a5aa86c5ea78034550cbf3a8138c8b7ad088282a467d51ae6a74d81b383cda
- OIDC-DEC-001 sha256:de0f2a9341f2b699d11ac60048b4e66d4af69d6f7e1b3b32d9a636b5f81ec5c0
- OIDC-DEC-001 sha256:4a66bca4ec8200a15a86b110b0b5c60ae86ca16600765787c1714983455386d6
- OIDC-DEC-001 sha256:6ba7b1e244cf0ae1a14c200515d883d39e035890281521def6fbaed6690e8358
- OIDC-DEC-001 sha256:7a8b3a530b11376165d53bff2bb4d69d6c4e830242756e01786cbfef0d6f3916
- OIDC-DEC-002 sha256:17d52910558346e83e730bfde30463b7b3a85ee35ebfeb6c2bb6db3fd68e6214
- OIDC-DEC-002 sha256:fcf599c001a9f87e32ab4a4af47b0376728ef2a0ca990fcb0a73b021493cba47
- OIDC-DEC-002 sha256:a7e345590a417f6a54846614718e1855e8f01f5a4c7742f4cd7d9fb2c9455d5b
- OIDC-DEC-002 sha256:4c27a577b83f66e89a14a72c68de31f5c163a45438916d71b2515d719ea1beff
- OIDC-DEC-003 sha256:84732d47629eb903348bb1a04c007b8bff3433af03a6711753c13af3bd02c821
- OIDC-DEC-003 sha256:fbfa2fb5bd42ddda1b26064f7a300494c81c7d3939032aa9e09d36cbfd550327
- OIDC-DEC-003 sha256:e402150439139883ca569b17086da09bc4a31d9a18168d06f72131c57d36f4a6
- OIDC-DEC-004 sha256:a0828dbd1c4d0daf6a6e0a758d986c12eb13e842b2976ab4f7e43e4be1852581
- OIDC-DEC-004 sha256:52c4a5c44f49ed05eb78fd4ac37ffa88b7cbfc52641d00a1c5c4e1dce640c508
- OIDC-DEC-004 sha256:f7fea8e2be978eff5fcf774078066a525a1d1d44f5aa4502c79bfced0fb1f1aa
- OIDC-DEC-004 sha256:11e7aeea297ffd3e56f9b90c9fc490f6804c589830cd10e50c6cc9d609d8b55e
- OIDC-DEC-005 sha256:9123fc1514132f32516e70fc3b6c64958f28c30d647ce8b0b211928183e7dccd
- OIDC-DEC-005 sha256:b5c8765843d6894ce8ed326f22e0dde7a6d62c189a149167c94cfd12defb5ba7
- OIDC-DEC-006 sha256:d87227e2616911c9e1aed3eb066401823d0930d3823e2cff54d60f45ca78e382
- OIDC-DEC-006 sha256:b093acb2b2e6664ee033abd232ba020418585bd9c600f5c8d28e94344ade85bc
- OIDC-DEC-006 sha256:3eb21f03f56e588fa3ef488f91cbc153e125a30438378df31e05217da79c3e47
- OIDC-DEC-006 sha256:c54c2b9ba203848c23ffe950717fae78aa531df61665fa1ceb5c07689035ddd7
- OIDC-DEC-007 sha256:95b6aac22b4b286d8722e26c52e12e5cee05a69a38dfc48664e2ff9ff6e12258
- OIDC-DEC-007 sha256:7f19497d534fe8670fdf276f1e133823ee19a1b39688188d86fe2dfda06fdc3a
- OIDC-DEC-008 sha256:3368b6b11ccdf96302ee15b32b3431f295f959d1fbbf2705b9865568bfeebf75
- OIDC-DEC-008 sha256:c12dbd3ff3d66dad907a1aaac71e5eb4e47d88b78d276e2a988573ab4bcb8891
- OIDC-DEC-009 sha256:7f1254754e91cdbd16b927540dbdd0622405460792eca468c25327b20a905b4c
- OIDC-DEC-009 sha256:7002d7631b3249f2cd42c864d97846de7931b0fae6014396125392970d976bcd
- OIDC-DEC-010 sha256:f7909c473937446e2ae83dcc52f5020bd22c3a94bb0f56e18ed058d47b395215
- OIDC-DEC-011 sha256:818c068a1c4bbca20d91854a6dd5146b760bd2b9a909637b31199e7eef5983a2
- OIDC-DEC-012 sha256:afba367424b1bb76c608a91d80f2f54244ba67ad4f267b6fc861987813fb5204

## [1.0.3] - 2026-10-09

### Changed

- Adopt go-authentication v1.2.2 and go-clock v1.2.0 while preserving
  issuer, nonce, discovery, remote-key refresh, and caller-owned lifecycle
  contracts. The adapter retains its published root-v1 nominal types.
- Use Go 1.27.2 for development and CI while retaining Go 1.27.0 as
  the public module minimum. Rebuild applications with the patched compiler
  to receive standard-library security fixes.

## [1.0.2] - 2026-10-03

### Changed

- Adopt coreos/go-oidc v3.21.0. Caller-supplied upstream `RemoteKeySet`
  implementations now ignore unsupported JWK types alongside usable signing
  keys, rather than rejecting the entire key set. The package-owned discovery
  and JWKS parser used by `New` retains its existing strict policy.

## 1.0.0 - 2026-08-25

### Documentation

- Link the package README to package-owned documentation.

### Security

- Reject duplicate discovery/JWKS members, invalid response media types,
  oversized headers, null or wrongly typed standard metadata, empty JWK
  operation policy, encryption-only keys, ambiguous missing key IDs,
  non-loopback HTTP providers, retired-key rollback, malformed standard JOSE
  headers and protocol claims, distributed-claim tokens, lossy numeric
  decoding, and non-ASCII or oversized subjects; preserve private JSON numbers
  without `float64` coercion.
- Preserve fractional temporal boundaries, validate every claim before nonce
  consumption, keep nonce cancellation unavailable, and prevent a canceled
  refresh owner from poisoning other callers.

- Enforce exact token issuers, trusted additional audiences, duplicate-audience
  rejection, provider-advertised algorithms, strict metadata, and fail-closed
  JWKS expiry during provider outages.
- Bound and synchronize discovery plus metadata/JWKS refresh, eagerly initialize
  keys, probe unknown key IDs after a cooldown, spread refresh with per-instance
  jitter, and redact provider failures.
- Enforce hard configuration ceilings and algorithm-specific public-key shape
  and size bounds before accepting provider keys.
- Support caller-owned nonce replay checks with panic containment and optional
  `at_hash` and `c_hash` validation through `ValidateIDToken`.

### Added

- Add the stable OpenID Connect, JOSE, JSON, HTTP, cache, rotation, lifecycle,
  and diagnostic specification decision register with executable evidence.
- Add specification, public-option, failure, lifecycle, fleet-refresh, fuzz,
  interoperability, and benchmark hardening evidence, including a pinned Google
  discovery snapshot and an ephemeral provider-issued token from an immutable
  Keycloak 26.3.2 image.

- Add `TrustedAudiences`, `TokenBinding`, and `ValidateIDToken` for explicit
  multi-audience and front-channel token-binding policy.
- Document supported profiles, exclusions, setup, adoption, cache rotation,
  concurrency, cancellation, resource lifetime, security, migration, and FAQ.

### Distribution

- Include the canonical MIT licence in the independently published module.

### Compatibility

- Added a pinned module export baseline so incompatible public API changes
  fail the canonical repository gate.

### Changed

- Publish the module from its standalone `github.com/faustbrian/go-authentication/oidc` identity while preserving its documented API and behavior.
- Refresh local `v0.0.0` owned-module checksums after dependency manifests and
  release notes were normalized; runtime behavior and public APIs are
  unchanged.
- Require owned sibling modules at local `v0.0.0`; clean external consumers
  pin each module to an exact main pseudo-version.

- Refresh owned-module checksums against the final consolidated archives.
- Normalized standalone module metadata against the canonical owned dependency
  graph, including complete checksums for clean consumer resolution.
- Refreshed the canonical authentication checksum after its test archive
  changed, preserving isolated module verification.
- Refreshed the canonical authentication checksum after its API compatibility
  baseline was normalized to the module boundary.

[1.0.2]: https://github.com/faustbrian/go-authentication/compare/oidc/v1.0.1...oidc/v1.0.2
