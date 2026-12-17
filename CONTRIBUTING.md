# Contributing

## Before Editing

1. Read [`AGENTS.md`](AGENTS.md) and the affected package's docs.
2. Run the focused Go tests for the affected package.
3. Identify owned dependencies and reverse dependants of the affected package.
4. Preserve unrelated work and generated/corpus provenance.

## Changes

Keep commits focused and conventional. Update every affected changelog with
the behavior and migration impact. Public API changes require compatibility
evidence and documentation. Specification behavior requires a decision record,
fixture coverage, and interoperability evidence.

New direct dependencies and dependency updates must follow the
[dependency governance policy](AGENTS.md#dependencies-and-supply-chain). Package-local
update bots are forbidden; the root policy owns every module and action update.

Specification-backed changes must follow the
[specification governance contract](AGENTS.md#design), update
the affected stable decision entries, and complete the Specification Decisions
section of the pull request template. An unresolved interpretation or stale
source pin is release-blocking; peer behavior cannot silently select policy.
The authoritative registers are maintained for the
[root module](docs/specification-decisions.md),
[JWT module](jwt/docs/specification-decisions.md), and
[OIDC module](oidc/docs/specification-decisions.md).

Mutation testing is optional and developer-local, not a PR prerequisite.

Do not add package-local workflows, permanent replacements, machine-specific
paths, bypass flags, broad mutation exclusions, or aggregate quality metrics
that hide a failing package.

## Verification

Use Go 1.27.2 from this standalone repository; no sibling checkout or ecosystem
goal ledger is required. Run deterministic tests, including fuzz seeds, then an
explicit active smoke for an affected JWT parser:

```bash
GOWORK=off go test ./...
(cd jwt && GOWORK=off go test . -run '^$' -fuzz '^FuzzInspectCompactJWT$' -fuzztime=2s -timeout=2m)
```

Run affected nested modules directly with `GOWORK=off go test ./...` from their
directory. Preserve the intentional compatibility adapter bindings.

`scripts/check.sh` runs the same checks as CI: `go vet`, `go test -race`, the
glippy lint configured in `.glippy.toml`, govulncheck and gosec. Tool versions
are pinned in `tools/go.mod`, so the Go toolchain is the only prerequisite.
Run one step with `scripts/check.sh test` (or `vet`, `lint`, `vuln`, `gosec`).
`API_BASE=<commit> scripts/check.sh api` fails on incompatible API changes
since that commit; CI runs it against the pull request's base.
`scripts/check.sh` uses the `integration` tag for every module; the
configured-provider tests skip unless their environment is set. CI also runs
the pinned RFC vector guard (`make conformance`), the JWT documentation check,
the Keycloak provider interoperability check (`make -C oidc interoperability`,
which needs Docker) and a 10,000-iteration fuzz smoke for each fuzz target.
Report unavailable or failing commands; partial results are not release-ready.

glippy accepts the existing findings recorded in each module's `.glippy-baseline.json`; new
findings fail. Fix a finding, or suppress it inline with
`//glippy:ignore <rule> <reason>`. Regenerate the baseline after fixing
findings with:

```bash
GOWORK=off go tool -modfile=tools/go.mod glippy lint --config=.glippy.toml --generate-baseline=.glippy-baseline.json ./...
```

Secret scanning runs gitleaks with `.gitleaks.toml`. Reviewed false positives
go in `.gitleaksignore` as exact finding fingerprints.

## Adding A Module

Follow [repository structure policy](AGENTS.md#repository-structure). New modules
require an explicit purpose, ownership boundary, dependency review, full
quality gates, documentation, changelog, license, security policy and
compatibility plan.
