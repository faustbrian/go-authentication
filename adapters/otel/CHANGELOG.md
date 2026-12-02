# Changelog

All notable changes to this module are documented here.

## Unreleased

### Changed

- Make enum switches list every value for the golib lint floor;
  behavior is unchanged.

## 2.0.0 - 2026-10-28

### Changed

- Move the module to `github.com/faustbrian/go-authentication/adapters/otel/v2`
  on root `github.com/faustbrian/go-authentication/v3`. The instrumentation
  scope, signal names, units and attributes are unchanged. Only the latest
  major receives security fixes.

### Removed

- Remove the deprecated `Start` method; call `Begin`.

## 1.1.0 - 2026-10-22

### Documentation

- Clarify source ownership, callback/provider obligations and actual admission/
  lifecycle limits without changing executable behavior or published bindings.

## [1.0.3] - 2026-10-09

### Changed

- Adopt go-clock v1.2.0 and retain go-authentication v1.2.2 with the
  published root-v1 nominal types.
- Use Go 1.27.2 for development and CI while retaining Go 1.27.0 as
  the public module minimum. Rebuild applications with the patched compiler
  to receive standard-library security fixes.

- Adopt OpenTelemetry 1.47.0, go-authentication v1.2.2 and x/sys v0.48.0
  while preserving bounded telemetry signals and caller-owned providers.

## [1.0.2] - 2026-10-03

### Changed

- Refresh the indirect go-clock dependency while preserving telemetry signal
  names, instrumentation scope, and caller-owned provider lifecycle.

## 1.0.0 - 2026-09-08

### Added

- Introduce the target-oriented OpenTelemetry adapter successor with bounded
  traces and metrics, caller-owned providers, and the preferred `Begin`
  observation operation.
- Publish benchmark environment, corpus, median latency, throughput, and
  allocations for every measured path, with actual and limit values when a
  performance budget fails.

### Migration

- Migrate imports from `github.com/faustbrian/go-authentication/authotel` to
  `github.com/faustbrian/go-authentication/adapters/otel`; construction,
  signal names, units, attributes, and completion behavior remain unchanged.
  The instrumentation scope becomes the successor module path, and deprecated
  `Start` remains available throughout the compatibility interval.

[1.0.2]: https://github.com/faustbrian/go-authentication/compare/adapters/otel/v1.0.1...adapters/otel/v1.0.2
