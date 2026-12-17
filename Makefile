SHELL := /usr/bin/env bash

.PHONY: conformance

conformance:
	./scripts/check-conformance.sh
