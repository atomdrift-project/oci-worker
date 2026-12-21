SHELL := /bin/sh

# Pinned so a deploy is reproducible and an upstream release cannot walk into
# the deploy path unnoticed. Bump deliberately, in step with beamline and rules.
WRANGLER ?= wrangler@4.124.0
OXLINT   ?= oxlint@1.79.0

PORT ?= 8789
# Dash's token namespace (`dash-tokens`), read-only from here — the same ID
# iso13/rules and beamline read.
TOKENS ?= 97b2b44373d347f48b287b5ea6f2d9fb

FILES = worker.js oci.js local.js local-bucket.js oci.test.js security.test.js scripts/deploy-cf.mjs

.PHONY: help lint test dev deploy deploy-cf

help:
	@echo "Available targets:"
	@echo "  make lint       Parse every file, then oxlint"
	@echo "  make test       node --test"
	@echo "  make dev        Run locally on :$(PORT)"
	@echo "  make deploy     Lint, test, then deploy (TOKENS=<namespace id>)"
	@echo "  make deploy-cf  Deploy without running the checks first"
	@echo ""

lint:
	@for f in $(FILES); do node --check "$$f" || exit 1; done
	npx --yes $(OXLINT) --deny-warnings $(FILES)

test:
	node --test

dev:
	@echo "oci dev -> http://127.0.0.1:$(PORT)"
	PORT=$(PORT) node local.js

deploy:
	@test -n "$(TOKENS)" || { echo "TOKENS is required (see 'make -C ../../iso13/dash kv-create')"; exit 1; }
	@$(MAKE) --no-print-directory lint
	@$(MAKE) --no-print-directory test
	@$(MAKE) --no-print-directory deploy-cf
	@echo ""
	@echo "Deployed oci.atomdrift.org (workers_dev is off)."

deploy-cf:
	@test -n "$(TOKENS)" || { echo "TOKENS is required (see 'make -C ../../iso13/dash kv-create')"; exit 1; }
	TOKENS="$(TOKENS)" WRANGLER="$(WRANGLER)" node scripts/deploy-cf.mjs
