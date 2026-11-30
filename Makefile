# goose-crypto Makefile
# Type checks, and every library's tests.

# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------

ROOT    := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
PYTHON  ?= python3

# The compiler: GOOSE, else goose on PATH, else ../goose.git/build/goose, as
# scripts/run_all.py finds it. The test scripts get the same one.
GOOSE   ?= $(or $(shell command -v goose 2>/dev/null),$(abspath $(ROOT)/../goose.git/build/goose))
export GOOSE

# Every tool and example with a main, for check.
CHECKED := $(shell cd $(ROOT) && grep -l '^fn main' */tools/*.goose */tools/*/*.goose examples/*/*.goose 2>/dev/null)

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

# Print a message in bold (no commas in it: $(call) splits there)
define echo
	@printf "\033[1m>> %s\033[0m\n" $(1)
endef

# ------------------------------------------------------------------------------
# Default target
# ------------------------------------------------------------------------------

.PHONY: help
help: ## Show this help message
	@grep -E '^[a-zA-Z0-9_%-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'
	@echo
	@echo "  The compiler is $(GOOSE)."

# ------------------------------------------------------------------------------
# Checks
# ------------------------------------------------------------------------------

# Each check reads the whole of what its program imports (bignum alone is
# most of it), so they run JOBS at a time, one per core by default.
JOBS    ?= $(shell getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)

.PHONY: check
check: ## Type-check every tool and example (JOBS at a time)
	$(call echo,"Type-checking $(words $(CHECKED)) programs")
	@cd $(ROOT) && printf '%s\n' $(CHECKED) | xargs -P $(JOBS) -n 1 sh -c \
		'if out=$$("$(GOOSE)" check "$$1" 2>&1); then echo "  ok    $$1"; \
		else printf "  FAIL  %s\n%s\n" "$$1" "$$(echo "$$out" | grep -v warning)"; exit 1; fi' sh

.PHONY: fmt
fmt: ## Rewrite every .goose file in goose format's layout
	$(call echo,"Formatting")
	cd $(ROOT) && $(GOOSE) format .

.PHONY: fmt-check
fmt-check: ## List the .goose files goose format would change
	$(call echo,"Checking formatting")
	cd $(ROOT) && $(GOOSE) format --check .

# ------------------------------------------------------------------------------
# Test targets
# ------------------------------------------------------------------------------

.PHONY: test
test: ## Run every library's unit tests (-O0, -O2 and --debug)
	$(call echo,"Running unit tests")
	cd $(ROOT) && $(PYTHON) scripts/run_all.py

.PHONY: test-native
test-native: ## Run the unit tests, also built with the C compiler
	$(call echo,"Running unit tests and native builds")
	cd $(ROOT) && $(PYTHON) scripts/run_all.py --native

# test-asn1, test-bignum, ... (scripts/run_all.py refuses a name not in
# LIBS). Not .PHONY: make looks for no pattern rule for a phony target.
test-%: ## Run one library's unit tests: test-asn1 test-bignum test-x509 test-tls test-ssh
	$(call echo,"Running $* unit tests")
	cd $(ROOT) && $(PYTHON) scripts/run_all.py --only $*

# Live tests: each starts its peers on 127.0.0.1, and stops them. What each
# needs installed is in its library's README. SSH's live tests need gslib's
# sockets and run there (make interop-ssh in gslib).

.PHONY: interop
interop: interop-tls ## Run every live interop test

.PHONY: interop-tls
interop-tls: ## TLS against OpenSSL and Go's crypto/tls
	$(call echo,"TLS interop: OpenSSL")
	cd $(ROOT)/tls && $(PYTHON) scripts/live_interop.py
	$(call echo,"TLS interop: Go")
	cd $(ROOT)/tls && $(PYTHON) scripts/go_interop.py

.PHONY: differential
differential: differential-x509 ## Run every differential

.PHONY: differential-x509
differential-x509: ## Created certificates against openssl and Go; system roots against Go's rules
	$(call echo,"Created certificates against openssl and Go")
	cd $(ROOT)/x509 && $(PYTHON) scripts/check_created.py
	cd $(ROOT)/x509 && $(PYTHON) scripts/check_curves.py
	$(call echo,"System roots against Go's rules")
	cd $(ROOT)/x509 && $(PYTHON) scripts/check_roots.py

.PHONY: test-all
test-all: check test interop differential ## check, test, interop and differential
