# sever quality gate: the machine is the pipeline, the gate takes
# seconds. `make check` before every merge.

GO ?= go
export GOTOOLCHAIN ?= local
GOLANGCI ?= golangci-lint
GOVULNCHECK ?= govulncheck

.PHONY: check check-full import-boundary fmt vet lint tidy-check build test vulncheck

check: build vet lint tidy-check test vulncheck
	@echo "check: all gates green"

build:
	$(GO) build ./...

vet:
	$(GO) vet ./...

lint:
	$(GOLANGCI) run

tidy-check:
	$(GO) mod tidy -diff

test:
	$(GO) test ./...

vulncheck:
	$(GOVULNCHECK) ./...

fmt:
	$(GO) fmt ./...

import-boundary:
	@echo "checking import boundaries"
	@set -eu; \
	go_list() { \
		if ! out=$$($(GO) list -f '{{join .Imports "\n"}}{{"\n"}}{{join .TestImports "\n"}}{{"\n"}}{{join .XTestImports "\n"}}' "./internal/$$1"); then \
			echo "import-boundary: go list failed for internal/$$1" >&2; \
			exit 1; \
		fi; \
		printf '%s\n' "$$out"; \
	}; \
	reject() { \
		files=$$(go_list "$$1") || exit 1; \
		if printf '%s\n' "$$files" | grep -q "$$2"; then \
			echo "$$3"; \
			exit 1; \
		fi; \
	}; \
	check_allowlist() { \
		files=$$(go_list "$$1") || exit 1; \
		if printf '%s\n' "$$files" | grep -E 'sever/internal/' | grep -vE "$$2" | grep -q .; then \
			echo "$$3"; \
			exit 1; \
		fi; \
	}; \
	reject jobs 'sever/internal/server' 'internal/jobs must not import internal/server'; \
	for pkg in discovery gate catchall ip surface takeover nmap cve extract spec enum pulse pacing stagekit query cidrs fetch scope store; do \
		reject "$$pkg" 'sever/internal/jobs' "internal/$$pkg must not import internal/jobs"; \
	done; \
	for pkg in query tui; do \
		reject "$$pkg" 'sever/internal/server' "internal/$$pkg must not import internal/server"; \
	done; \
	for pkg in signatures config; do \
		reject "$$pkg" 'sever/internal/' "internal/$$pkg must import nothing internal"; \
	done; \
	check_allowlist render '^github\.com/forria64/sever/internal/(config|fetch)$$' 'internal/render may import only internal/config and internal/fetch'; \
	check_allowlist tui '^github\.com/forria64/sever/internal/(jobs|query)$$' 'internal/tui may import only internal/jobs and internal/query'; \
	echo "import boundaries ok"

check-full: check import-boundary
