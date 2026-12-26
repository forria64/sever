# sever quality gate: the machine is the pipeline, the gate takes
# seconds. `make check` before every merge.

GO ?= go
export GOTOOLCHAIN ?= local
GOLANGCI ?= golangci-lint

.PHONY: check check-full import-boundary fmt vet lint tidy-check build test

check: build vet lint tidy-check test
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

fmt:
	$(GO) fmt ./...

import-boundary:
	@echo "checking import boundaries"
	@! $(GO) list -f '{{join .Imports "\n"}}{{"\n"}}{{join .TestImports "\n"}}{{"\n"}}{{join .XTestImports "\n"}}' ./internal/jobs | grep -q 'sever/internal/server' || { \
		echo "internal/jobs must not import internal/server"; exit 1; \
	}
	@for pkg in scout gate catchall ip surface takeover nmap cve extract spec enum pulse pacing stagekit; do \
		if $(GO) list -f '{{join .Imports "\n"}}{{"\n"}}{{join .TestImports "\n"}}{{"\n"}}{{join .XTestImports "\n"}}' ./internal/$$pkg | grep -q 'sever/internal/jobs'; then \
			echo "internal/$$pkg must not import internal/jobs"; exit 1; \
		fi; \
	done
	@for pkg in signatures config; do \
		if $(GO) list -f '{{join .Imports "\n"}}{{"\n"}}{{join .TestImports "\n"}}{{"\n"}}{{join .XTestImports "\n"}}' ./internal/$$pkg | grep -q 'sever/internal/'; then \
			echo "internal/$$pkg must import nothing internal"; exit 1; \
		fi; \
	done
	@echo "import boundaries ok"

check-full: check import-boundary
