.PHONY: build clean test test-cover test-short lint install release snapshot run fmt verify deps

BINARY_NAME=nrq
VERSION?=dev
COMMIT?=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE?=$(shell date -u +"%Y-%m-%dT%H:%M:%SZ")

LDFLAGS=-ldflags "-X github.com/open-cli-collective/newrelic-cli/internal/version.Version=$(VERSION) \
	-X github.com/open-cli-collective/newrelic-cli/internal/version.Commit=$(COMMIT) \
	-X github.com/open-cli-collective/newrelic-cli/internal/version.BuildDate=$(BUILD_DATE)"

# Standard keyring opt-out tags (cli-common working-with-secrets.md §1.10):
# exclude the 1Password and passage backends credstore never exposes.
export GOFLAGS := -tags=keyring_no1password,keyring_nopassage

# sign-local(path,binary): on macOS outside CI, sign a local build with the
# developer's Apple Development certificate under the release identifier, so
# Keychain access by the binary itself keeps its grant across rebuilds.
# Skipped silently in CI, off macOS, or with LOCAL_CODESIGN=0; warns and keeps
# the build with no certificate or when codesign fails; fails on a missing
# binary. LOCAL_CODESIGN_IDENTITY picks a certificate by name or SHA-1.
# A signed build inherits earlier Keychain grants: build unreviewed code with
# `go build` and only the keyring tags the repo guide names, never flags taken
# from that branch's Makefile, which may also ignore LOCAL_CODESIGN=0.
# See cli-common docs/distribution.md.
define sign-local
@[ -f "$(1)" ] || { echo "error: $(1) not found; fix the path passed to sign-local" >&2; exit 1; }; \
if [ "$$(uname -s)" = Darwin ] && [ -z "$${CI:-}" ] && [ "$${LOCAL_CODESIGN:-1}" != 0 ]; then \
	id="$${LOCAL_CODESIGN_IDENTITY:-$$(security find-identity -v -p codesigning 2>/dev/null | awk '/"Apple Development: /{print $$2; exit}')}"; \
	if [ -z "$$id" ]; then echo "note: $(2) left ad-hoc signed (no Apple Development certificate)" >&2; \
	elif out=$$(codesign --force --timestamp=none --sign "$$id" --identifier "org.open-cli-collective.$(2)" "$(1)" 2>&1); then echo "signed $(2) as org.open-cli-collective.$(2)"; \
	else printf 'warning: could not sign %s, so macOS will ask for Keychain access again:\n%s\n' "$(2)" "$$out" >&2; fi; \
fi
endef

build:
	go build $(LDFLAGS) -o $(BINARY_NAME) ./cmd/nrq
	$(call sign-local,$(BINARY_NAME),$(BINARY_NAME))

clean:
	rm -f $(BINARY_NAME)
	rm -rf dist/
	rm -f coverage.out coverage.html

test:
	go test -race ./...

test-cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

test-short:
	go test -short ./...

lint:
	golangci-lint run

install: build
	mv $(BINARY_NAME) /usr/local/bin/

release:
	goreleaser release --clean

snapshot:
	goreleaser release --snapshot --clean

run: build
	./$(BINARY_NAME)

fmt:
	go fmt ./...

verify: fmt lint test
	@echo "All checks passed!"

deps:
	go mod tidy
	go mod download
