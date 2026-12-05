# Author: Majid Mousavian Nezhadsadeghi

VERSION      ?= 1.0.0
COMMIT       ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE   ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PREFIX       ?= /usr/local
GO           ?= go
LDFLAGS      := -s -w -X depguard/internal/version.Commit=$(COMMIT) -X depguard/internal/version.BuildDate=$(BUILD_DATE)
GOOS_LIST    := linux/amd64 linux/arm64

.PHONY: all deps build test race fuzz lint cover cross deb install clean release

all: build

deps:
	$(GO) mod download
	$(GO) mod verify

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o depguard ./cmd/depguard

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

fuzz:
	$(GO) test ./internal/npm/ -run '^$$' -fuzz FuzzParseManifest -fuzztime 20s
	$(GO) test ./internal/npm/ -run '^$$' -fuzz FuzzParseLockfile -fuzztime 20s
	$(GO) test ./internal/npm/ -run '^$$' -fuzz FuzzParsePackageName -fuzztime 20s
	$(GO) test ./internal/security/ -run '^$$' -fuzz FuzzSafeRelPath -fuzztime 20s
	$(GO) test ./internal/security/ -run '^$$' -fuzz FuzzExtractArchive -fuzztime 20s
	$(GO) test ./internal/config/ -run '^$$' -fuzz FuzzParseConfig -fuzztime 20s
	$(GO) test ./internal/typosquat/ -run '^$$' -fuzz FuzzNormalizeName -fuzztime 20s
	$(GO) test ./internal/analyzer/ -run '^$$' -fuzz FuzzAnalyzeBytes -fuzztime 20s

lint:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt required:"; echo "$$out"; exit 1; fi
	$(GO) vet ./...
	@if command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; else echo "staticcheck not installed; skipped"; fi
	@if command -v govulncheck >/dev/null 2>&1; then govulncheck ./...; else echo "govulncheck not installed; skipped"; fi

cover:
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

cross:
	mkdir -p dist
	for target in $(GOOS_LIST); do \
		os=$${target%/*}; arch=$${target#*/}; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/depguard_$${os}_$${arch} ./cmd/depguard || exit 1; \
	done

deb:
	./scripts/build-deb.sh

install: build
	install -d $(DESTDIR)$(PREFIX)/bin
	install -d $(DESTDIR)$(PREFIX)/share/man/man1
	install -d $(DESTDIR)$(PREFIX)/share/bash-completion/completions
	install -d $(DESTDIR)$(PREFIX)/share/doc/depguard
	install -m 0755 depguard $(DESTDIR)$(PREFIX)/bin/depguard
	install -m 0644 docs/depguard.1 $(DESTDIR)$(PREFIX)/share/man/man1/depguard.1
	gzip -9n $(DESTDIR)$(PREFIX)/share/man/man1/depguard.1
	install -m 0644 completions/depguard.bash $(DESTDIR)$(PREFIX)/share/bash-completion/completions/depguard
	install -m 0644 README.md $(DESTDIR)$(PREFIX)/share/doc/depguard/README.md
	install -m 0644 LICENSE $(DESTDIR)$(PREFIX)/share/doc/depguard/LICENSE
	install -m 0644 CHANGELOG.md $(DESTDIR)$(PREFIX)/share/doc/depguard/CHANGELOG.md

release: cross deb
	./scripts/release.sh

clean:
	rm -f depguard coverage.out
	rm -rf dist build
