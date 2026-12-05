#!/usr/bin/env bash
# Author: Majid Mousavian Nezhadsadeghi
#
# Build release artifacts: linux amd64/arm64 archives, Debian packages and
# SHA-256 checksums. Requires Go, dpkg-deb and sha256sum.
set -euo pipefail

VERSION="${1:-1.0.0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"

cd "$ROOT"
rm -rf "$DIST"
mkdir -p "$DIST"

export CGO_ENABLED=0
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X depguard/internal/version.Commit=$COMMIT -X depguard/internal/version.BuildDate=$DATE"

for target in linux/amd64 linux/arm64; do
    os="${target%/*}"
    arch="${target#*/}"
    GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$LDFLAGS" -o "$DIST/depguard" ./cmd/depguard
    staging="$(mktemp -d)"
    trap 'rm -rf "$staging"' EXIT
    mkdir -p "$staging/depguard_${VERSION}_${os}_${arch}"
    cp "$DIST/depguard" "$staging/depguard_${VERSION}_${os}_${arch}/depguard"
    cp README.md LICENSE "$staging/depguard_${VERSION}_${os}_${arch}/"
    mkdir -p "$staging/depguard_${VERSION}_${os}_${arch}/man"
    cp docs/depguard.1 "$staging/depguard_${VERSION}_${os}_${arch}/man/"
    tar -C "$staging" -czf "$DIST/depguard_${VERSION}_${os}_${arch}.tar.gz" "depguard_${VERSION}_${os}_${arch}"
    rm -rf "$staging"
    rm -f "$DIST/depguard"
done

ARCH=amd64 scripts/build-deb.sh "$VERSION"
ARCH=arm64 scripts/build-deb.sh "$VERSION"

(
    cd "$DIST"
    rm -f SHA256SUMS
    sha256sum depguard_* > SHA256SUMS
)

echo "release artifacts:"
ls -lh "$DIST"
