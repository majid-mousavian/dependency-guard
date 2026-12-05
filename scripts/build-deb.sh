#!/usr/bin/env bash
# Author: Majid Mousavian Nezhadsadeghi
#
# Build a Debian package from a staged tree without requiring root.
# Usage: scripts/build-deb.sh [version]
#        ARCH=arm64 scripts/build-deb.sh
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${ARCH:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

cd "$ROOT"
mkdir -p "$DIST"

export CGO_ENABLED=0
export GOOS=linux
case "$ARCH" in
    amd64) export GOARCH=amd64 ;;
    arm64) export GOARCH=arm64 ;;
    *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

LDFLAGS="-s -w -X depguard/internal/version.Commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
LDFLAGS="$LDFLAGS -X depguard/internal/version.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

mkdir -p \
    "$STAGE/usr/bin" \
    "$STAGE/usr/share/man/man1" \
    "$STAGE/usr/share/bash-completion/completions" \
    "$STAGE/usr/share/doc/depguard" \
    "$STAGE/DEBIAN"

go build -trimpath -ldflags "$LDFLAGS" -o "$STAGE/usr/bin/depguard" ./cmd/depguard
chmod 0755 "$STAGE/usr/bin/depguard"

gzip -9n -c docs/depguard.1 > "$STAGE/usr/share/man/man1/depguard.1.gz"
chmod 0644 "$STAGE/usr/share/man/man1/depguard.1.gz"

install -m 0644 completions/depguard.bash "$STAGE/usr/share/bash-completion/completions/depguard"
install -m 0644 README.md "$STAGE/usr/share/doc/depguard/README.md"
install -m 0644 LICENSE "$STAGE/usr/share/doc/depguard/LICENSE"
install -m 0644 CHANGELOG.md "$STAGE/usr/share/doc/depguard/CHANGELOG.md"
install -m 0644 SECURITY.md "$STAGE/usr/share/doc/depguard/SECURITY.md"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: depguard
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Majid Mousavian Nezhadsadeghi <majid.mousavian@protonmail.com>
Installed-Size: $(du -sk "$STAGE" | cut -f1)
Depends: libc6
Recommends: npm
Description: local software supply chain security enforcement tool
 Dependency Guard inspects npm packages before their installation scripts
 run. It resolves the exact artifact, verifies its integrity, extracts it
 with defensive limits, analyses the code and manifests without executing
 them, and decides whether the installation may continue.
 .
 Offline by default, with optional registry access and JSON output for CI.
EOF

(
    cd "$STAGE"
    find . -type f ! -path './DEBIAN/*' -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums
)

PACKAGE="$DIST/depguard_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$STAGE" "$PACKAGE"
dpkg-deb --info "$PACKAGE" >/dev/null
echo "built $PACKAGE"
