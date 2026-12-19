#!/usr/bin/env bash
# Build a Debian/Ubuntu .deb containing the Python package and a CLI wrapper.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${VERSION:-0.1.0}"
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT

PKG="$BUILD/siliconsig_${VERSION}_all"
mkdir -p "$PKG/DEBIAN" \
  "$PKG/usr/lib/siliconsig" \
  "$PKG/usr/bin" \
  "$PKG/usr/share/doc/siliconsig"

cat > "$PKG/DEBIAN/control" <<EOF
Package: siliconsig
Version: $VERSION
Section: utils
Priority: optional
Architecture: all
Depends: python3 (>= 3.10), python3-cryptography, tpm2-tools
Maintainer: asaadzx <asaadzx@users.noreply.github.com>
Description: TPM 2.0-backed digital signatures with offline verification
 Create an ECC P-256 signing key inside a TPM, sign file digests, and
 verify signatures with a public key on any machine.
EOF

cp -r "$ROOT/siliconsig" "$PKG/usr/lib/siliconsig/"
find "$PKG/usr/lib/siliconsig" -type d -name __pycache__ -exec rm -rf {} +
install -m 644 "$ROOT/README.md" "$PKG/usr/share/doc/siliconsig/README.md"
install -m 644 "$ROOT/LICENSE" "$PKG/usr/share/doc/siliconsig/LICENSE"

cat > "$PKG/usr/bin/siliconsig" <<'EOF'
#!/bin/sh
exec env PYTHONPATH=/usr/lib/siliconsig python3 -m siliconsig.cli "$@"
EOF
chmod 755 "$PKG/usr/bin/siliconsig"

mkdir -p "$ROOT/dist"
dpkg-deb --build --root-owner-group "$PKG" "$ROOT/dist/siliconsig_${VERSION}_all.deb"
echo "Built $ROOT/dist/siliconsig_${VERSION}_all.deb"
