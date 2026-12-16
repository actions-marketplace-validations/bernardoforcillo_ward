#!/bin/sh
# Build a Debian package from an already compiled `ward` binary.
# Usage: build-deb.sh VERSION ARCH BINARY OUTPUT_DIR
set -eu

version="$1"
arch="$2"
binary="$3"
output="$4"

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"

install -D -m 0755 "$binary" "$root/usr/bin/ward"
install -D -m 0644 license.md "$root/usr/share/doc/ward/copyright"
mkdir -p "$root/DEBIAN" "$output"
cat > "$root/DEBIAN/control" <<CONTROL
Package: ward
Version: $version
Architecture: $arch
Maintainer: bernardoforcillo <bernardoforcillo@users.noreply.github.com>
Depends: libc6 (>= 2.35), ca-certificates
Section: utils
Priority: optional
Homepage: https://github.com/bernardoforcillo/ward
Description: SBOM generator and dependency vulnerability scanner
 Generates CycloneDX and SPDX SBOMs and checks dependencies against OSV and
 CISA KEV, for EU CRA and BSI TR-03183-2 workflows.
CONTROL

dpkg-deb --build --root-owner-group "$root" "$output/ward_${version}_${arch}.deb"
