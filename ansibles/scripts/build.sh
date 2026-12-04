#!/usr/bin/env bash
# Builds the ansibles program for nodes (linux amd64 and arm64) and for this
# machine, and fetches the geodata files Xray's routing rules need, into dist/.
#
#   scripts/build.sh
set -euo pipefail

# The Xray release whose geodata ships with the nodes. Keep it the release
# whose commit go.mod pins github.com/xtls/xray-core to.
XRAY_VERSION=v26.11.9

root="$(cd "$(dirname "$0")/.." && pwd)"
dist="$root/dist"
mkdir -p "$dist"
cd "$root"

version="$(git describe --always --dirty)"
flags="-s -w -X main.version=$version"
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$flags" -o "$dist/ansibles-linux-$arch" .
done
CGO_ENABLED=0 go build -trimpath -ldflags "$flags" -o "$dist/ansibles" .
printf '%s\n' "$version" > "$dist/VERSION"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# The archive is fetched again only when the Xray release changes.
if [ -f "$dist/geoip.dat" ] && [ -f "$dist/geosite.dat" ] && [ "$(cat "$dist/.geodata-version" 2>/dev/null)" = "$XRAY_VERSION" ]; then
  echo "geodata $XRAY_VERSION already in dist/"
else
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  base="https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION"
  curl -fsSL --retry 3 -o "$tmp/xray.zip" "$base/Xray-linux-64.zip"
  curl -fsSL --retry 3 -o "$tmp/xray.dgst" "$base/Xray-linux-64.zip.dgst"
  want="$(grep 'SHA2-256=' "$tmp/xray.dgst" | head -1 | awk '{print $2}')"
  got="$(sha256 "$tmp/xray.zip")"
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "Xray-linux-64.zip: sha256 $got does not match the release's $want" >&2; exit 1; }
  unzip -o -q "$tmp/xray.zip" geoip.dat geosite.dat -d "$dist"
  printf '%s\n' "$XRAY_VERSION" > "$dist/.geodata-version"
fi

echo "built $version into $dist"
