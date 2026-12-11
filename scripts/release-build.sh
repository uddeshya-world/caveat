#!/bin/sh
# Build static, trimmed release archives plus SHA256SUMS.
# Usage: scripts/release-build.sh v0.1.0 dist
set -eu
TAG=$1; OUT=${2:-dist}
V=${TAG#v}
rm -rf "$OUT"; mkdir -p "$OUT"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${target%/*}; arch=${target#*/}
  name="caveat_${V}_${os}_${arch}"
  mkdir -p "$OUT/$name"
  ext=""; [ "$os" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -X github.com/uddeshya-world/caveat/internal/buildinfo.Version=$V" \
    -o "$OUT/$name/caveat$ext" ./cmd/caveat
  cp LICENSE README.md "$OUT/$name/"
  if [ "$os" = windows ]; then
    if command -v zip >/dev/null; then (cd "$OUT" && zip -qrX "$name.zip" "$name"); else (cd "$OUT" && python3 -m zipfile -c "$name.zip" "$name"); fi
  else
    tar -C "$OUT" --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00Z' -czf "$OUT/$name.tar.gz" "$name"
  fi
  rm -rf "${OUT:?}/$name"
done
(cd "$OUT" && sha256sum caveat_* > SHA256SUMS)
ls -l "$OUT"
