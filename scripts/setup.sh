#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=$(cat .node-version)
case "$(uname -s)" in
  Darwin) platform=darwin ;;
  Linux) platform=linux ;;
  *) echo "Supported platforms: macOS and Linux." >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch=arm64 ;;
  x86_64) arch=x64 ;;
  *) echo "Supported architectures: arm64 and x64." >&2; exit 1 ;;
esac
name="node-v$version-$platform-$arch"
if [ ! -x ".tools/$name/bin/node" ]; then
  mkdir -p .tools/downloads
  base="https://nodejs.org/dist/v$version"
  curl -fSL --connect-timeout 15 --max-time 180 "$base/SHASUMS256.txt" -o .tools/downloads/SHASUMS256.txt
  curl -fSL --connect-timeout 15 --max-time 180 "$base/$name.tar.gz" -o ".tools/downloads/$name.tar.gz"
  (cd .tools/downloads
   awk -v file="$name.tar.gz" '$2 == file { print }' SHASUMS256.txt > node.sha256
   test -s node.sha256
   shasum -a 256 -c node.sha256)
  tar -xzf ".tools/downloads/$name.tar.gz" -C .tools
fi
./scripts/npm.sh ci
exec ./scripts/npm.sh run db:generate
