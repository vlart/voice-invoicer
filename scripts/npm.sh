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
runtime="$PWD/.tools/node-v$version-$platform-$arch"
if [ ! -x "$runtime/bin/node" ]; then
  echo "Run ./scripts/setup.sh first." >&2
  exit 1
fi
export PATH="$runtime/bin:$PATH"
export npm_config_cache="$PWD/.cache/npm"
export npm_config_prefix="$PWD/.tools/npm"
export XDG_CACHE_HOME="$PWD/.cache"
exec "$runtime/bin/node" "$runtime/lib/node_modules/npm/bin/npm-cli.js" "$@"
