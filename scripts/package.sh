#!/usr/bin/env bash
set -euo pipefail

out=${1:?Usage: scripts/package.sh OUTPUT_DIRECTORY [TAG]}
tag=${2-}
mkdir "$out"
stage="$out/stage"
case $(uname -s) in
    Darwin)
        os=macos
        prefix=$(brew --prefix openssl@3)
        make -B install PREFIX="$stage" OPENSSL_PREFIX="$prefix" LIBCRYPTO="$prefix/lib/libcrypto.a"
        otool -L tlk | awk 'NR > 1 && $1 !~ /^\/(usr\/lib|System\/Library)\// { print; exit 1 }'
        cp "$prefix/LICENSE.txt" "$stage/share/licenses/tlk/LICENSE-OpenSSL"
        ;;
    Linux)
        os=linux
        make -B install PREFIX="$stage"
        ;;
    *) echo "Unsupported operating system" >&2; exit 1 ;;
esac
case $(uname -m) in
    aarch64|arm64) arch=arm64 ;;
    x86_64) arch=x86_64 ;;
    *) echo "Unsupported architecture" >&2; exit 1 ;;
esac

version=$(./tlk --version)
component='(0|[1-9][0-9]*)'
if [[ ! $version =~ ^tlk\ $component\.$component\.$component(-rc\.[1-9][0-9]*)?$ ]]; then
    echo "Unexpected version output: $version" >&2
    exit 1
fi
version=${version#tlk }
if [[ -n $tag && $tag != "v$version" ]]; then
    echo "Tag $tag does not match tlk $version" >&2
    exit 1
fi

archive="$out/tlk-$version-$os-$arch.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$stage" bin share
mkdir "$out/unpacked"
tar -xzf "$archive" -C "$out/unpacked"
cmp LICENSE "$out/unpacked/share/licenses/tlk/LICENSE"
TLK_TEST_BINARY="$out/unpacked/bin/tlk" python3 tests/cli.py
