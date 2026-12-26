#!/bin/sh
set -eu

if [ "$#" -ne 0 ]; then
    printf 'Usage: PREFIX=/absolute/path sh %s\n' "$0" >&2
    exit 1
fi

prefix=${PREFIX-${HOME:?Set HOME or PREFIX}/.local}
case "$prefix" in
    /*) ;;
    *) printf 'PREFIX must be an absolute path.\n' >&2; exit 1 ;;
esac

source_dir=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)
bin_dir=${prefix%/}/bin
target=$bin_dir/tlk

mkdir -p "$bin_dir"
stage=$(mktemp -d "$bin_dir/.tlk-install.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$stage/source/completions" "$stage/source/src"
cp "$source_dir/completions/tlk.bash" "$source_dir/completions/_tlk" "$stage/source/completions"
cp "$source_dir/Makefile" "$source_dir/LICENSE" "$stage/source"
cp "$source_dir/src/tlk.c" "$source_dir/src/editor.c" "$source_dir/src/tlk.h" "$stage/source/src"

if ! (
    cd "$stage/source" && make -B install DESTDIR= PREFIX=..
); then
    printf 'Build or staging failed. Building tlk requires a C11 compiler, make, and OpenSSL development headers and libraries.\n' >&2
    exit 1
fi

if ! "$stage/bin/tlk" --help >/dev/null; then
    printf 'The staged tlk failed to run.\n' >&2
    exit 1
fi

if [ -d "$target" ] || [ -L "$target" ]; then
    printf 'Cannot replace a directory or symbolic link at %s.\n' "$target" >&2
    exit 1
fi

for file in licenses/tlk/LICENSE bash-completion/completions/tlk zsh/site-functions/_tlk; do
    install -d "${prefix%/}/share/${file%/*}"
    install -m 0644 "$stage/share/$file" "${prefix%/}/share/$file"
done
mv -f "$stage/bin/tlk" "$bin_dir"

printf 'Installed tlk at %s\n' "$target"
case ":${PATH-}:" in
    *":$bin_dir:"*) ;;
    *) printf 'Add %s to your PATH to run tlk by name.\n' "$bin_dir" ;;
esac
