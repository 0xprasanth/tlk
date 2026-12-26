# tlk releases

## Verify and install a release

Use a published tag that includes binary archives. The example assumes
v0.3.0 has shipped. You need the [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify),
`shasum`, and `tar`. On Linux, install the OpenSSL 3 runtime
with `libcrypto.so.3`. The macOS binaries include OpenSSL 3.

Choose a target with `uname -sm`. The Linux builds use Ubuntu 22.04.
The macOS builds use macOS 15.

| System | Target |
| --- | --- |
| Darwin arm64 | `macos-arm64` |
| Darwin x86_64 | `macos-x86_64` |
| Linux aarch64 | `linux-arm64` |
| Linux x86_64 | `linux-x86_64` |

Set `target` for your computer. Run this block in Bash. It stops if
the signature, tag, workflow identity, or checksum fails verification.

```bash
(
  set -euo pipefail
  tag=v0.3.0
  target=macos-arm64
  repo=0xprasanth/tlk
  archive="tlk-${tag#v}-$target.tar.gz"
  downloads=$(mktemp -d)
  cd "$downloads"
  printf 'Release files in %s\n' "$downloads"
  gh release download "$tag" --repo "$repo" -p "$archive" -p SHA256SUMS -p provenance.jsonl
  gh attestation verify SHA256SUMS --repo "$repo" --bundle provenance.jsonl \
    --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag"
  awk -v file="$archive" '$2 == file { print }' SHA256SUMS | shasum -a 256 -c -
  mkdir -p "$HOME/.local"
  tar -xzf "$archive" -C "$HOME/.local"
  "$HOME/.local/bin/tlk" --version
)
```

The [GitHub attestation](https://github.com/actions/attest) covers the
executables, archives, formula, and checksum file. To verify an installed
binary directly, repeat the verification command in the download directory
with `"$HOME/.local/bin/tlk"` in place of `SHA256SUMS`. Apple Developer ID
signing and notarization are outside this workflow.

See [shell setup](README.md#enable-shell-completions) and
[removal instructions](README.md#uninstall).

## Publish a release

1. Update the version in `tlk.c`, `tests/cli.py`, and
   `.github/workflows/test.yml`. Update the changelog and installation
   examples. Leave the tap on the last published release.
2. Run `make test` and `make test-sanitize`. To rehearse packaging, run
   `scripts/package.sh "$(mktemp -d)/dist" v0.3.0` with the intended tag.
   On macOS, install `openssl@3` first.
3. Merge after the CLI and package jobs pass. Tag the reviewed commit
   with `vMAJOR.MINOR.PATCH`. Pushing the tag publishes a public release.
   The [workflow](.github/workflows/release.yml) rejects a version mismatch.
4. Verify the published download as above. Download `tlk.rb` from that
   release and verify it with the same command used for `SHA256SUMS`.
   Replace `Formula/tlk.rb` with that file in a follow-up pull request.
   Review the source URL and SHA-256 before merging the tap update.
