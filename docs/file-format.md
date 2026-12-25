# TLOCK version 1

A locked file contains one binary record. The version byte identifies the
format independently of the tlk release. The filename and extension play
no part in decoding. Files named `.tlock`, `.tlk`, or `notes.txt` use the
same layout.

## Byte layout

Offsets start at zero. For a file of `L` bytes, the plaintext length
`P` is `L - 50`. An empty plaintext produces a 50-byte file.
The maximum `P` is `2^36 - 32` bytes. Available memory can impose a lower limit.

| Offset | Bytes | Field | Value |
| ---: | ---: | --- | --- |
| 0 | 5 | Signature | ASCII `TLOCK`, hex `54 4c 4f 43 4b` |
| 5 | 1 | Version | Binary `01` |
| 6 | 16 | Salt | Fresh random bytes |
| 22 | 12 | Nonce | Fresh random bytes |
| 34 | P | Ciphertext | Encrypted file bytes, without padding |
| 34 + P | 16 | Authentication tag | Full AES-GCM tag |

Bytes 0 through 33 form the header. There is no length field, filename,
text encoding, or trailing delimiter. Newlines and NUL bytes in the file
round-trip unchanged.

## Key derivation and authentication

The CLI accepts 1 to 128 passphrase bytes at the terminal. It removes the
final newline and rejects NUL. It passes the remaining bytes to
[scrypt](https://docs.openssl.org/3.0/man7/EVP_KDF-SCRYPT/) without Unicode
normalization. Version 1 fixes `N=131072`, `r=8`, and `p=1`. The 16-byte
salt comes from the header. The resulting 32 bytes are the AES-256 key.

[AES-256-GCM](https://docs.openssl.org/3.0/man3/EVP_EncryptInit/#aead-interface)
uses the header nonce and all 34 header bytes as additional authenticated
data. One tag covers the whole record, even when tlk processes the contents
in chunks. Readers must authenticate the record before releasing plaintext.

`lock` reserves the five-byte signature even in ordinary text.
`view`, `edit`, and `unlock` reject a short record, a different signature,
or an unknown version before asking for a passphrase. A valid header alone
does not establish authenticity. [Batch recovery](threat-model.md#partial-batches)
uses the signature to decide which files to skip or authenticate.

## Compatibility examples

[The CLI suite](../tests/cli.py) contains a file from the original
`tlock` CLI at commit `22ffd1c` and two fixed examples created with
Node.js `crypto.scryptSync` and `crypto.createCipheriv`. All three use the
UTF-8 bytes of the test constant `SECRET`. The Node.js examples use the
following hexadecimal values. Each range includes both ends.

| Plaintext | Salt | Nonce | Ciphertext | Tag |
| --- | --- | --- | --- | --- |
| Empty | `00` through `0f` | `10` through `1b` | Empty | `d8be655dbc54f34d360b3a3064a24eb6` |
| `0001ff0d0ac3a900` | `20` through `2f` | `30` through `3b` | `607d21bbf536bc01` | `111c9d9023a477681a37cfde2d73eb04` |

Only the examples use fixed salts and nonces. Run `make test` to read
these files with the local build. The tests require no Node.js installation.
