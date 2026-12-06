# Suites: choose how your data is protected

Copyright (c) 2026 Kaevex. A suite is a small JSON recipe: which locks, which data cipher, how many layers.
Nothing is hard-coded, so every customer can have their own.

## Built in

| Suite | Layers (inner first) | Use it for |
|---|---|---|
| `balanced` | X25519+ML-KEM-768 / AES-256 | The default. Fast. |
| `high` | X25519+ML-KEM-1024 / AES-256 | Bigger post-quantum margin (NIST category 5). |
| `cnsa2` | P-384+ML-KEM-1024 / AES-256 | Teams that must stay on NIST curves. |
| `layered` | X25519+ML-KEM-768 / AES-256, then P-384+ML-KEM-1024 / AES-192 | Two independent layers, different key exchanges and ciphers. |
| `paranoid` | three layers, three different hybrid locks | Data that must outlive everything. Slowest. |
| `recovery` | one layer with two locks | Escrow: either key opens it. |

`lockswap suite list` prints them.

## AND versus OR

- **Layers are AND.** An attacker must open every layer. Use layers for strength.
- **Locks inside one layer are OR.** Any one of those keys opens that layer. Use them for recovery and escrow, not for strength.

## Your own suite

```json
{
  "name": "my-bank",
  "description": "two layers, inner one also has a recovery lock",
  "layers": [
    {"locks": ["x25519-mlkem768", "p384-mlkem1024"], "data_alg": "aes-256-gcm"},
    {"locks": ["x25519-mlkem1024"],                   "data_alg": "aes-192-gcm"}
  ]
}
```
Use it with `--suite my-bank.json`. `lockswap suite validate --suite my-bank.json` checks every name.
`lockswap list` shows the locks and ciphers available in your build.

## Typical use

    lockswap suite keygen --suite layered --prefix keys --protect      # LOCKSWAP_KEY_PASSPHRASE set
    # new data
    lockswap suite lock   --suite layered --prefix keys --in plain/ --out locked/
    # existing RSA-locked data: swap the lock in place (try on a copy first)
    lockswap suite apply  --suite layered --prefix keys --src /data --key old-rsa.key.json
    # look inside, or peel the outer layer
    lockswap layer info   --src /data --key keys.L1-1.key.json --key keys.L2-1.key.json
    lockswap layer remove --src /data --key keys.L2-1.key.json

Key files are named `PREFIX.L<layer>-<lock>.key.json`. Keep the keys of different layers in different places, otherwise
one stolen disk gives up every layer.

## Adding your own algorithm

Implement `LockScheme` (see `locks_extra.go`, about 100 lines) or `DataCipher` (see `ciphers_extra.go`, 10 lines),
register it in `init()`, and it appears in suites, `list`, `bench`, `selftest` and shell completion.
