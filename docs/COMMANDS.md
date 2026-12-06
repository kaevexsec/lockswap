# Command reference

Copyright (c) 2026 Kaevex. Run `lockswap help` for the live list. Exit codes: 0 ok, 1 failure, 2 usage, 3 audit violations or manifest changes.

## Keys
| Command | Purpose |
|---|---|
| `keygen --type TYPE --out NAME [--bits N] [--protect]` | New key pair. `NAME.key.json` is secret. |
| `key info\|fingerprint\|protect\|unprotect --key FILE` | Inspect, fingerprint (with randomart) or passphrase-protect a key. |
| `key import --pem FILE --out NAME` | Import an RSA PEM key or certificate. |
| `key split\|combine` | Shamir escrow, any K of N shares restore a key. |

## Files and trees
| Command | Purpose |
|---|---|
| `encrypt --in F\|DIR --out F\|DIR --to PUB [--verify-key PRIV]` | Lock a file, or a whole directory (`NAME.lsw`). |
| `decrypt --in F\|DIR --out F\|DIR --key PRIV` | Open it. Output appears only after every chunk authenticates. |
| `inspect --in F [--json]` | Show locks, cipher and quantum safety. |
| `verify --in F\|DIR --key PRIV` | Decrypt everything, write nothing. |
| `lock add\|remove` | Change one lock, data blocks stay byte-identical. |
| `migrate ... --data-alg ALG` | Change the data cipher itself (full re-encrypt, verified, atomic). Works with the same lock too. |
| `layer add --src F\|DIR --to PUB --verify-key PRIV [--data-alg ALG]` | Wrap already-locked files in an extra outer layer: new data key, new cipher, new recipients. |
| `layer remove --src F\|DIR --key OUTERPRIV` | Peel the outer layer off. Refuses if it is the only layer (use `decrypt`). |
| `layer info --src F\|DIR [--key PRIV ...]` | List the layers, opening as many as the keys allow. |

## Suites
| Command | Purpose |
|---|---|
| `suite list\|show\|validate --suite NAME\|FILE` | Built-in or custom recipes. |
| `suite keygen --suite S --prefix P [--protect]` | One key pair per lock. Never overwrites. |
| `suite lock --suite S --prefix P --in DIR --out DIR` | Lock plaintext with every layer of the suite, each layer verified. |
| `suite apply --suite S --prefix P --src DIR --key OLD...` | Swap the old lock for the suite in place, then add the outer layers. |

## Fleet
| Command | Purpose |
|---|---|
| `scan`, `report [--format json\|csv\|md\|html\|sarif]` | Inventory and readiness. |
| `audit --policy FILE\|--preset NAME\|--plan FILE --src DIR` | Check against a policy. |
| `migrate`, `convert`, `run --phase ...`, `plan ...` | Old lock to new lock, direct or staged and resumable. |

## Kaevex toolkit
| Command | Purpose |
|---|---|
| `policy list\|show\|init --preset NAME [--out FILE]` | Built-in policies. |
| `manifest create --src DIR --out FILE` / `verify --src DIR --file FILE` | Tamper-evidence snapshot. Keep the file outside DIR or let lockswap exclude it. |
| `watch --src DIR (--policy FILE\|--preset NAME) [--interval 30s]` | Audit in a loop, JSON lines of changes. Ctrl-C stops it. |
| `selftest [--json]` | End-to-end self check. |
| `doctor [--src DIR] [--json]` | Key hygiene, permissions, environment, readiness. |
| `bench [--size MB]` | Throughput of ciphers and locks. |
| `completion bash\|zsh\|fish\|powershell` | Shell completion. |
| `about` | Version, copyright, license. |

## Presets
| Name | Enforces |
|---|---|
| `pqc-strict` | Quantum-safe locks only, no RSA, 256-bit data keys, no plaintext files. |
| `pqc-transition` | RSA, hybrid and passphrase locks allowed, 256-bit data keys. |
| `escrow` | Quantum-safe only, at least 2 locks per file, 256-bit data keys. |
| `find-plaintext` | Reports files that are not lockswap files. |
