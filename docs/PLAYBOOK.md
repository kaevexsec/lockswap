# Migration playbook: RSA to post-quantum

Copyright (c) 2026 Kaevex. Always rehearse on a copy of the data first.

0. **Fastest path:** `lockswap suite keygen --suite layered --prefix keys --protect` then `lockswap suite apply --suite layered --prefix keys --src /data --key old.key.json` does steps 3 to 7 for you (see SUITES.md). Rehearse on a copy.
1. **Check the install**: `lockswap selftest` and `lockswap doctor --src /data`.
2. **Inventory**: `lockswap report --src /data --format html --out before.html`.
3. **New keys**: `lockswap keygen --type x25519-mlkem768 --out new --protect` (set `LOCKSWAP_KEY_PASSPHRASE`). Compare `key fingerprint` with the other party out of band.
4. **Escrow**: `lockswap key split --key new.key.json --shares 5 --threshold 3 --out escrow`, hand each share to a different person.
5. **Snapshot**: `lockswap manifest create --src /data --out /safe/before.json`.
6. **Stage**: `lockswap run --phase stage ... --dual` (old and new keys both work while readers move).
7. **Cut over**, test your readers, then **purge** with `--confirm-purge`. Rollback is possible until purge.
8. **Prove it**: `lockswap audit --preset pqc-strict --src /data` exits 0, then `report --format html --out after.html` shows grade A+.
9. **Move between protection levels**: if a key or algorithm is in doubt, `lockswap layer add --src /data --to extra.pub.json --verify-key extra.key.json --data-alg aes-192-gcm` adds an independent outer layer. When the doubt is gone, `layer remove --key extra.key.json`. To change the cipher itself: `migrate --src /data --in-place --key cur.key.json --to cur.pub.json --data-alg aes-128-gcm --verify-key cur.key.json`.
10. **Keep it that way**: `lockswap watch --src /data --preset pqc-strict --interval 5m`.
