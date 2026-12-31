Drift Crack v0.1.5

Session lease and offsets reply for Drift External (Roblox). No ads, no license key, no Defender popup. Drift.exe is never modified on disk.

Drift 1.3.68 asks the key server for more than the activation proof. After `/validate` it asks for a signed session lease, and then for the signed offsets list. v0.1.4 answered `/validate` only, so Drift stopped at the lease check. This version answers both.

- New: `POST /api/v1/keys/lease/issue` and `POST /api/v1/keys/lease/renew` in `drift_keygate.py`. The reply carries a token signed with our `keyB` (`kind` `session_lease`, `v` 1, `lease_id`, `session_sha256`, release fields, `iat`, `exp`), a 64-hex `renew_nonce` and the `lease_id`. Renew keeps the same `lease_id` and `renew_nonce` and refreshes the token. The server uses the session token from the last `/validate`.
- New: `POST /api/v1/keys/offsets`. The reply carries two RSA signatures with our `keyB` (`signature` and `signature_v3`), a random 32-hex `nonce`, `protocol` 3, `alg` `AES-256-GCM` and `payload`. `payload` is base64 of a 12-byte nonce plus the AES-256-GCM ciphertext of a JSON object with the 317 offset names Drift expects. The key is `SHA256("drift-offsets-v2|" + sig1 + "|" + session_token + "|" + nonce)` and the AAD is `release_id|hwid|nonce`.
- New: the loader now patches 6 blobs in `.rdata` instead of 4. `keyC` (`0xa35150`) and `ctxC` (`0xa35280`) get our `keyB` public key and its pin, the pair Drift uses to check the offsets signatures.
- Offsets values: all 317 names are filled with 0 for now. Drift accepts the list and starts; the real Roblox offsets are not filled in yet.
- Tests: new `test_keygate_lease` and `test_keygate_offsets`, and `test_keygate_loader_integration` now checks `/offsets` through the started server and the 6 blobs.
- Version: 0.1.5.

Live check: with a probe server on the real `Drift.exe` 1.3.68 in a hidden desktop, Drift passed the lease check, the offsets key derivation, the offsets verification and reached `[INIT] starting watchdog` with no error lines.

Files:
- DriftSetup.exe (installer: Install + Repair, writes the placeholder key)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server + key-gate loader helpers)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- KEYGATE.md (key-gate design, blob table, lease and offsets replies, server API and test notes)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
