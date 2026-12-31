# Drift key gate (v0.1.1)

Simple notes for the key-gate bypass code in `drift_keygate.py`.

## What it does

Drift External 1.3.68 checks the key with a signed server proof. The client does not check the key locally. It posts to `https://key.kfcclient.com/api/v1/keys/validate` and checks the reply with an embedded RSA public key (`keyA` + pin `ctxA`). Lease tokens use `keyB` + pin `ctxB`.

The bypass is data-only:

- No change to `Drift.exe` on disk.
- No change to `.text` or VM bytecode.
- Replace the 4 encoded key blobs in `.rdata` in memory, with `VirtualProtectEx` -> `WriteProcessMemory` -> restore protection.
- Run a local proof server that signs the replies with our private `keyA`.

See `DRIFT_KEY_PLAN.md` and `PROOF_VERIFY.md` in the work folder for the full RE notes.

## The 4 blobs

| blob | VA | RVA | file off | size | init | addc | subc |
| --- | --- | --- | --- | --- | --- | --- | --- |
| keyA | `0x140a34e70` | `0xa34e70` | `0xa33c70` | 294 | `0x4d` | `0x5d` | `0x41` |
| ctxA | `0x140a34fa0` | `0xa34fa0` | `0xa33da0` | 64 | `0xd7` | `7` | `0x1b` |
| keyB | `0x140a34fe0` | `0xa34fe0` | `0xa33de0` | 294 | `2` | `-0x5e` | `0x65` |
| ctxB | `0x140a35110` | `0xa35110` | `0xa33f10` | 64 | `0x78` | `-8` | `0x3f` |

Encode and decode use one byte loop. `prev` is the last plaintext byte, starting at `init`:

```
encode: src[i] = ((out[i] ^ ((prev + 0x3b*i + addc) & 0xff)) + 7*i + subc) & 0xff ; prev = out[i]
decode: out[i] = ((src[i] - 7*i - subc) & 0xff) ^ ((prev + 0x3b*i + addc) & 0xff) ; prev = out[i]
```

`keyA` and `keyB` are RSA-2048, e = 65537, 294-byte DER SubjectPublicKeyInfo. `ctxA` and `ctxB` are the lowercase hex sha256 of the DER (64 ASCII bytes).

## Proof server

Endpoints (same paths as the real server):

| request | reply |
| --- | --- |
| `GET /api/v1/auth/active-release` | manifest JSON (real manifest unchanged for Strategy 1, or same payload re-signed with our `keyA` for Strategy 2) |
| `POST /api/v1/keys/validate` | signed activation proof reply (dynamic per request) |
| `POST /api/v1/keys/redeem` | `{"success":true,"error":false}` |
| `GET /api/v1/keys/activate?hwid=...` | `{"activated":true}` |
| anything else | 404 `{"error":"not found"}` |

`/validate` reads `hwid`, `nonce`, `release_id`, `release_channel`, `text_sha256` and `file_sha256` from the request JSON. It makes a fresh 64-hex `session_token` and signs this payload with `keyA` (RSASSA-PKCS1-v1_5 / SHA-256, compact JSON):

- `kind`: `activation_proof`
- `hwid`, `request_nonce`, `release_id`, `release_channel`, `text_sha256`, `file_sha256`: from the request
- `key_id`: `local-drift-key` (same as the reply `key_id`)
- `asset_sha256`: `33032dc2bcd975069e84f94154c2ac330ad24eebf62cbe5b80c3cf4f8c22134e`
- `session_token_sha256`: sha256 of the session token (hex)
- `license_expires_at`: same as the reply `expires_at`
- `exp`: `now + 3600` (integer)
- `iat`: `now` (integer)

The token is `base64(payload) + "." + base64(sig)` with standard padded base64. The reply `asset_mac` is `HMAC-SHA256(key=session_token ASCII, msg=asset_mac_const)` hex (the live test showed the key is the raw 64-byte `session_token`, not `sha256(session_token)`). The client compares `exp` and `iat` with its own clock (300 s window), so the server must run on the same PC.

## Loader API (`drift_autopatch.py`)

- `keygate_prepare(manifest_bytes=None, resign=False, fetch=None)`: creates `Config\keygate\` with `keyA.pem`, `keyB.pem`, `.der` and `_pin.txt` files, `patch_blobs.json`, `active-release.json`, `server.crt`, `server.key`. Uses the cached manifest or `fetch_manifest()` if no bytes are given.
- `keygate_patch(pid=None, blobs=None, base=None, api=None)`: patches the 4 blobs in a running `Drift.exe` (auto-detects the PID with `tasklist` when `pid` is None). Returns a result dict with per-blob `write`, `changed` and `decode_match`.
- `keygate_start_server(manifest_bytes=None, resign=False, host=None, port=None, auto_patch=True, use_tls=True, validate_hook=None)`: starts `ProofServer` (default `127.0.0.2:443`). With `auto_patch=True` it patches `Drift.exe` when the first `/validate` arrives, before sending the reply. Returns `(server, info)`.
- `hosts_ensure_keygate()` / `hosts_remove_keygate()`: add or remove the `127.0.0.2 key.kfcclient.com # DRIFT-CRACK-KEYGATE` hosts line (needs admin). `keygate_autostart()` adds the line and starts the server; the watcher calls it on start; uninstall removes the line and stops the server. `keygate_status()` reports the server state.

Direct module helpers:

- `encode_blob`, `decode_blob`, `make_keypair`, `ensure_keys`, `load_keys`
- `make_blobs`, `save_blobs`, `load_blobs`
- `sign_token`, `verify_token`, `validate_reply`, `redeem_reply`, `activate_reply`
- `resign_manifest`, `prepare_manifest`, `verify_manifest_signature`
- `KeyGateService`, `ProofServer`, `ensure_self_signed_cert`
- `Win32Memory`, `patch_process`, `find_process_pids`

## Strategy 1 and Strategy 2

- **Strategy 1 (default)**: start Drift normally. The startup release manifest check runs with the original `keyA` and the server serves the real manifest unchanged. Patch the 4 blobs when `/validate` arrives (or at the key prompt), then sign `/validate` replies with our `keyA`. The live test passed with this strategy.
- **Strategy 2**: patch before startup and serve a manifest re-signed with our `keyA` over the same payload bytes (`resign=True`). Do not mix the two strategies. Not tested live.

## Live test (2026-12-30)

Hidden-desktop test on the real `Drift.exe` 1.3.68 (no Roblox): PASS.

- Strategy 1: startup accepted with the real manifest unchanged; the 4 `.rdata` blobs were patched in memory when `/validate` arrived; the client verified the token signed by our `keyA`, called `/activate`, passed the after-login checks and saved `key.txt` (DDP1, plaintext = the test key). No failure lines. Cleanup removed `key.txt` and stopped the server.
- Two findings:
  - `asset_mac` HMAC key is the raw 64-byte `session_token` ASCII, not `sha256(session_token)`. The VM skips the hash branch because the token is exactly 64 bytes.
  - The fake server cert SPKI pin must be patched into the `.data` cert-pin list slot 9 (`0xb30730 + 9*8`) in memory, after `before_auth` and before the manifest fetch. Without it the client logs `[EXIT] active-release metadata unavailable`. The test harness did this patch; the loader does not do it yet.
- Not tested live: `/redeem` (the plain `key.txt` path posts `/validate` directly), the periodic `/validate` heartbeat (10 s quiet window, no extra request), and `keyB` lease checks.

## Files in `Config\keygate\`

| file | what it is |
| --- | --- |
| `keyA.pem`, `keyB.pem` | private keys (PKCS8 PEM) |
| `keyA.der`, `keyB.der` | public keys (SPKI DER, 294 bytes) |
| `keyA_pin.txt`, `keyB_pin.txt` | sha256 pin of each DER |
| `patch_blobs.json` | encoded + plain hex for the 4 blobs |
| `active-release.json` | cached real manifest |
| `server.crt`, `server.key` | TLS cert for `key.kfcclient.com` |
| `proof_requests.log` | one JSON line per request |

## Tests

`python tests.py test_keygate` runs the offline tests (no `Drift.exe` launch):

- `test_keygate_proof_server`: blob specs + encode round-trip, key file save/load, token sign/verify, dynamic `/validate` fields, manifest Strategy 1/2, service dispatch, plain HTTP + TLS server on loopback.
- `test_keygate_blob_patch`: fake process memory patch, read-back decode check, failure paths, fake kernel32 check for `VirtualProtectEx` -> `WriteProcessMemory` -> restore -> `FlushInstructionCache`, tasklist PID parse.
- `test_keygate_loader_integration`: `keygate_prepare`, `keygate_patch`, `keygate_start_server` auto-patch hook, docs and packaging references.

## Limits

- The watcher adds the hosts line and starts the proof server; Uninstall removes the hosts line and stops the server.
- The client also checks the TLS cert SPKI against the 10-entry pin list at `.data 0xb30730`. The fake cert pin (`sha256(server.crt SPKI)`) must be patched into slot 9 in memory after `before_auth`; the loader does not patch it yet. Without it, Drift logs `[EXIT] active-release metadata unavailable` before `/validate`.
- `/redeem` was not exercised live; the server answers `{"success":true,"error":false}` and the next `/validate` is dynamic.
- The periodic `/validate` heartbeat was not seen live; the server is dynamic per request, so it should answer it.
- `keyB`/`ctxB` are patched too, but lease token checks (programs 25/26) are not decoded; `/validate` and `/redeem` do not use lease.
- The hosts line needs admin rights to write `C:\Windows\System32\drivers\etc\hosts`.
