# Drift key gate (v0.1.7)

Simple notes for the key-gate bypass code in `drift_keygate.py`.

## What it does

Drift External 1.3.68 checks the key with a signed server proof. The client does not check the key locally. It posts to `https://key.kfcclient.com/api/v1/keys/validate` and checks the reply with an embedded RSA public key (`keyA` + pin `ctxA`). Lease tokens use `keyB` + pin `ctxB`. The offsets reply is signed with `keyB` too and checked against `keyC` + pin `ctxC` (a second copy of the same public key in `.rdata`). It also checks the TLS cert SPKI against a 10-entry pin list at `.data 0xB30730`.

The key gate is bypassed live in memory:

- No change to `Drift.exe` on disk.
- No change to `.text` or VM bytecode.
- Replace the 6 encoded key blobs in `.rdata` in memory on `/validate`, with `VirtualProtectEx` -> `WriteProcessMemory` -> restore protection.
- Patch the TLS cert SPKI pin into the `Drift.exe` pin list slot 9 (`PIN_ARRAY_RVA 0xB30730`) about 0.55 s after `Drift.exe` starts, from the watcher.
- Run a local proof server that signs the replies with our private `keyA`.

See `DRIFT_KEY_PLAN.md` and `PROOF_VERIFY.md` in the work folder for the full RE notes.

## The 6 blobs

| blob | VA | RVA | file off | size | init | addc | subc |
| --- | --- | --- | --- | --- | --- | --- | --- |
| keyA | `0x140a34e70` | `0xa34e70` | `0xa33c70` | 294 | `0x4d` | `0x5d` | `0x41` |
| ctxA | `0x140a34fa0` | `0xa34fa0` | `0xa33da0` | 64 | `0xd7` | `7` | `0x1b` |
| keyB | `0x140a34fe0` | `0xa34fe0` | `0xa33de0` | 294 | `2` | `-0x5e` | `0x65` |
| ctxB | `0x140a35110` | `0xa35110` | `0xa33f10` | 64 | `0x78` | `-8` | `0x3f` |
| keyC | `0x140a35150` | `0xa35150` | `0xa33f50` | 294 | `0x37` | `0x67` | `0x6b` |
| ctxC | `0x140a35280` | `0xa35280` | `0xa34080` | 64 | `0x2d` | `0x3d` | `0x31` |

Encode and decode use one byte loop. `prev` is the last plaintext byte, starting at `init`:

```
encode: src[i] = ((out[i] ^ ((prev + 0x3b*i + addc) & 0xff)) + 7*i + subc) & 0xff ; prev = out[i]
decode: out[i] = ((src[i] - 7*i - subc) & 0xff) ^ ((prev + 0x3b*i + addc) & 0xff) ; prev = out[i]
```

`keyA`, `keyB` and `keyC` are RSA-2048, e = 65537, 294-byte DER SubjectPublicKeyInfo. `ctxA`, `ctxB` and `ctxC` are the lowercase hex sha256 of the DER (64 ASCII bytes). `keyC` and `ctxC` hold our `keyB` public key and pin: Drift checks the offsets signatures against that copy.

## TLS cert pin list

The client checks the TLS cert SPKI against a 10-entry pin list at `.data` `0xB30730` (`PIN_ARRAY_RVA`). Each slot is an 8-byte pointer to a 64-char lowercase hex sha256 string. The watcher patches slot 9 (`PIN_SLOT`) with the sha256 of our `server.crt` SPKI. It waits about 0.55 s after `Drift.exe` starts, then calls `patch_pinlist(pid, pin)`.

`patch_pinlist(pid, pin_hex, slot=9, api=None, base=None)` checks that the slot is an int in 0..9 and that `pin_hex` is 64 lowercase hex chars. It reads the old pointer and string, allocates 0x100 bytes in `Drift.exe` with `VirtualAllocEx`, writes the pin string, writes the slot pointer, reads the pointer and the pin string back, and reports `ok` only when both match. `Win32Memory.alloc()` wraps `VirtualAllocEx` with fixed argtypes. `_keygate_pinlist_loop()` checks the slot every 0.5 s and re-patches if Drift writes its own pin during a slow startup; it marks the pid done after our pin stays for 15 s (v0.1.3).

## Proof server

Endpoints (same paths as the real server):

| request | reply |
| --- | --- |
| `GET /api/v1/auth/active-release` | manifest JSON (real manifest unchanged for Strategy 1, or same payload re-signed with our `keyA` for Strategy 2) |
| `POST /api/v1/keys/validate` | signed activation proof reply (dynamic per request) |
| `POST /api/v1/keys/redeem` | `{"success":true,"error":false}` |
| `POST /api/v1/keys/lease/issue` | signed session lease token (`keyB`), `lease_id`, `renew_nonce` |
| `POST /api/v1/keys/lease/renew` | same `lease_id` and `renew_nonce`, fresh token |
| `POST /api/v1/keys/offsets` | signed offsets reply: two `keyB` signatures + AES-256-GCM payload |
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

`ProofServer` has a `stop_event`. `stop()` sets it, so the watcher cert-pin loop stops with the server. `keygate_start_server(resign=True)` passes `resign` to `ProofServer`, so Strategy 2 serves the manifest re-signed with our `keyA`.

## Session lease (v0.1.5)

After `/validate` Drift asks for a signed session lease (`POST /api/v1/keys/lease/issue`, and `/lease/renew` later). The VM (program 25) checks that `renew_nonce` is 64 lowercase hex chars, `session_sha256` matches the session token, `kind` is `session_lease` and `v` is 1.

`lease_reply(req, priv_b, session_token, now, ttl=3600, lease_id=None, renew_nonce=None)` signs the lease payload with `keyB` and returns:

- `success`: true, `error`: false
- `lease`, `lease_token`, `token`: the same token (`base64(payload).base64(sig)`, same format as the activation token)
- `lease_id`: 32 hex, `renew_nonce`: 64 hex
- `iat`, `exp`: `now`, `now + 3600`

Token payload: `kind` (`session_lease`), `v` (1), `lease_id`, `hwid`, `session_sha256` (sha256 of the session token hex), `release_id`, `release_channel`, `text_sha256`, `file_sha256`, `iat`, `exp`, `request_nonce`. `/lease/renew` keeps the last `lease_id` and `renew_nonce` and only refreshes `iat`/`exp`. The server uses the session token saved by the last `/validate`.

## Offsets reply (v0.1.5)

After the lease Drift posts to `POST /api/v1/keys/offsets` with the same request JSON. The reply is signed with `keyB` and checked against `keyC`/`ctxC`:

- `sig1` = RSA PKCS#1 v1.5 / SHA-256 with `keyB` over `drift-offsets-response-v2|<release_id>|<hwid>|AES-256-GCM|<nonce>|<sha256(session_token)>`
- `sig2` (`signature_v3`) over `drift-offsets-response-v3|<release_id>|<hwid>|AES-256-GCM|<nonce>|<request_nonce>|<text_sha256>|<file_sha256>|<iat>|<exp>|<sha256(session_token)>`
- key = `SHA256("drift-offsets-v2|" + sig1 + "|" + session_token + "|" + nonce)`
- AAD = `release_id + "|" + hwid + "|" + nonce`
- `payload` = base64(12-byte random nonce + AES-256-GCM ciphertext + tag)

Reply fields: `success`, `release_id`, `alg` (`AES-256-GCM`), `payload`, `nonce` (32 hex), `signature` (`sig1`), `iat`, `exp` (`now + 600`), `protocol` (3), `request_nonce`, `text_sha256`, `file_sha256`, `signature_v3` (`sig2`).

The plaintext is a JSON object with the 317 offset names in `OFFSETS_NAMES` (values are JSON integers). `default_offsets_plaintext()` fills every name from `REAL_OFFSETS` (v0.1.6); `KeyGateService(offsets_plaintext=...)` accepts bytes or a callable for custom values.

`REAL_OFFSETS` (v0.1.6) holds values for Roblox build `version-dad5a61e875c45b3` (client 0.751.0.7511608) from the insomniacDumper 2.2.4 dump. The dumper layout matches Drift's use: for example `Instance::ChildrenStart` = 0x70 and `Instance::ChildrenEnd` = 0x8 (the end pointer lives at begin + 8), `VisualEngineToDataModel1` = 0xaf0 (`VisualEngine::FakeDataModel`), `VisualEngineToDataModel2` = 0x1f8 (`FakeDataModel::RealDataModel`), `FakeDataModel::Pointer` = 0x940f410, `TaskScheduler::Pointer` = 0x939fa88. 250 of 317 names are mapped (244 non-zero). Still 0: `VtRva_*` for classes not in the dump, `ScriptContextVm_*`, `NextGenReplicatorEnabled*`, `FFlagList/FFlagToFlag/FFlagToValue`, `DataSenderMaxBandwidthBps`, `PhysicsSender*`, `Ping`, `MouseSensitivity`, `Deleter*`, frame/inset helpers and a few others. When Roblox updates, refresh `REAL_OFFSETS` from a new dump for the new build.

Drift checks the JSON and then runs two more VM checks (34 and 35) before it accepts the offsets. Both all-zero and real values pass (probe test, 2026-12-31, Drift reached `[INIT] starting watchdog`).

## Loader API (`drift_autopatch.py`)

- `keygate_prepare(manifest_bytes=None, resign=False, fetch=None)`: creates `Config\keygate\` with `keyA.pem`, `keyB.pem`, `.der` and `_pin.txt` files, `patch_blobs.json`, `active-release.json`, `server.crt`, `server.key`. Uses the cached manifest or `fetch_manifest()` if no bytes are given.
- `keygate_patch(pid=None, blobs=None, base=None, api=None)`: patches the 4 blobs in a running `Drift.exe` (auto-detects the PID with `tasklist` when `pid` is None). Returns a result dict with per-blob `write`, `changed` and `decode_match`.
- `_keygate_pinlist_loop(cert_path, stop_event=None)`: while the server runs, finds `Drift.exe`, waits about 0.55 s after it starts, then patches the cert SPKI pin into slot 9. It logs `keygate pinlist pid=... ok=True old=...` on success. It stops when `stop_event` is set.
- `keygate_start_server(manifest_bytes=None, resign=False, host=None, port=None, auto_patch=True, use_tls=True, validate_hook=None)`: starts `ProofServer` (default `127.0.0.2:443`). With `auto_patch=True` it patches `Drift.exe` when the first `/validate` arrives, before sending the reply, and starts the cert-pin loop. Returns `(server, info)`.
- `keygate_autostart()`: writes the placeholder `key.txt` when it is missing or too short, starts the proof server in its own process (`--base <dir> --keygate-serve`) with a clean child env, or falls back to an in-process server. It adds the hosts line on every start path. `keygate_watch()` checks the server process and the port, kills a process that is alive but not listening, and starts a new one.
- `keygate_status()`: reports the server state (in-process server or the separate server process when the port is open).
- `hosts_ensure_keygate()` / `hosts_remove_keygate()`: add or remove the `127.0.0.2 key.kfcclient.com # DRIFT-CRACK-KEYGATE` hosts line (needs admin). Both are skipped in sandbox mode (`SYSTEM_DISABLED`), write a temp file and replace it with `os.replace`, and keep non-UTF-8 bytes. `hosts_ensure_keygate()` only accepts our exact tagged line as present. Uninstall (v0.1.3) sets `crack.uninstall_requested`, kills the watcher and the `--keygate-serve` child for this base by pid/cmdline, stops the server, removes the line and removes the files.

Direct module helpers:

- `encode_blob`, `decode_blob`, `make_keypair`, `ensure_keys`, `load_keys`
- `make_blobs`, `save_blobs`, `load_blobs`
- `sign_token`, `verify_token`, `validate_reply`, `redeem_reply`, `activate_reply`
- `resign_manifest`, `prepare_manifest`, `verify_manifest_signature`
- `KeyGateService`, `ProofServer`, `ensure_self_signed_cert`, `cert_spki_pin`
- `Win32Memory`, `patch_process`, `patch_pinlist`, `find_process_pids`

Key files are written with a per-process, per-thread temp name (`<file>.<pid>.<tid>.new`), so two writers never share the same temp file. `_pids_toolhelp` sets fixed argtypes, checks `INVALID_HANDLE_VALUE` the right way and returns None when the snapshot scan cannot start.

## Strategy 1 and Strategy 2

- **Strategy 1 (default)**: start Drift normally. The startup release manifest check runs with the original `keyA` and the server serves the real manifest unchanged. Patch the 4 blobs when `/validate` arrives (or at the key prompt), then sign `/validate` replies with our `keyA`. The live test passed with this strategy.
- **Strategy 2**: patch before startup and serve a manifest re-signed with our `keyA` over the same payload bytes (`resign=True`). Do not mix the two strategies. Not tested live.

## Live test (2026-12-30)

Hidden-desktop test on the real `Drift.exe` 1.3.68 (no Roblox): PASS.

- Strategy 1: startup accepted with the real manifest unchanged; the 4 `.rdata` blobs were patched in memory when `/validate` arrived; the client verified the token signed by our `keyA`, called `/activate`, passed the after-login checks and saved `key.txt` (DDP1, plaintext = the test key). No failure lines. Cleanup removed `key.txt` and stopped the server.
- Two findings:
  - `asset_mac` HMAC key is the raw 64-byte `session_token` ASCII, not `sha256(session_token)`. The VM skips the hash branch because the token is exactly 64 bytes.
  - The fake server cert SPKI pin must be patched into the `.data` cert-pin list slot 9 (`0xb30730 + 9*8`) in memory, after `before_auth` and before the manifest fetch. Without it the client logs `[EXIT] active-release metadata unavailable`.
- Deployed end-to-end check (v0.1.2): the deployed watcher and deployed `Drift.exe` passed in a hidden desktop. Manifest 200, `/validate` 200, `/activate` true, no failure lines, verdict ok. `autopatch.log` shows `keygate pinlist pid=... ok=True` and `keygate auto-patch pid=... ok=True (all 4 blobs patched)`.
- Not tested live: `/redeem` (the plain `key.txt` path posts `/validate` directly) and the periodic `/validate` heartbeat (10 s quiet window, no extra request).
- Live probe (2026-12-31): lease `/lease/issue` and `/offsets` passed; Drift reached `starting watchdog` with no error lines.

## Placeholder key.txt (v0.1.4)

Drift checks the key format on the PC before any network call. With no `%LOCALAPPDATA%\DriftExternal\key.txt` it shows "Activate Drift / Key too short - paste the whole key" and never calls `/validate`, so the key gate bypass is never used.

`drift_core.ensure_key_placeholder(base)` writes `key.txt` as plain text with no newline:

`DRIFT-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG`

It writes only when the file is missing, empty, or its text is shorter than 20 chars or invalid. A longer valid key is never overwritten, and a `DDP1` key saved by Drift is kept. The helper runs at watcher startup, in `keygate_autostart()`, in the keygate server process (`--keygate-serve`), in panel repair and in `DriftSetup.exe` install/repair. `keytest\verify_deployed_keygate.py` restores the original `key.txt` when it existed, else writes the placeholder key, so the file is never left missing.

## Files in `Config\keygate\`

| file | what it is |
| --- | --- |
| `keyA.pem`, `keyB.pem` | private keys (PKCS8 PEM) |
| `keyA.der`, `keyB.der` | public keys (SPKI DER, 294 bytes) |
| `keyA_pin.txt`, `keyB_pin.txt` | sha256 pin of each DER |
| `patch_blobs.json` | encoded + plain hex for the 6 blobs |
| `active-release.json` | cached real manifest |
| `server.crt`, `server.key` | TLS cert for `key.kfcclient.com` |
| `proof_requests.log` | one JSON line per request |

## Tests

`python tests.py test_keygate` runs the offline tests (no `Drift.exe` launch):

- `test_keygate_proof_server`: blob specs + encode round-trip, key file save/load, token sign/verify, dynamic `/validate` fields, manifest Strategy 1/2, service dispatch, plain HTTP + TLS server on loopback, `stop_event`.
- `test_keygate_blob_patch`: fake process memory patch, read-back decode check, failure paths, fake kernel32 check for `VirtualProtectEx` -> `WriteProcessMemory` -> restore -> `FlushInstructionCache`, tasklist PID parse, `_pids_toolhelp` argtypes and failure paths.
- `test_keygate_pinlist_and_autostart`: cert SPKI pin, `patch_pinlist` slot/hex checks and read-back, `VirtualAllocEx` args, pin loop timing and stop event, `keygate_autostart` spawn args (`--base` before `--keygate-serve`) and child env, `keygate_watch` port check, `keygate_status`, `resign` manifest path.
- `test_keygate_lease`: lease token payload and signature (`keyB`, not `keyA`), `renew_nonce` format, `/lease/issue` + `/lease/renew` routes, renew keeps id and nonce, error paths.
- `test_keygate_offsets`: `sig1`/`sig2` RSA check with `keyB`, AES-256-GCM key and AAD, 317-name JSON plaintext with `REAL_OFFSETS` values, custom values, wrong key/AAD failures, `/offsets` route and `ProofServer` wiring.
- `test_keygate_loader_integration`: `keygate_prepare`, `keygate_patch`, `keygate_start_server` auto-patch hook, `/offsets` through the started server, docs and packaging references.
- `test_ensure_key_placeholder`: placeholder `key.txt` when missing or too short, valid longer key kept, `DDP1` key kept, watcher and installer paths.

## Limits

- The watcher adds the hosts line and starts the proof server; Uninstall removes the hosts line and stops the server.
- `/redeem` was not exercised live; the server answers `{"success":true,"error":false}` and the next `/validate` is dynamic.
- The periodic `/validate` heartbeat was not seen live; the server is dynamic per request, so it should answer it.
- The lease and offsets replies were verified live with a probe on 2026-12-31 (Drift passed programs 25, 30-35 and reached `starting watchdog`). `REAL_OFFSETS` (v0.1.6) has real values for Roblox `version-dad5a61e875c45b3`; 67 names are still 0.
- `/redeem` is still not exercised live.
- v0.1.7: `find_process_pids()` and `list_process_names()` share one cached Toolhelp snapshot (`_snapshot_procs`, 1 s TTL) and `drift_core.verify_drift()` uses `sha256_file_cached()` (size + mtime), so the key-gate server and the watcher no longer spawn `tasklist` or re-hash the 150 MB exe in a loop.
- The hosts line needs admin rights to write `C:\Windows\System32\drivers\etc\hosts`.
