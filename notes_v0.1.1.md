Drift Crack v0.1.1

Small fix release for Drift External (Roblox). No ads, no license key, no Defender popup. Drift.exe is never modified on disk.

- New: key-gate bypass in `drift_keygate.py`. Drift 1.3.68 checks the key with a signed server proof and verifies it with an embedded RSA public key (`keyA` + pin `ctxA`; lease uses `keyB` + pin `ctxB`). The loader builds our own RSA-2048 keys and the 4 encoded `.rdata` blobs (`keyA`, `ctxA`, `keyB`, `ctxB`), patches the 4 blobs in a running `Drift.exe` in memory only (`VirtualProtectEx` -> `WriteProcessMemory` -> restore protection), and serves the proof replies from a local server. No disk edit, no `.text` or VM bytecode change.
- New: local proof server in `drift_keygate.py`. `GET /api/v1/auth/active-release` returns the real manifest unchanged (Strategy 1) or the same payload re-signed with our `keyA` (Strategy 2). `POST /api/v1/keys/validate` returns a fresh signed activation proof per request: it echoes `hwid`, `nonce`, `release_id`, `release_channel`, `text_sha256` and `file_sha256`, makes a new 64-hex `session_token`, sets `key_id`, `expires_at`, `exp` and `iat`, signs the payload with our `keyA` (standard padded base64 token) and returns `asset_mac = HMAC-SHA256(key=session_token ASCII, msg=asset_mac_const)`. `POST /api/v1/keys/redeem` returns `{"success":true,"error":false}`. `GET /api/v1/keys/activate` returns `{"activated":true}`.
- New: loader helpers in `drift_autopatch.py`. `keygate_prepare()` writes the keys, `patch_blobs.json`, a TLS cert for `key.kfcclient.com` and the cached manifest to `Config\keygate\`. `keygate_patch(pid=None)` patches the 4 blobs in the running `Drift.exe` (finds the PID itself when `pid` is None). `keygate_start_server()` runs the proof server on `127.0.0.2:443` and, with `auto_patch=True`, patches `Drift.exe` when the first `/validate` arrives, before it sends the reply, so the startup manifest check still uses the real `keyA`. The watcher starts the server and adds the hosts line `127.0.0.2 key.kfcclient.com # DRIFT-CRACK-KEYGATE`; uninstall removes it.
- Live hidden-desktop test: PASS. Drift accepted our signed proof with the real manifest unchanged (Strategy 1) and the 4 blobs patched in memory only, then saved `key.txt`. The test also patched the TLS cert pin list (slot 9 at `.data 0xb30730`) in memory; the loader does not patch that slot yet (see `KEYGATE.md` Limits). Offline unit tests cover the replies and the patch helper; no Drift.exe launch.
- Fix: Crack Agent skips _MEI temp folders that a running app is using. The old check opened files with DELETE access and got OK for mapped DLLs, so it tried to delete in-use folders, failed, and asked for a manual fix. Now it checks a rename round-trip plus a write-access probe (errors 32/33), skips in-use folders and only removes real leftovers.
- Fix: the watcher task check parses the real schtasks "Task To Run" value (for example C:\...\DriftAutoPatch.exe" --exe "C:\...\Drift.exe""). Before, the parser returned "" and the agent thought the task was missing.
- Fix: a transient schtasks failure or timeout is retried once. If schtasks still does not answer, the task state is unknown and the agent does not re-register the task. Only a real "task not found" answer counts as missing.
- Fix: registering the task tries the XML /Create first (with one retry) and keeps the 2-minute repeat in the fallback (schtasks /SC MINUTE /MO 2). A task with no repetition (Repeat: Every = N/A, At logon time) is now treated as broken and registered again via XML.
- Version: 0.1.1.

Files:
- DriftSetup.exe (installer: Install + Repair)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server + key-gate loader helpers)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- KEYGATE.md (key-gate design, blob table, server API and test notes)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
