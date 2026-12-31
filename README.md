# Drift Crack

Clean loader for Drift External (Roblox, Windows). No ads, no license key, no Defender popup.

Drift.exe is **never modified**. This project only replaces the official bootstrapper (which shows WebView2 ads, asks for a fake license key and offers Defender exclusions) with a small installer, a hidden watcher and a local panel.

What it does:
- **Install**: `DriftSetup.exe` downloads the official Drift ZIP (from the official release API, with the official GitLab ZIP as fallback), checks the sha256, extracts only the Drift files and puts them in `%LOCALAPPDATA%\DriftExternal\Drift`.
- **No ads, no key prompt**: there is no ad window and no license key field. Drift 1.3.68 checks a signed server proof, so the loader ships a local proof helper (see **Key gate** below).
- **Placeholder key.txt (v0.1.4)**: Drift checks the key format on the PC before any network call. If `%LOCALAPPDATA%\DriftExternal\key.txt` is missing or too short, it shows "Activate Drift / Key too short" and never calls `/validate`. The watcher, the keygate server and `DriftSetup.exe` install/repair now write a placeholder `key.txt` (`DRIFT-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG`, plain text, no newline). A longer valid user key is never overwritten.
- **Lighter watcher (v0.1.7)**: process checks use one cached Toolhelp snapshot instead of spawning `tasklist` every few seconds, the Drift.exe sha256 is cached by size + mtime, the watcher loop sleeps 10 s (was 5 s) and the agent check runs every 30 s (was 5 s). The cert-pin loop sleeps 0.5 s (was 0.1 s).
- **Lease + offsets (v0.1.5/v0.1.6)** after `/validate` Drift asks for a signed session lease (`POST /api/v1/keys/lease/issue`, then `/lease/renew`) and for the signed offsets list (`POST /api/v1/keys/offsets`). The local proof server answers both with our `keyB` key. The loader patches 6 blobs: `keyC` and `ctxC` hold our `keyB` public key and pin, the pair Drift uses to check the offsets signatures. The offsets list has the 317 names Drift expects; v0.1.6 fills them with real values for Roblox build `version-dad5a61e875c45b3` (250 names mapped from an insomniacDumper dump of that build).
- **Uninstall (v0.1.3)**: stops the watcher and keygate server of the install folder, removes the hosts line, task, Run key, shortcuts, uninstall entry and files, and cleans up the running `AutoPatch\DriftAutoPatch.exe` after exit. Custom `--dir PATH` installs pass `--base "<base>"` to the watcher and the uninstaller.
- **Key gate (v0.1.2)**: Drift 1.3.68 checks the key with a signed server proof. The key gate is bypassed live in memory: `drift_keygate.py` replaces the 6 embedded RSA key blobs in `.rdata` on `/validate`, and the watcher patches the TLS cert SPKI pin into the `Drift.exe` pin list slot 9 (`PIN_ARRAY_RVA 0xB30730`) about 0.55 s after `Drift.exe` starts. No disk edit, no `.text` or VM change. A local proof server signs the replies with our own key. See **Key gate (v0.1.2)** below.
- **Shortcuts**: `Drift` on the Desktop and in the Start Menu. Uninstall entry in Windows Settings (`Drift Crack`).
- **Auto-update of Drift**: a hidden watcher (`DriftAutoPatch` task, every 2 min + at logon, HKCU Run key fallback) checks the official release (`driftext.json` + `active-release`) every 10 minutes. When Drift releases a new version, it downloads the ZIP, checks the sha256 and swaps `Drift.exe` only when Drift is closed. While Drift is open it waits.
- **Self-update of the crack**: the watcher checks `version.json` in this repo every hour. When a newer crack is out, it downloads the files from the latest GitHub release, checks every sha256 and only then saves the new version. A failed file stays pending and retries every 2 min (max 2 tries). A broken manifest does not block checks for an hour. File swaps keep the old file when they fail.
- **Crack Agent**: a small helper inside the watcher (no chat, no account, no LLM). It watches the PC every few seconds, fixes what it can and learns which fix works:
  - `drift_missing` -> install Drift again.
  - `drift_stale` -> install the new Drift version (only when Drift is closed).
  - `drift_hash_bad` -> reinstall Drift.exe.
  - `watcher_task_missing` -> register the `DriftAutoPatch` task again, or set the HKCU Run key when Task Scheduler fails.
  - `mei_leftovers` -> remove old `_MEI` temp folders (older than 1 hour and not in use).
  - `update_failed` -> retry the crack self-update.
  `AutoPatch\agent_memory.json` stores how many times each fix worked or failed per case and per situation. A fix that failed twice in a row is dropped and the case asks for manual help for 6 hours.
- **Crack panel**: a small local panel at `http://127.0.0.1:18446`, opened with `DriftAutoPatch.exe --panel`. It shows Drift (installed + version), Release, Watcher heartbeat, Agent, Update, Task and Repair, with buttons: **Diagnose**, **Run agent now**, **Check for update** (and **Update now**), **Repair everything**, **Start watcher**, **Uninstall** (keep Drift files or remove everything).
- **Repair everything**: one button (or `DriftSetup.exe --repair`) that refreshes the release, installs/repairs Drift, verifies the sha256, removes old `.new` / `.old` files, rebuilds shortcuts, re-registers the watcher, writes the uninstall entry, resets the agent memory and adds a Defender exclusion if Defender is on and the folder is missing. It writes each step to `Config\drift-repair.json`.
- **Diagnose**: checks everything fresh and writes `Config\drift-diagnose.json` (shown in the panel).
- **Uninstall**: stops the watcher and the keygate server of this install folder, then removes the task, the HKCU Run key, the hosts line, the shortcuts, the uninstall entry and the files. A hidden cleanup removes the running `AutoPatch\DriftAutoPatch.exe` after exit. If `Drift.exe` is open, the `Drift` folder is kept. From the panel you can keep the Drift files or remove everything. Custom `--dir PATH` installs pass `--base "<base>"` to the watcher and the uninstaller.

## Download

- **Installer**: [DriftSetup.exe](https://github.com/ezurinho/drift-crack/releases/latest/download/DriftSetup.exe)
- **Watcher** (already copied by the installer): [DriftAutoPatch.exe](https://github.com/ezurinho/drift-crack/releases/latest/download/DriftAutoPatch.exe)
- **Official Drift ZIP mirror** (same sha256 as upstream): [Drift-1.3.68.zip](https://github.com/ezurinho/drift-crack/releases/latest/download/Drift-1.3.68.zip)
- **Release manifest**: [version.json](https://raw.githubusercontent.com/ezurinho/drift-crack/main/version.json)

## How to use

1. Get `DriftSetup.exe` and double-click it.
2. Press **Install Drift**. The installer downloads the official Drift ZIP (about 14 MB), checks the sha256 and extracts it to `%LOCALAPPDATA%\DriftExternal\Drift`.
3. Open Drift from the new **Drift** shortcut on the Desktop or Start Menu.
4. The hidden watcher runs from `%LOCALAPPDATA%\DriftExternal\AutoPatch\DriftAutoPatch.exe`. It keeps Drift updated and serves the panel.
5. To open the panel, run `DriftAutoPatch.exe --panel` (or open `http://127.0.0.1:18446/?token=...` using `Config\drift-api-token.txt`).
6. If something looks wrong, press **Repair everything** in the panel, or run `DriftSetup.exe --repair`.

Command line:
- `DriftSetup.exe --silent [--dir PATH] [--json]` installs without the GUI.
- `DriftSetup.exe --repair [--dir PATH] [--json]` repairs without the GUI.
- `DriftSetup.exe --test DIR` runs a sandbox install + repair in `DIR` (no system changes). It refuses a non-empty folder without a test marker. Set `DRIFT_TEST_ZIP` to use a local ZIP.
- `DriftAutoPatch.exe --once` runs one check and exits.
- `DriftAutoPatch.exe --base DIR --uninstall [--keep]` stops the watcher and keygate server for `DIR` and removes the task, Run key, hosts line, shortcuts, uninstall entry and files. `--keep` keeps the Drift files. The UninstallString in Windows Settings passes `--base` too.
- `DriftAutoPatch.exe --panel` opens the panel in the default browser.

## Files

| File | What it does |
| --- | --- |
| `drift_core.py` | Release check (`driftext.json` + `active-release`, offline fallback to 1.3.68 + official GitLab ZIP), download with progress and retry, safe extract with allowlist, sha256 check, install with backup/rollback, verify, launch, Defender check, placeholder `key.txt` helper (`ensure_key_placeholder`). |
| `drift_keygate.py` | Key-gate helpers: RSA key files, 6-blob encode/decode, in-memory `VirtualProtectEx`/`WriteProcessMemory` patch, cert-pin list patch (`patch_pinlist`, slot 9 at `0xB30730`), dynamic proof server (`/validate`, `/redeem`, `/activate`, `/lease/issue`, `/lease/renew`, `/offsets`, active-release manifest) and the offsets list (`OFFSETS_NAMES`, `REAL_OFFSETS` for Roblox `version-dad5a61e875c45b3`). |
| `drift_autopatch.py` | Hidden watcher: keeps Drift installed/updated, self-update, Crack Agent, repair, diagnose, uninstall, heartbeat (`Config\drift-watch.json`), log (`AutoPatch\autopatch.log`), local panel server on `127.0.0.1:18446`, key-gate loader helpers (`keygate_prepare`, `keygate_patch`, `keygate_start_server`, `_keygate_pinlist_loop`), the placeholder `key.txt` helper (`ensure_key_placeholder`), the hosts line and the key-gate server process. |
| `KEYGATE.md` | Key-gate design, blob table, server API and test notes. |
| `installer/DriftSetup.py` | Installer GUI + CLI (`--silent`, `--repair`, `--dir`, `--test`). |
| `crack_ui.js` | Standalone panel: floating **Drift Crack** button + status rows + buttons. |
| `tests.py` | Sandbox tests (temp folders, offline). Prints `DRIFT REPO OK`. |
| `build.py` | Builds both exes with PyInstaller. |
| `version.json` | Self-update manifest (version + sha256 + size + URL of every release file). |
| `hashes.json` | Official Drift hashes (Drift.exe, Drift.zip, release JSON, driftext.json) and mirror hashes. |
| `driftext.json` | Mirror copy of the official version check file. |
| `notes_v0.1.7.md` | Release notes. |

## Folders (after install)

| Folder | What is inside |
| --- | --- |
| `%LOCALAPPDATA%\DriftExternal\key.txt` | Key file read by Drift. Written as a placeholder (`DRIFT-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG`) when missing or too short; Drift replaces it with a `DDP1` key after activation. |
| `%LOCALAPPDATA%\DriftExternal\Drift\` | Drift.exe, Drift.release.json, imgui.ini, fonts\ |
| `%LOCALAPPDATA%\DriftExternal\AutoPatch\` | DriftAutoPatch.exe, drift_autopatch.py, drift_core.py, drift_keygate.py, crack_ui.js, `autopatch.log`, `autopatch_state.json`, `crack_version.json`, `agent_memory.json`, `drift-autopatch-task.xml` |
| `%LOCALAPPDATA%\DriftExternal\Config\` | `drift-settings.json`, `drift-watch.json` (heartbeat), `drift-agent.json`, `drift-repair.json`, `drift-diagnose.json`, `drift-install.json`, `drift-api-token.txt` |
| `%LOCALAPPDATA%\DriftExternal\Config\keygate\` | `keyA.pem`, `keyB.pem` (private keys), `keyA.der`, `keyB.der`, `keyA_pin.txt`, `keyB_pin.txt`, `patch_blobs.json`, `active-release.json`, `server.crt`, `server.key`, `proof_requests.log` |
| `%LOCALAPPDATA%\DriftExternal\Cache\` | Downloaded official ZIP (checked by sha256, reused when valid) |

## How it works

- **Official release**: `GET https://kfcclient.com/api/endpoint/driftext.json` gives the version and status. `GET https://key.kfcclient.com/api/v1/auth/active-release` gives `release_id`, `version`, `channel`, `file_sha256` (sha256 of Drift.exe) and `download_url`. If both fail, the code uses the pinned 1.3.68 values and `https://gitlab.com/rackjhon81/drift/-/raw/main/archives/Drift.zip?inline=false`.
- **Safe extract**: only `Drift.exe`, `Drift.release.json`, `imgui.ini` and `fonts/*` are allowed. Path traversal (`..`), absolute paths, backslashes, drive letters, symlinks, duplicate entries, reserved Windows names, unexpected folders or files and oversized entries are rejected. Your installed `imgui.ini` is kept.
- **Install**: files go to a staging folder, `Drift.exe` is checked against `file_sha256` (or an accepted hash), then copied with backup. If anything fails, the old files come back. `Drift.exe` is never patched: its watchdog and hash-pinned updater stay happy.
- **Why not patch Drift.exe**: the payload has a watchdog, a VM and a hash check in the official updater. It also has no real ad code; ads and the key field live only in the old bootstrapper.
- **Key gate**: Drift checks the key reply with an embedded RSA public key. `drift_keygate.py` keeps the bypass data-only. The 6 encoded blobs in `.rdata` (`keyA` `0xa34e70`, `ctxA` `0xa34fa0`, `keyB` `0xa34fe0`, `ctxB` `0xa35110`, `keyC` `0xa35150`, `ctxC` `0xa35280`) are replaced in memory only, and the local proof server signs the replies with the matching private key. `drift_autopatch.py` exposes `keygate_prepare()`, `keygate_patch()` and `keygate_start_server()`. The watcher also patches the TLS cert SPKI pin into the pin list slot 9 (`PIN_ARRAY_RVA 0xB30730`) about 0.55 s after `Drift.exe` starts. See **Key gate (v0.1.2)** below.
- **Panel security**: the panel server listens on `127.0.0.1:18446` only. Every request needs the random token from `Config\drift-api-token.txt` (header, query or HttpOnly cookie). `POST /action` also needs `X-Requested-With: DriftCrack` and a same-origin `Origin` header when the browser sends one. Unknown actions are rejected.
- **Self-update**: `version.json` lists the files with sha256. The watcher downloads each file to a temp name, checks the sha256, swaps it in (keeping `.old` for rollback) and saves the new version only when every file matches. A partial update stays in `pending_update` and retries after 2 minutes (max 2 retries), then waits for the hourly check again.

## Key gate (v0.1.2)

Drift 1.3.68 does not check the key on your PC. It posts the key to `https://key.kfcclient.com/api/v1/keys/validate` and checks the reply with an embedded RSA public key (`keyA` + pin `ctxA`; lease tokens use `keyB` + pin `ctxB`; offsets signatures are checked against `keyC` + pin `ctxC`, a copy of our `keyB`). It also checks the TLS cert SPKI against a 10-entry pin list at `.data 0xB30730`. The key gate is bypassed live in memory: the loader swaps the trust anchor for our own key and patches the TLS cert SPKI pin into slot 9. No file on disk changes.

1. `keygate_prepare()` creates `Config\keygate\`: our RSA-2048 keys (`keyA.pem`, `keyB.pem`), the 6 encoded blobs (`patch_blobs.json`), a self-signed TLS cert for `key.kfcclient.com` (`server.crt`, `server.key`) and a cached copy of the real release manifest (`active-release.json`).
2. `keygate_patch(pid=None)` finds the running `Drift.exe` (or uses the PID you pass) and writes the 6 blobs into `.rdata` in memory on `/validate`: `VirtualProtectEx(PAGE_READWRITE)` -> `WriteProcessMemory` -> restore the old protection -> `FlushInstructionCache`. It reads the blobs back and checks the decode. No file on disk changes. `.text` and VM bytecode stay untouched.
3. `keygate_start_server()` runs the local proof server on `127.0.0.2:443` (hosts line `127.0.0.2 key.kfcclient.com # DRIFT-CRACK-KEYGATE`). With `auto_patch=True` it patches `Drift.exe` when the first `/validate` arrives, before it sends the reply. That is Strategy 1: the startup manifest check still runs with the real `keyA` and the server serves the real manifest unchanged. Strategy 2 (`resign=True`) patches before startup and serves the same manifest payload re-signed with our `keyA`. Do not mix the two.
4. Before Drift starts, the watcher writes `%LOCALAPPDATA%\DriftExternal\key.txt` with the placeholder key when it is missing or shorter than 20 chars. Drift validates the key format locally first; without `key.txt` it shows the key screen and never calls `/validate`. A valid longer key (or a `DDP1` key) is kept. `DriftSetup.exe` install/repair and the keygate server also call this helper.
5. The watcher runs `_keygate_pinlist_loop()` while the proof server runs. When `Drift.exe` starts, the loop waits about 0.55 s and patches the TLS cert SPKI pin into the pin list slot 9 (`PIN_ARRAY_RVA 0xB30730`, 10 slots of 8-byte pointers). `patch_pinlist()` checks the slot (0..9) and needs 64 lowercase hex chars. It allocates memory in `Drift.exe`, writes the pin string, writes the slot pointer, reads the pointer and the pin string back, and reports ok only when both match. The loop keeps checking the slot and re-patches if Drift writes its own pin during a slow startup; it marks the pid done after our pin stays for 15 s. The loop stops with the server `stop_event`.
5. The server answers the same paths as the real server:
   - `GET /api/v1/auth/active-release`: the manifest (unchanged for Strategy 1, re-signed for Strategy 2).
   - `POST /api/v1/keys/validate`: a fresh signed activation proof per request. It echoes `hwid`, `nonce`, `release_id`, `release_channel`, `text_sha256` and `file_sha256`, makes a new 64-hex `session_token`, sets `key_id`, `expires_at`, `exp` and `iat`, signs the compact JSON payload with our `keyA` (RSASSA-PKCS1-v1_5 / SHA-256, standard padded base64 token) and returns `asset_mac = HMAC-SHA256(key=session_token ASCII, msg=asset_mac_const)`.
   - `POST /api/v1/keys/lease/issue` and `/lease/renew`: a signed session lease token (`keyB`), `lease_id` (32 hex), `renew_nonce` (64 hex), `iat` and `exp`. The token payload carries `kind` `session_lease`, `v` 1, `session_sha256` (sha256 of the session token) and the release fields. Renew keeps the same `lease_id` and `renew_nonce`.
   - `POST /api/v1/keys/offsets`: the signed offsets reply. `signature` (`sig1`) and `signature_v3` (`sig2`) are RSA PKCS#1 v1.5 / SHA-256 signatures with `keyB` over `drift-offsets-response-v2|...` and `drift-offsets-response-v3|...` strings. `payload` is base64 of a 12-byte nonce plus the AES-256-GCM ciphertext of the JSON offsets list; the key is `SHA256("drift-offsets-v2|" + sig1 + "|" + session_token + "|" + nonce)` and the AAD is `release_id|hwid|nonce`.
   - `POST /api/v1/keys/redeem`: `{"success":true,"error":false}`.
   - `GET /api/v1/keys/activate`: `{"activated":true}`.
   - Anything else: 404 JSON.

The watcher writes the placeholder `key.txt` when needed, starts the proof server, adds the hosts line and runs the cert-pin loop when it runs; Uninstall stops the watcher and the proof server process, removes the hosts line and removes the files. Sandbox mode (`--sandbox`) never edits the real hosts file, and hosts writes use a temp file + replace. The helpers are tested offline in `tests.py` (`test_keygate_proof_server`, `test_keygate_lease`, `test_keygate_offsets`, `test_keygate_blob_patch`, `test_keygate_pinlist_and_autostart`, `test_keygate_loader_integration`). Deployed end-to-end verified on the PC in a hidden desktop (no Roblox): manifest 200, `/validate` 200, `/activate` true, no failure lines, verdict ok. `autopatch.log` shows `keygate pinlist pid=... ok=True` and `keygate auto-patch pid=... ok=True (all 6 blobs patched)`. See `KEYGATE.md` for the blob table, the server API and the test notes.

Limits in v0.1.7:
- The offsets list has real values for Roblox build `version-dad5a61e875c45b3` (client 0.751.0.7511608): 250 of 317 names mapped, 67 still 0. When Roblox updates, the offsets need a refresh.
- `/redeem` was not exercised live (the plain `key.txt` path goes straight to `/validate`). The periodic `/validate` heartbeat was not seen in the 10 s quiet window; replies are dynamic per request, so it should work.
- The hosts line needs admin rights.

## Build

Needs Python 3.14 with PyInstaller and `cryptography` (for the key-gate RSA keys and TLS cert).

```bat
python build.py
```

It builds `dist\DriftAutoPatch.exe` and `dist\DriftSetup.exe` and copies the sources, `version.json` and `notes_v0.1.7.md` to `dist\`.

Run the tests:

```bat
python tests.py
```

## Disclaimer

This project is not affiliated with Drift or Roblox. It only installs and updates the official Drift files. Use it at your own risk; using cheats can get your Roblox account banned.
