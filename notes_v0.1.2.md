Drift Crack v0.1.2

Robustness release for Drift External (Roblox). No ads, no license key, no Defender popup. Drift.exe is never modified on disk.

- Key gate is bypassed live in memory. Drift 1.3.68 checks the key with a signed server proof. The loader patches the 4 encoded `.rdata` blobs (`keyA`, `ctxA`, `keyB`, `ctxB`) in the running `Drift.exe` when `/validate` arrives (`VirtualProtectEx` -> `WriteProcessMemory` -> restore protection). No disk edit, no `.text` or VM bytecode change.
- TLS cert pin patch. The client also checks the TLS cert SPKI against a 10-entry pin list at `.data` `0xB30730` (`PIN_ARRAY_RVA`). The watcher patches slot 9 in memory with the sha256 of our `server.crt` SPKI about 0.55 s after `Drift.exe` starts. Without this pin patch, Drift logs `[EXIT] active-release metadata unavailable`.
- Deployed end-to-end verified. Hidden-desktop run on the deployed watcher and deployed `Drift.exe`: manifest 200, `/validate` 200, `/activate` true, no failure lines, verdict ok. `autopatch.log` shows `keygate pinlist pid=... ok=True` and `keygate auto-patch pid=... ok=True (all 4 blobs patched)`.
- Fix: `patch_pinlist` checks the slot (0..9) and needs 64 lowercase hex chars. It reads the slot pointer back and reads the pin string back from that pointer before it reports ok.
- Fix: key file writes use a per-process, per-thread temp name (`<file>.<pid>.<tid>.new`), so two writers never share the same temp file.
- Fix: `Win32Memory.alloc()` wraps `VirtualAllocEx` with fixed argtypes. `_pids_toolhelp` sets argtypes, checks `INVALID_HANDLE_VALUE` the right way and returns None when the snapshot scan cannot start.
- Fix: `ProofServer` has a `stop_event`. The watcher cert-pin loop stops with the server instead of spinning forever.
- Fix: `keygate_start_server(resign=True)` passes `resign` to `ProofServer`, so Strategy 2 serves the manifest re-signed with our `keyA`.
- Fix: the watcher spawns the proof server with `--base <dir>` before `--keygate-serve` and passes a clean child env (no `_PYI_*`, `_MEI*` or `PYINSTALLER_RESET_ENVIRONMENT` leftovers). It clears a dead server process, checks the port again and adds the hosts line on every start path.
- Fix: `keygate_status()` reports the separate server process when the port is open. `keygate_watch()` kills a server process that is alive but no longer listening, then starts a new one. Uninstall waits for the killed server process.
- Version: 0.1.2.

Files:
- DriftSetup.exe (installer: Install + Repair)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server + key-gate loader helpers)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- KEYGATE.md (key-gate design, blob table, pin list, server API and test notes)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
