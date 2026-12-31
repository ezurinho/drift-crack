Drift Crack v0.1.7

Lighter watcher and key-gate server. No ads, no license key, no Defender popup. Drift.exe is never modified on disk.

v0.1.6 shipped the real offsets. v0.1.7 cuts the CPU used by the background watcher and the local key-gate server.

- `drift_keygate.py`: `find_process_pids()` and the new `list_process_names()` share one cached Toolhelp snapshot (`_snapshot_procs`, 1 second TTL). The cert-pin loop used to open a new snapshot 10 times per second; now it reuses the cached one. No `tasklist` process.
- `drift_core.py`: `sha256_file_cached()` keeps the Drift.exe sha256 by (path, size, mtime). `verify_drift()` uses it, so the 150 MB exe is only hashed when the file changes (before: every watcher loop).
- `drift_autopatch.py`: `_proc_running()` and `_agent_procs()` use the Toolhelp snapshot from `drift_keygate.py` instead of spawning `tasklist`; the agent process cache is 30 s; the scheduled-task check cache is 120 s; `POLL_SECONDS` is 10 s (was 5) and `AGENT_EVERY` is 30 s (was 5); the cert-pin loop sleeps 0.5 s (was 0.1).
- Tests: `test_keygate_proc_cache` checks that `list_process_names()` / `find_process_pids()` return cached results without spawning a process; `test_core_verify_cache` checks that `sha256_file_cached()` reuses the hash while the file does not change and refreshes after a change.
- Version: 0.1.7.

Files:
- DriftSetup.exe (installer: Install + Repair, writes the placeholder key)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server + key-gate loader helpers)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- KEYGATE.md (key-gate design, blob table, lease and offsets replies, offsets values, server API and test notes)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
