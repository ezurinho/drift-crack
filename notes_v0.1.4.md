Drift Crack v0.1.4

Placeholder key.txt fix for Drift External (Roblox). No ads, no license key, no Defender popup. Drift.exe is never modified on disk. The key gate is the same as v0.1.3 (`drift_keygate.py`).

- Fix: missing `key.txt` showed "Activate Drift / Key too short - paste the whole key" and Drift never called `/validate`. Drift checks the key format on the PC before any network call, so with no `%LOCALAPPDATA%\DriftExternal\key.txt` the key gate server and pinlist patch were never used.
- New: `ensure_key_placeholder(base)` in `drift_core.py` (also exposed in `drift_autopatch.py`) writes `key.txt` as plain text with no newline: `DRIFT-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG` (40 bytes). It runs when the file is missing, empty, or its text is shorter than 20 chars or invalid. A longer valid user key is never overwritten, and a `DDP1` key saved by Drift is kept as it is.
- New: the helper runs at watcher startup, in `keygate_autostart()`, in the keygate server process (`--keygate-serve`), in the panel repair (`repair_all`), and in `DriftSetup.exe` install and repair, so a fresh or repaired install always has `key.txt`.
- Fix: `keytest\verify_deployed_keygate.py` restore logic. After the live check, if an original `key.txt` existed it is restored; if not, the placeholder key is written instead of deleting `key.txt`. The machine is never left without `key.txt`.
- Tests: new `test_ensure_key_placeholder` covers missing file (written), short file (replaced), valid longer key (kept), DDP1 key (kept), and the watcher and installer paths.
- Version: 0.1.4.

Files:
- DriftSetup.exe (installer: Install + Repair, writes the placeholder key)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server + key-gate loader helpers)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- KEYGATE.md (key-gate design, blob table, pin list, server API and test notes)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
