Drift Crack v0.1.3

Uninstall, custom folder and hosts fixes for Drift External (Roblox). No ads, no license key, no Defender popup. Drift.exe is never modified on disk. Key gate stays the same as v0.1.2 (`drift_keygate.py`).

- Fix: uninstall from Windows Settings (`DriftAutoPatch.exe --uninstall`) now works. Before, it ran in a new process, stopped nothing and reset `crack.uninstall_requested` to 0, so the running watcher reinstalled `Drift.exe`, re-registered the task and kept the keygate server on `127.0.0.2:443` alive. Now uninstall sets the flag first, finds and kills the watcher and keygate server processes for this install folder (by pid and command line, not wrong processes), then removes the task, Run key, hosts line, shortcuts, uninstall entry and files. The panel Uninstall buttons use the same code and still work.
- Fix: the watcher honors `crack.uninstall_requested`. `process_once()`, `agent_tick()`, `keygate_watch()`, `keygate_autostart()`, `register_task()` and the main loop stop or return early when an uninstall is requested, so nothing is reinstalled or respawned after uninstall.
- Fix: uninstall leaves no `AutoPatch\DriftAutoPatch.exe` behind. A short hidden PowerShell cleanup (`CREATE_NO_WINDOW`, `-WindowStyle Hidden`) waits for the process to exit, then removes the running exe and, for a full uninstall, the `AutoPatch` folder and the base folder if it is empty. If PowerShell cannot start, it falls back to delete-on-reboot with `MoveFileEx`. `--keep` removes only the running exe and keeps the other files.
- Fix: custom `--dir PATH` installs. The UninstallString (installer and watcher), the task action, the Run key value and the start command now pass `--base "<base>"`. `DriftAutoPatch.exe --uninstall` and the watcher respect `--base`, so they use the custom folder instead of `%LOCALAPPDATA%\DriftExternal`. `DriftSetup.exe` clears a leftover uninstall flag on install and repair.
- Fix: sandbox uninstall no longer edits the real hosts file. `hosts_ensure_keygate()` and `hosts_remove_keygate()` return early when `SYSTEM_DISABLED` is set (`--sandbox`).
- Fix: hosts writes are safer. Both hosts helpers write a temp file and replace it with `os.replace`, keep non-UTF-8 bytes with `surrogateescape`, and remove the temp file on error. `hosts_ensure_keygate()` only treats our exact `# DRIFT-CRACK-KEYGATE` line as present.
- Fix: the cert-pin loop (`_keygate_pinlist_loop`) keeps checking the `Drift.exe` pin slot for 15 s and re-patches it if Drift overwrites it during a slow startup. Before, a patch at 0.55 s with an empty slot was marked done, so a slow Drift startup could overwrite the pin and the keygate check failed.
- Fix: uninstall checks if `Drift.exe` is running. If it is open, the `Drift` folder is kept and the rest is removed.
- Fix: `--test DIR` refuses to wipe a non-empty folder unless it has a test marker (`_test\result.json` or `.drift-test`), and refuses the default install folders.
- Tests: new tests cover out-of-process uninstall (process match and kill, file removal, keep mode, `--base` parsing), watcher uninstall flag, hosts file safety, custom dir commands, self-delete, `--test` guard and uninstall while `Drift.exe` runs.
- Version: 0.1.3.

Files:
- DriftSetup.exe (installer: Install + Repair)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server + key-gate loader helpers)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- KEYGATE.md (key-gate design, blob table, pin list, server API and test notes)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
