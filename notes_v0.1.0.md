Drift Crack v0.1.0

Clean loader for Drift External (Roblox). No ads, no license key, no Defender popup. Drift.exe is never modified.

- New: DriftSetup.exe (small dark installer). Buttons: Install Drift and Repair. Flags: --silent, --repair, --dir PATH, --test DIR.
- New: installs the official Drift ZIP to %LOCALAPPDATA%\DriftExternal\Drift. Downloads from the official release (driftext.json + active-release), checks the sha256, extracts only the Drift files (Drift.exe, Drift.release.json, imgui.ini, fonts/), keeps your imgui.ini.
- New: "Drift" shortcut on the Desktop and in the Start Menu. Uninstall entry in Windows Settings (Drift Crack).
- New: hidden watcher DriftAutoPatch (task every 2 min + at logon, HKCU Run key fallback). It checks the official release every 10 minutes and updates Drift.exe when a new version is out and Drift is closed. It waits while Drift is open.
- New: self-update from GitHub (ezurinho/drift-crack). The version is saved only when every file matches its sha256. Failed files stay pending and retry every 2 min (max 2 tries). A broken manifest does not block checks for an hour. File swaps keep the old file when they fail.
- New: Crack Agent (small, no LLM). Cases: drift_missing (install), drift_stale (update), drift_hash_bad (reinstall), watcher_task_missing (register the task again or set the Run key), mei_leftovers (clean old _MEI temp folders), update_failed (retry the crack update). It learns: AutoPatch\agent_memory.json keeps how many times each fix worked or failed per case and per situation, drops a fix that failed twice in a row and asks for manual help after 6 hours.
- New: local Crack panel on http://127.0.0.1:18446 (crack_ui.js), opened with DriftAutoPatch.exe --panel. Floating "Drift Crack" button + panel with Drift, Release, Watcher, Agent, Update, Task and Repair rows. Buttons: Diagnose, Run agent now, Check for update (and Update now), Repair everything, Start watcher, Uninstall (keep Drift files or remove everything).
- New: panel API has a random token (Config\drift-api-token.txt), HttpOnly cookie, same-origin check and a custom header on POST.
- New: repair writes Config\drift-repair.json step by step (release, install, verify, cleanup_old, shortcuts, watcher_task, uninstall_info, agent, defender). Diagnose writes Config\drift-diagnose.json.
- New: Defender exclusion is added silently only when Defender real-time protection is on and the folder is not excluded yet.
- New: offline fallback. If both Drift APIs fail, the installer and watcher use the pinned 1.3.68 hashes and the official GitLab ZIP URL.

Files:
- DriftSetup.exe (installer: Install + Repair)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server)
- drift_core.py, drift_autopatch.py, crack_ui.js (sources)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
