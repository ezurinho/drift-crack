# Drift Crack

Clean loader for Drift External (Roblox, Windows). No ads, no license key, no Defender popup.

Drift.exe is **never modified**. This project only replaces the official bootstrapper (which shows WebView2 ads, asks for a fake license key and offers Defender exclusions) with a small installer, a hidden watcher and a local panel.

What it does:
- **Install**: `DriftSetup.exe` downloads the official Drift ZIP (from the official release API, with the official GitLab ZIP as fallback), checks the sha256, extracts only the Drift files and puts them in `%LOCALAPPDATA%\DriftExternal\Drift`.
- **No ads, no key**: there is no ad window and no license key field. Drift never checks a key anyway.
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
- **Uninstall**: removes the task, the HKCU Run key, the shortcuts and the uninstall entry. From the panel you can keep the Drift files or remove everything.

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
- `DriftSetup.exe --test DIR` runs a sandbox install + repair in `DIR` (no system changes). Set `DRIFT_TEST_ZIP` to use a local ZIP.
- `DriftAutoPatch.exe --once` runs one check and exits.
- `DriftAutoPatch.exe --uninstall [--keep]` removes the task, Run key, shortcuts and uninstall entry. `--keep` keeps the Drift files.
- `DriftAutoPatch.exe --panel` opens the panel in the default browser.

## Files

| File | What it does |
| --- | --- |
| `drift_core.py` | Release check (`driftext.json` + `active-release`, offline fallback to 1.3.68 + official GitLab ZIP), download with progress and retry, safe extract with allowlist, sha256 check, install with backup/rollback, verify, launch, Defender check. |
| `drift_autopatch.py` | Hidden watcher: keeps Drift installed/updated, self-update, Crack Agent, repair, diagnose, uninstall, heartbeat (`Config\drift-watch.json`), log (`AutoPatch\autopatch.log`), local panel server on `127.0.0.1:18446`. |
| `installer/DriftSetup.py` | Installer GUI + CLI (`--silent`, `--repair`, `--dir`, `--test`). |
| `crack_ui.js` | Standalone panel: floating **Drift Crack** button + status rows + buttons. |
| `tests.py` | Sandbox tests (temp folders, offline). Prints `DRIFT REPO OK`. |
| `build.py` | Builds both exes with PyInstaller. |
| `version.json` | Self-update manifest (version + sha256 + size + URL of every release file). |
| `hashes.json` | Official Drift hashes (Drift.exe, Drift.zip, release JSON, driftext.json) and mirror hashes. |
| `driftext.json` | Mirror copy of the official version check file. |
| `notes_v0.1.0.md` | Release notes. |

## Folders (after install)

| Folder | What is inside |
| --- | --- |
| `%LOCALAPPDATA%\DriftExternal\Drift\` | Drift.exe, Drift.release.json, imgui.ini, fonts\ |
| `%LOCALAPPDATA%\DriftExternal\AutoPatch\` | DriftAutoPatch.exe, drift_autopatch.py, drift_core.py, crack_ui.js, `autopatch.log`, `autopatch_state.json`, `crack_version.json`, `agent_memory.json`, `drift-autopatch-task.xml` |
| `%LOCALAPPDATA%\DriftExternal\Config\` | `drift-settings.json`, `drift-watch.json` (heartbeat), `drift-agent.json`, `drift-repair.json`, `drift-diagnose.json`, `drift-install.json`, `drift-api-token.txt` |
| `%LOCALAPPDATA%\DriftExternal\Cache\` | Downloaded official ZIP (checked by sha256, reused when valid) |

## How it works

- **Official release**: `GET https://kfcclient.com/api/endpoint/driftext.json` gives the version and status. `GET https://key.kfcclient.com/api/v1/auth/active-release` gives `release_id`, `version`, `channel`, `file_sha256` (sha256 of Drift.exe) and `download_url`. If both fail, the code uses the pinned 1.3.68 values and `https://gitlab.com/rackjhon81/drift/-/raw/main/archives/Drift.zip?inline=false`.
- **Safe extract**: only `Drift.exe`, `Drift.release.json`, `imgui.ini` and `fonts/*` are allowed. Path traversal (`..`), absolute paths, backslashes, drive letters, symlinks, duplicate entries, reserved Windows names, unexpected folders or files and oversized entries are rejected. Your installed `imgui.ini` is kept.
- **Install**: files go to a staging folder, `Drift.exe` is checked against `file_sha256` (or an accepted hash), then copied with backup. If anything fails, the old files come back. `Drift.exe` is never patched: its watchdog and hash-pinned updater stay happy.
- **Why not patch Drift.exe**: the payload has a watchdog, a VM and a hash check in the official updater. It also has no real license gate or ad code; ads and the key field live only in the old bootstrapper.
- **Panel security**: the panel server listens on `127.0.0.1:18446` only. Every request needs the random token from `Config\drift-api-token.txt` (header, query or HttpOnly cookie). `POST /action` also needs `X-Requested-With: DriftCrack` and a same-origin `Origin` header when the browser sends one. Unknown actions are rejected.
- **Self-update**: `version.json` lists the files with sha256. The watcher downloads each file to a temp name, checks the sha256, swaps it in (keeping `.old` for rollback) and saves the new version only when every file matches. A partial update stays in `pending_update` and retries after 2 minutes (max 2 retries), then waits for the hourly check again.

## Build

Needs Python 3.14 with PyInstaller.

```bat
python build.py
```

It builds `dist\DriftAutoPatch.exe` and `dist\DriftSetup.exe` and copies the sources, `version.json` and `notes_v0.1.0.md` to `dist\`.

Run the tests:

```bat
python tests.py
```

## Disclaimer

This project is not affiliated with Drift or Roblox. It only installs and updates the official Drift files. Use it at your own risk; using cheats can get your Roblox account banned.
