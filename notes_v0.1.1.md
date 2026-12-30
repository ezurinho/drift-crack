Drift Crack v0.1.1

Small fix release for Drift External (Roblox). No ads, no license key, no Defender popup. Drift.exe is never modified.

- New: key-gate bypass code in the loader (`drift_keygate.py`). It builds our RSA-2048 `keyA`/`ctxA`/`keyB`/`ctxB` blobs, patches the 4 `.rdata` blobs in memory (`VirtualProtectEx` + `WriteProcessMemory`; no disk edit, no `.text` or VM bytecode change) and serves dynamic proof replies for `/api/v1/keys/validate`, `/api/v1/keys/redeem`, `/api/v1/keys/activate` and the active-release manifest (real manifest unchanged or re-signed with our key). `drift_autopatch.py` adds `keygate_prepare()`, `keygate_patch()` and `keygate_start_server()`. Offline unit tests cover the replies and the patch helper; no Drift.exe launch.
- Fix: Crack Agent skips _MEI temp folders that a running app is using. The old check opened files with DELETE access and got OK for mapped DLLs, so it tried to delete in-use folders, failed, and asked for a manual fix. Now it checks a rename round-trip plus a write-access probe (errors 32/33), skips in-use folders and only removes real leftovers.
- Fix: the watcher task check parses the real schtasks "Task To Run" value (for example C:\...\DriftAutoPatch.exe" --exe "C:\...\Drift.exe""). Before, the parser returned "" and the agent thought the task was missing.
- Fix: a transient schtasks failure or timeout is retried once. If schtasks still does not answer, the task state is unknown and the agent does not re-register the task. Only a real "task not found" answer counts as missing.
- Fix: registering the task tries the XML /Create first (with one retry) and keeps the 2-minute repeat in the fallback (schtasks /SC MINUTE /MO 2). A task with no repetition (Repeat: Every = N/A, At logon time) is now treated as broken and registered again via XML.
- Version: 0.1.1.

Files:
- DriftSetup.exe (installer: Install + Repair)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
