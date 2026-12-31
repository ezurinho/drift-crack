Drift Crack v0.1.6

Real offsets for the current Roblox build. No ads, no license key, no Defender popup. Drift.exe is never modified on disk.

v0.1.5 answered the lease and the offsets reply, but every offset value was 0. v0.1.6 fills the offsets list with real values for the Roblox build `version-dad5a61e875c45b3` (client 0.751.0.7511608).

- New: `REAL_OFFSETS` and `OFFSETS_BUILD` in `drift_keygate.py`. The 317 names now carry values from the insomniacDumper 2.2.4 dump of Roblox `version-dad5a61e875c45b3` (same dumper layout Drift expects: `ChildrenEnd` = 0x8, `VisualEngineToDataModel1/2` = 0xaf0 / 0x1f8, and so on). 250 of 317 names are mapped; 244 have a non-zero value.
- `default_offsets_plaintext(values=None)` now uses `REAL_OFFSETS` as the base. A value passed in `values` still wins (tests and custom replies keep working).
- Mapped examples: `VisualEnginePointer` 0x8e898f8, `FakeDataModelPointer` 0x940f410, `TaskSchedulerPointer` 0x939fa88, `viewmatrix` 0x1b0, `Dimensions` 0xb10, `CameraPos` 0xe4, `FOV` 0x128, `ViewportSize` 0x2c4, `Health` 0x184, `Team` 0x310, `UserId` 0xb8, `LocalPlayer` 0x118, `Position` 0xd4, `CFrame` 0xb0, `Primitive` 0x178, `Children` 0x70, `ChildrenEnd` 0x8.
- Not mapped yet (value 0): some vtable RVAs (`VtRva_*` for classes not in the dump), `ScriptContextVm_*`, `NextGenReplicatorEnabled*`, `FFlagList/FFlagToFlag/FFlagToValue`, `VisualEngineToDataModel*` are mapped, `DataSenderMaxBandwidthBps`, `Ping`, `MouseSensitivity`, frame/inset helpers and a few others.
- Tests: `test_keygate_offsets` now checks the real values (`Health` 0x184, `ViewportSize` 0x2c4, more than 200 non-zero) and that `REAL_OFFSETS` covers `OFFSETS_NAMES`.
- Live probe on the real `Drift.exe` 1.3.68 (hidden desktop): with the real offsets reply, Drift passed the lease and offsets checks and reached `[INIT] starting watchdog` with no error lines.
- Version: 0.1.6.

Files:
- DriftSetup.exe (installer: Install + Repair, writes the placeholder key)
- DriftAutoPatch.exe (hidden watcher + Crack Agent + panel server + key-gate loader helpers)
- drift_core.py, drift_keygate.py, drift_autopatch.py, crack_ui.js (sources)
- KEYGATE.md (key-gate design, blob table, lease and offsets replies, offsets values, server API and test notes)
- Drift-1.3.68.zip + driftext.json (mirror of the official files, same sha256)
- version.json (self-update manifest)
