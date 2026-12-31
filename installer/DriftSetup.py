#!/usr/bin/env python3
"""Drift Setup: clean installer for Drift External (no ads, no key).

Installs Drift to %LOCALAPPDATA%\\DriftExternal\\Drift from the official ZIP,
checks the sha256, creates the "Drift" shortcut, registers the hidden
DriftAutoPatch watcher (task + Run key fallback) and writes uninstall info.

GUI: double-click DriftSetup.exe.
CLI: DriftSetup.exe --silent [--dir PATH] [--json]
     DriftSetup.exe --repair [--dir PATH] [--json]
     DriftSetup.exe --test DIR
"""
import datetime
import json
import os
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
import drift_core as dc  # noqa: E402

APP_TITLE = "Drift Setup"
CRACK_VERSION = dc.CRACK_VERSION
DEFAULT_BASE = dc.DEFAULT_BASE_DIR
NO_WINDOW = 0x08000000
TASK_NAME = "DriftAutoPatch"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\DriftCrack"
AUTOPATCH_FILES = ("drift_autopatch.py", "drift_core.py", "drift_keygate.py", "crack_ui.js", "DriftAutoPatch.exe")


def resource_path(name):
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return os.path.join(HERE, name)


def find_resource(name):
    cands = [
        resource_path(name),
        os.path.join(HERE, name),
        os.path.join(ROOT, name),
        os.path.join(ROOT, "dist", name),
        os.path.join(ROOT, "AutoPatch", name),
        os.path.join(os.path.dirname(sys.executable), name),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def find_pythonw():
    cands = [
        r"C:\Program Files\Python314\pythonw.exe",
        os.path.join(os.path.dirname(sys.executable), "pythonw.exe"),
    ]
    for name in ("pythonw", "python"):
        w = shutil.which(name)
        if w:
            cands.append(os.path.join(os.path.dirname(w), "pythonw.exe"))
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def _proc_running(name):
    try:
        r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq " + name, "/NH"], capture_output=True, text=True, creationflags=NO_WINDOW, timeout=30)
        return name.lower() in (r.stdout or "").lower()
    except Exception:
        return False


def _xml_escape(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _task_xml(task_name, command, arguments, user):
    now = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        '  <RegistrationInfo>\n'
        '    <Date>%s</Date>\n'
        '    <Author>%s</Author>\n'
        '    <URI>\\%s</URI>\n'
        '  </RegistrationInfo>\n'
        '  <Principals>\n'
        '    <Principal id="Author">\n'
        '      <UserId>%s</UserId>\n'
        '      <LogonType>InteractiveToken</LogonType>\n'
        '    </Principal>\n'
        '  </Principals>\n'
        '  <Settings>\n'
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n'
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n'
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n'
        '    <IdleSettings>\n'
        '      <Duration>PT10M</Duration>\n'
        '      <WaitTimeout>PT1H</WaitTimeout>\n'
        '      <StopOnIdleEnd>false</StopOnIdleEnd>\n'
        '      <RestartOnIdle>false</RestartOnIdle>\n'
        '    </IdleSettings>\n'
        '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n'
        '  </Settings>\n'
        '  <Triggers>\n'
        '    <TimeTrigger>\n'
        '      <StartBoundary>%s</StartBoundary>\n'
        '      <Repetition>\n'
        '        <Interval>PT2M</Interval>\n'
        '        <StopAtDurationEnd>false</StopAtDurationEnd>\n'
        '      </Repetition>\n'
        '    </TimeTrigger>\n'
        '    <LogonTrigger>\n'
        '      <Enabled>true</Enabled>\n'
        '    </LogonTrigger>\n'
        '  </Triggers>\n'
        '  <Actions Context="Author">\n'
        '    <Exec>\n'
        '      <Command>%s</Command>\n'
        '      <Arguments>%s</Arguments>\n'
        '    </Exec>\n'
        '  </Actions>\n'
        '</Task>\n'
    ) % (now, user, task_name, user, now, _xml_escape(command), _xml_escape(arguments))


def _schtasks(args):
    try:
        return subprocess.run(["schtasks"] + list(args), capture_output=True, creationflags=NO_WINDOW, timeout=60)
    except Exception:
        return None


def _task_fallback_args(command, arguments):
    return ["/Create", "/TN", TASK_NAME, "/TR", '"%s" %s' % (command, arguments),
            "/SC", "MINUTE", "/MO", "2", "/RL", "LIMITED", "/F"]


def _winreg_mod():
    import winreg
    return winreg


def run_key_set(value):
    try:
        wr = _winreg_mod()
        with wr.CreateKeyEx(wr.HKEY_CURRENT_USER, RUN_KEY, 0, wr.KEY_SET_VALUE) as k:
            wr.SetValueEx(k, TASK_NAME, 0, wr.REG_SZ, value)
        return True
    except Exception:
        return False


def uninstall_reg_set(base, install_dir):
    try:
        wr = _winreg_mod()
        frozen = os.path.join(base, "AutoPatch", "DriftAutoPatch.exe")
        if os.path.isfile(frozen):
            uninst = '"%s" --base "%s" --uninstall' % (frozen, base)
        else:
            uninst = '"%s" "%s" --base "%s" --uninstall' % (sys.executable, os.path.join(base, "AutoPatch", "drift_autopatch.py"), base)
        with wr.CreateKeyEx(wr.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, wr.KEY_SET_VALUE) as k:
            wr.SetValueEx(k, "DisplayName", 0, wr.REG_SZ, "Drift Crack")
            wr.SetValueEx(k, "DisplayVersion", 0, wr.REG_SZ, CRACK_VERSION)
            wr.SetValueEx(k, "Publisher", 0, wr.REG_SZ, "ezurinho")
            wr.SetValueEx(k, "InstallLocation", 0, wr.REG_SZ, base)
            wr.SetValueEx(k, "DisplayIcon", 0, wr.REG_SZ, os.path.join(install_dir, "Drift.exe"))
            wr.SetValueEx(k, "UninstallString", 0, wr.REG_SZ, uninst)
            wr.SetValueEx(k, "NoModify", 0, wr.REG_DWORD, 1)
            wr.SetValueEx(k, "NoRepair", 0, wr.REG_DWORD, 1)
        return True
    except Exception:
        return False


def shortcut_paths():
    desk = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop", "Drift.lnk")
    start = os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Drift.lnk")
    return desk, start


def make_shortcut(lnk_path, target, workdir, icon, desc="Open Drift"):
    ps = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%s');"
        "$s.TargetPath='%s';$s.WorkingDirectory='%s';$s.IconLocation='%s,0';$s.Description='%s';$s.Save()"
        % (lnk_path.replace("'", "''"), target.replace("'", "''"), workdir.replace("'", "''"),
           icon.replace("'", "''"), desc.replace("'", "''"))
    )
    try:
        subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                       capture_output=True, creationflags=NO_WINDOW, timeout=30)
        return os.path.isfile(lnk_path)
    except Exception:
        return False


def create_shortcuts(install_dir, log=print):
    exe = os.path.join(install_dir, "Drift.exe")
    out = {}
    for key, path in zip(("desktop", "start"), shortcut_paths()):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
        except Exception:
            pass
        out[key] = bool(make_shortcut(path, exe, install_dir, exe))
    ok = bool(out.get("desktop") and out.get("start"))
    log("Shortcuts: %s" % ("Desktop and Start Menu ready" if ok else "desktop=%s start=%s" % (out.get("desktop"), out.get("start"))))
    return out


def _heartbeat_age(base):
    try:
        with open(os.path.join(base, "Config", "drift-watch.json"), "r", encoding="utf-8") as f:
            j = json.load(f)
        return time.time() - float(j.get("ts") or 0)
    except Exception:
        return None


def _wait_heartbeat(base, timeout=12):
    end = time.time() + timeout
    while time.time() < end:
        age = _heartbeat_age(base)
        if age is not None and age < 20:
            return True
        time.sleep(0.5)
    return False


def copy_autopatch_files(base, log=print):
    ap_dir = os.path.join(base, "AutoPatch")
    os.makedirs(ap_dir, exist_ok=True)
    copied = []
    missing = []
    for name in AUTOPATCH_FILES:
        src = find_resource(name)
        if not src:
            missing.append(name)
            continue
        dst = os.path.join(ap_dir, name)
        try:
            if os.path.abspath(src) != os.path.abspath(dst):
                shutil.copyfile(src, dst)
            copied.append(name)
        except Exception as e:
            missing.append(name)
            log("AutoPatch copy %s failed: %s" % (name, e))
    return ap_dir, copied, missing


def setup_autopatch(base, install_dir, log=print, system=True, start=True):
    base = os.path.abspath(base)
    ap_dir, copied, missing = copy_autopatch_files(base, log)
    log("AutoPatch files: %s" % (", ".join(copied) if copied else "none"))
    if missing:
        log("AutoPatch warning: missing %s" % ", ".join(missing))
    frozen = os.path.join(ap_dir, "DriftAutoPatch.exe")
    exe_path = os.path.join(install_dir, "Drift.exe")
    if os.path.isfile(frozen):
        arguments = '--base "%s" --exe "%s"' % (base, exe_path)
        command = frozen
        run_value = '"%s" %s' % (frozen, arguments)
        start_cmd = [frozen, "--base", base, "--exe", exe_path]
    else:
        pythonw = find_pythonw()
        script = os.path.join(ap_dir, "drift_autopatch.py")
        if not pythonw or not os.path.isfile(script):
            log("Auto-update warning: DriftAutoPatch.exe and pythonw are missing")
            return {"ok": False, "system": system, "error": "watcher files missing", "files": copied, "missing": missing}
        vbs = os.path.join(ap_dir, "drift-autopatch.vbs")
        with open(vbs, "w", encoding="utf-8") as f:
            f.write('Set sh = CreateObject("WScript.Shell")\r\n')
            f.write('sh.Run """%s"" ""%s"" "--base" "%s" "--exe" "%s"", 0, False\r\n' % (pythonw, script, base, exe_path))
        command, arguments = "wscript.exe", '//nologo "%s"' % vbs
        run_value = 'wscript.exe //nologo "%s"' % vbs
        start_cmd = ["wscript.exe", "//nologo", vbs]
    if not system:
        log("Auto-update: task registration skipped (test mode)")
        return {"ok": True, "system": False, "ap_dir": ap_dir, "files": copied, "missing": missing, "how": "skipped", "started": False}
    user = "%s\\%s" % (os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", ""))
    xml_path = os.path.join(ap_dir, "drift-autopatch-task.xml")
    xml_args = ["/Create", "/TN", TASK_NAME, "/XML", xml_path, "/F"]
    registered = False
    try:
        with open(xml_path, "w", encoding="utf-16") as f:
            f.write(_task_xml(TASK_NAME, command, arguments, user))
        for attempt in range(2):
            r = _schtasks(xml_args)
            if r is not None and getattr(r, "returncode", 1) == 0:
                registered = True
                break
            log("Auto-update: task XML register failed (attempt %d)" % (attempt + 1))
    except Exception as e:
        log("Auto-update: task register error: %s" % e)
    if not registered:
        r = _schtasks(_task_fallback_args(command, arguments))
        registered = bool(r is not None and getattr(r, "returncode", 1) == 0)
        if not registered:
            log("Auto-update: task fallback register failed")
    how = "task" if registered else "none"
    if registered:
        run_key_set(run_value)
    if not registered:
        log("Auto-update: task register failed, using the Run key")
        if run_key_set(run_value):
            how = "run_key"
    if how == "task":
        log("Auto-update: task %s registered (every 2 min)" % TASK_NAME)
    elif how == "run_key":
        log("Auto-update: Run key %s set (starts at logon)" % TASK_NAME)
    else:
        log("Auto-update warning: could not register the task or the Run key")
    started = False
    if start:
        try:
            subprocess.Popen(start_cmd, creationflags=NO_WINDOW, close_fds=True)
            started = _wait_heartbeat(base, 12)
            log("Auto-update: watcher %s" % ("started (heartbeat ok)" if started else "started (heartbeat pending)"))
        except Exception as e:
            log("Auto-update warning: watcher start failed: %s" % e)
    return {"ok": how != "none", "system": True, "ap_dir": ap_dir, "files": copied, "missing": missing, "how": how, "started": started}


def _zip_dest(base, release):
    ver = str(release.get("version") or "release")
    for ch in '/\\:*?"<>| ':
        ver = ver.replace(ch, "_")
    return os.path.join(base, "Cache", "Drift-%s.zip" % ver)


def get_zip(base, release, log=print, zip_path=None):
    if zip_path:
        if not os.path.isfile(zip_path):
            raise FileNotFoundError(zip_path)
        want = str(release.get("zip_sha256") or "").lower()
        if want and dc.sha256_file(zip_path) != want:
            raise ValueError("zip sha256 mismatch")
        return zip_path
    dest = _zip_dest(base, release)
    want = str(release.get("zip_sha256") or "").lower()
    if os.path.isfile(dest) and (not want or dc.sha256_file(dest) == want):
        log("Using cached ZIP: %s" % dest)
        return dest
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    urls = [release.get("zip_url") or dc.OFFICIAL_ZIP_URL]
    if want == dc.EXPECTED_ZIP_SHA256 and urls[0] != dc.MIRROR_ZIP_URL:
        urls.append(dc.MIRROR_ZIP_URL)
    last = None
    for url in urls:
        state = {"pct": -10}

        def progress(done, total):
            if total > 0:
                pct = int(done * 100 / total)
                if pct >= state["pct"] + 10:
                    state["pct"] = pct
                    log("Downloading Drift %s... %d%%" % (release.get("version") or "", pct))

        try:
            log("Downloading: %s" % url)
            res = dc.download_zip(dest, url, sha256=want or None, progress=progress)
            log("Download ok (%d bytes, sha256 %s...)" % (res["size"], res["sha256"][:16]))
            return dest
        except Exception as e:
            last = e
            log("Download failed: %s" % str(e)[:140])
    raise RuntimeError("download failed: %s" % last)


def install(base=None, log=print, system=True, zip_path=None, release=None, shortcuts=True, autopatch=True, start=True, defender=True):
    base = os.path.abspath(base or DEFAULT_BASE)
    install_dir = os.path.join(base, "Drift")
    log("Install folder: %s" % install_dir)
    os.makedirs(base, exist_ok=True)
    os.makedirs(install_dir, exist_ok=True)
    if system and _proc_running("Drift.exe"):
        log("Drift is open. Close Drift and try again.")
        return {"ok": False, "error": "drift_running", "base": base, "dir": install_dir}
    explicit = isinstance(release, dict)
    if release is None:
        try:
            release = dc.latest_release()
        except Exception as e:
            log("Release check failed: %s" % e)
            release = {"version": dc.DRIFT_VERSION, "release_id": dc.RELEASE_ID, "file_sha256": dc.EXPECTED_EXE_SHA256,
                       "zip_url": dc.OFFICIAL_ZIP_URL, "zip_sha256": dc.EXPECTED_ZIP_SHA256, "source": "fallback"}
    acc = dc.accepted_hashes(release)
    if explicit and release.get("file_sha256") and release.get("version"):
        acc[str(release["file_sha256"]).lower()] = str(release["version"])
    log("Release: Drift %s (%s)" % (release.get("version") or "?", release.get("source") or "?"))
    try:
        zpath = get_zip(base, release, log=log, zip_path=zip_path)
        log("Extracting Drift files...")
        res = dc.apply_release(zpath, install_dir, expected_exe_sha=release.get("file_sha256") or None, accepted=acc)
    except Exception as e:
        log("Install failed: %s" % str(e)[:160])
        return {"ok": False, "error": str(e)[:160], "base": base, "dir": install_dir}
    v = dc.verify_drift(install_dir, accepted=acc)
    got = v.get("sha256") or res.get("sha256") or ""
    ok = bool(v.get("ok"))
    log("Installed Drift.exe sha256: %s" % got)
    log("Verification: %s" % (("OK - Drift %s installed (clean loader, no ads, no key)" % (v.get("version") or release.get("version") or "?")) if ok else "FAILED - sha mismatch"))
    if not ok:
        return {"ok": False, "error": v.get("reason") or "verify failed", "base": base, "dir": install_dir, "sha256": got}
    dc.ensure_key_placeholder(base, log=log)
    info = {
        "crack_version": CRACK_VERSION,
        "version": v.get("version") or release.get("version") or "",
        "release_id": release.get("release_id") or "",
        "sha256": got,
        "install_dir": install_dir,
        "source": release.get("source") or "",
        "ts": time.time(),
    }
    dc.write_json_atomic(os.path.join(base, "Config", "drift-install.json"), info)
    _clear_uninstall_flag(base)
    sc = None
    if shortcuts:
        if system:
            sc = create_shortcuts(install_dir, log=log)
        else:
            log("Shortcuts skipped (test mode)")
            sc = {"desktop": False, "start": False}
    uninst = False
    if system:
        uninst = uninstall_reg_set(base, install_dir)
        log("Uninstall info: %s" % ("written" if uninst else "failed"))
    ap = None
    if autopatch:
        ap = setup_autopatch(base, install_dir, log=log, system=system, start=start)
    if system and defender:
        dres = dc.ensure_defender_exclusion(base, log=log)
        if dres.get("ok"):
            if dres.get("added"):
                log("Defender exclusion added for %s" % base)
            elif dres.get("skipped") == "defender_off":
                log("Defender is off; no exclusion needed")
            elif dres.get("skipped") == "already_excluded":
                log("Defender already excludes %s" % base)
        else:
            log("Defender exclusion skipped: %s" % (dres.get("error") or "not available"))
    return {"ok": True, "base": base, "dir": install_dir, "sha256": got, "version": v.get("version") or release.get("version") or "",
            "release": {"version": release.get("version"), "source": release.get("source"), "release_id": release.get("release_id")},
            "shortcuts": sc, "autopatch": ap, "uninstall_info": uninst, "zip": zpath}


def repair(base=None, log=print, system=True, zip_path=None, release=None):
    log("--- Repairing Drift ---")
    return install(base=base, log=log, system=system, zip_path=zip_path, release=release,
                   shortcuts=True, autopatch=True, start=True, defender=True)


def _clear_uninstall_flag(base):
    p = os.path.join(base, "Config", "drift-settings.json")
    data = dc.read_json(p)
    if isinstance(data, dict) and data.get("crack.uninstall_requested"):
        data["crack.uninstall_requested"] = 0
        try:
            dc.write_json_atomic(p, data)
        except Exception:
            pass


def _safe_test_dir(path):
    base = os.path.abspath(path)
    user_home = os.environ.get("USERPROFILE", "x")
    local_app = os.environ.get("LOCALAPPDATA", "x")
    bad = [os.path.abspath(os.sep), os.path.abspath(user_home), os.path.abspath(local_app),
           os.path.abspath(DEFAULT_BASE), os.path.abspath(os.path.join(DEFAULT_BASE, "Drift")),
           os.path.abspath(os.path.dirname(user_home)), os.path.abspath(os.environ.get("APPDATA", "x"))]
    if len(base) < 8 or base.lower() in [b.lower() for b in bad] or not os.path.dirname(base):
        raise SystemExit("refusing to use this folder for --test: " + base)
    if os.path.isdir(base):
        entries = os.listdir(base)
        if entries:
            marker = os.path.isfile(os.path.join(base, "_test", "result.json")) or os.path.isfile(os.path.join(base, ".drift-test"))
            if not marker:
                raise SystemExit("refusing to wipe a non-empty folder for --test: " + base)
    return base


def run_test(dir_path):
    base = _safe_test_dir(dir_path)
    if os.path.isdir(base):
        shutil.rmtree(base, ignore_errors=True)
        if os.path.isdir(base) and os.listdir(base):
            raise SystemExit("could not clean the test folder: " + base)
    os.makedirs(base, exist_ok=True)
    with open(os.path.join(base, ".drift-test"), "w", encoding="utf-8") as f:
        f.write(str(time.time()))
    lines = []

    def log(msg):
        lines.append(str(msg))

    zip_path = os.environ.get("DRIFT_TEST_ZIP", "")
    if zip_path:
        release = {
            "version": os.environ.get("DRIFT_TEST_VERSION", dc.DRIFT_VERSION),
            "release_id": dc.RELEASE_ID,
            "file_sha256": os.environ.get("DRIFT_TEST_EXE_SHA", dc.EXPECTED_EXE_SHA256),
            "zip_sha256": os.environ.get("DRIFT_TEST_ZIP_SHA", ""),
            "zip_url": "file:///" + os.path.abspath(zip_path).replace("\\", "/"),
            "source": "test",
        }
    else:
        release = dc.latest_release()
    res = install(base=base, log=log, system=False, zip_path=zip_path or None, release=release)
    rep = repair(base=base, log=log, system=False, zip_path=zip_path or None, release=release) if res.get("ok") else {"ok": False, "skipped": True}
    out = {"ts": time.time(), "ok": bool(res.get("ok") and rep.get("ok")), "install": res, "repair": rep, "log": lines}
    dc.write_json_atomic(os.path.join(base, "_test", "result.json"), out)
    print(json.dumps({"ok": out["ok"], "dir": res.get("dir"), "version": res.get("version"), "sha256": res.get("sha256"), "repair_ok": rep.get("ok")}))
    return 0 if out["ok"] else 1


def run_cli(argv):
    mode = "install"
    base = None
    as_json = False
    test_dir = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--dir" and i + 1 < len(argv):
            base = argv[i + 1]
            i += 2
            continue
        if a == "--test" and i + 1 < len(argv):
            test_dir = argv[i + 1]
            i += 2
            continue
        if a == "--silent":
            mode = "install"
        elif a == "--repair":
            mode = "repair"
        elif a == "--json":
            as_json = True
        i += 1
    if test_dir:
        return run_test(test_dir)
    base = os.path.abspath(base or DEFAULT_BASE)
    lines = []

    def log(msg):
        lines.append(str(msg))

    try:
        if mode == "repair":
            res = repair(base=base, log=log, system=True)
        else:
            res = install(base=base, log=log, system=True)
    except Exception as e:
        res = {"ok": False, "error": str(e)[:200]}
        log("ERROR: %s" % e)
    res = dict(res)
    res["log"] = lines
    try:
        dc.write_json_atomic(os.path.join(base, "Config", "setup-last.json"), {"ts": time.time(), "mode": mode, "result": res})
    except Exception:
        pass
    if as_json:
        print(json.dumps(res, indent=2))
    else:
        for line in lines:
            print(line)
    return 0 if res.get("ok") else 1


def run_gui():
    import tkinter as tk
    from tkinter import filedialog

    BG = "#0d0d0d"
    CARD = "#141414"
    FG = "#f5f5f7"
    MUTED = "#a3a3aa"
    FAINT = "#5b5b62"
    BORDER = "#2a2a2f"
    ACCENT = "#f5f5f7"
    ACCENT_FG = "#0d0d0d"
    OK = "#6ee7a0"
    BAD = "#e86464"

    root = tk.Tk()
    root.title(APP_TITLE)
    root.configure(bg=BG)
    root.geometry("600x500")
    root.minsize(560, 460)

    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=22, pady=(20, 10))
    titles = tk.Frame(header, bg=BG)
    titles.pack(side="left", fill="x")
    tk.Label(titles, text="Drift", font=("Segoe UI", 20, "bold"), bg=BG, fg=FG).pack(anchor="w")
    tk.Label(titles, text="Welcome to Drift", font=("Segoe UI", 10), bg=BG, fg=MUTED).pack(anchor="w")
    tk.Label(titles, text="Setup 0.1.6 \u00b7 clean loader, no ads, no key", font=("Segoe UI", 8), bg=BG, fg=FAINT).pack(anchor="w")

    card = tk.Frame(root, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
    card.pack(fill="x", padx=22, pady=6)
    tk.Label(card, text="Install folder", font=("Segoe UI", 9), bg=CARD, fg=MUTED).pack(anchor="w", padx=14, pady=(12, 3))
    row = tk.Frame(card, bg=CARD)
    row.pack(fill="x", padx=14, pady=(0, 10))
    dir_var = tk.StringVar(value=DEFAULT_BASE)
    entry = tk.Entry(row, textvariable=dir_var, font=("Segoe UI", 9), bg="#1e1e1e", fg=FG, insertbackground=FG,
                     relief="flat", highlightbackground=BORDER, highlightcolor=MUTED, highlightthickness=1)
    entry.pack(side="left", fill="x", expand=True, ipady=5)

    def browse():
        d = filedialog.askdirectory(title="Choose install folder", initialdir=os.path.dirname(dir_var.get()) or DEFAULT_BASE)
        if d:
            dir_var.set(d)

    tk.Button(row, text="Browse...", font=("Segoe UI", 9), bg="#2a2a2f", fg=FG, activebackground="#3a3a40",
              activeforeground=FG, relief="flat", padx=12, pady=5, command=browse, cursor="hand2").pack(side="left", padx=(8, 0))
    tk.Label(card, text="Drift goes in the Drift folder inside this folder. Auto-update and Config live next to it.",
             font=("Segoe UI", 8), bg=CARD, fg=FAINT).pack(anchor="w", padx=14, pady=(0, 10))

    btns = tk.Frame(root, bg=BG)
    btns.pack(fill="x", padx=22, pady=(4, 8))
    install_btn = tk.Button(btns, text="Install Drift", font=("Segoe UI", 10, "bold"), bg=ACCENT, fg=ACCENT_FG,
                            activebackground="#ffffff", activeforeground=ACCENT_FG, relief="flat", padx=18, pady=9, cursor="hand2")
    install_btn.pack(side="left")
    repair_btn = tk.Button(btns, text="Repair", font=("Segoe UI", 10), bg="#2a2a2f", fg=FG,
                           activebackground="#3a3a40", activeforeground=FG, relief="flat", padx=16, pady=9, cursor="hand2")
    repair_btn.pack(side="left", padx=(8, 0))
    status_lbl = tk.Label(btns, text="", font=("Segoe UI", 10, "bold"), bg=BG, fg=MUTED)
    status_lbl.pack(side="left", padx=(12, 0))

    log_box = tk.Text(root, height=9, font=("Consolas", 9), bg=CARD, fg="#d0d0d5", relief="flat",
                      highlightbackground=BORDER, highlightthickness=1, wrap="word", insertbackground=FG)
    log_box.pack(fill="both", expand=True, padx=22, pady=(0, 16))
    log_box.configure(state="disabled")

    def log(msg):
        log_box.configure(state="normal")
        log_box.insert("end", str(msg) + "\n")
        log_box.see("end")
        log_box.configure(state="disabled")

    def start_work(kind):
        install_btn.configure(state="disabled")
        repair_btn.configure(state="disabled")
        status_lbl.configure(text="Installing..." if kind == "install" else "Repairing...", fg=MUTED)
        target = dir_var.get().strip() or DEFAULT_BASE
        log("--- %s ---" % ("Installing" if kind == "install" else "Repairing"))

        def work():
            try:
                if kind == "install":
                    res = install(target, log=log, system=True)
                else:
                    res = repair(target, log=log, system=True)
            except Exception as e:
                res = {"ok": False, "error": str(e)}
                log("ERROR: %s" % e)
            root.after(0, lambda: done(res))

        threading.Thread(target=work, daemon=True).start()

    def done(res):
        install_btn.configure(state="normal")
        repair_btn.configure(state="normal")
        if res.get("ok"):
            status_lbl.configure(text="Installed - clean loader + auto-update" if "version" in res else "Done", fg=OK)
        else:
            status_lbl.configure(text="Failed", fg=BAD)

    install_btn.configure(command=lambda: start_work("install"))
    repair_btn.configure(command=lambda: start_work("repair"))
    log("Ready when you are.")
    root.mainloop()


def main():
    args = sys.argv[1:]
    cli_flags = ("--silent", "--repair", "--dir", "--test", "--json")
    if any(a in cli_flags for a in args):
        return run_cli(args)
    run_gui()
    return 0


if __name__ == "__main__":
    sys.exit(main())
