#!/usr/bin/env python3
"""Drift autopatch: hidden watcher for Drift External.

Keeps Drift.exe installed and updated from the official release, self-updates
the crack from GitHub, runs a small Crack Agent, serves the Crack panel on
127.0.0.1:18446 and handles panel requests (repair, diagnose, uninstall).
"""
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CRACK_VERSION = "0.1.7"
APP_NAME = "Drift Crack"
POLL_SECONDS = 10
RELEASE_EVERY = 600
AGENT_EVERY = 30
AGENT_TASK = "DriftAutoPatch"
AGENT_CHECKS = 20
MEI_MIN_AGE = 3600
UPDATE_MANIFEST = os.environ.get("DRIFT_UPDATE_URL", "https://raw.githubusercontent.com/ezurinho/drift-crack/main/version.json")
UPDATE_EVERY = 3600
UPDATE_RETRY = 120
UPDATE_RETRIES_MAX = 2
UPDATE_FILES = ("drift_core.py", "drift_keygate.py", "drift_autopatch.py", "DriftAutoPatch.exe", "crack_ui.js")
PANEL_PORT = int(os.environ.get("DRIFT_PANEL_PORT", "18446") or 18446)
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\DriftCrack"
NO_WINDOW = 0x08000000
SYSTEM_DISABLED = False
_UNINSTALLING = False


def _base_from_env():
    env = os.environ.get("DRIFT_BASE_DIR")
    if env:
        return os.path.abspath(env)
    return os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "DriftExternal")


def set_base_dir(base):
    global BASE_DIR, INSTALL_DIR, CONFIG_DIR, WORK, CACHE_DIR, LOG, STATE, VERSION_FILE
    global AGENT_MEMORY_FILE, SETTINGS_FILE, WATCH_FILE, AGENT_FILE, REPAIR_FILE, DIAGNOSE_FILE
    global INSTALL_INFO, TOKEN_FILE
    global KEYGATE_DIR, KEYGATE_MANIFEST, KEYGATE_BLOBS, KEYGATE_CERT, KEYGATE_CERT_KEY, KEYGATE_LOG
    BASE_DIR = os.path.abspath(base)
    INSTALL_DIR = os.path.join(BASE_DIR, "Drift")
    CONFIG_DIR = os.path.join(BASE_DIR, "Config")
    WORK = os.path.join(BASE_DIR, "AutoPatch")
    CACHE_DIR = os.path.join(BASE_DIR, "Cache")
    LOG = os.path.join(WORK, "autopatch.log")
    STATE = os.path.join(WORK, "autopatch_state.json")
    VERSION_FILE = os.path.join(WORK, "crack_version.json")
    AGENT_MEMORY_FILE = os.path.join(WORK, "agent_memory.json")
    SETTINGS_FILE = os.path.join(CONFIG_DIR, "drift-settings.json")
    WATCH_FILE = os.path.join(CONFIG_DIR, "drift-watch.json")
    AGENT_FILE = os.path.join(CONFIG_DIR, "drift-agent.json")
    REPAIR_FILE = os.path.join(CONFIG_DIR, "drift-repair.json")
    DIAGNOSE_FILE = os.path.join(CONFIG_DIR, "drift-diagnose.json")
    INSTALL_INFO = os.path.join(CONFIG_DIR, "drift-install.json")
    TOKEN_FILE = os.path.join(CONFIG_DIR, "drift-api-token.txt")
    KEYGATE_DIR = os.path.join(CONFIG_DIR, "keygate")
    KEYGATE_MANIFEST = os.path.join(KEYGATE_DIR, "active-release.json")
    KEYGATE_BLOBS = os.path.join(KEYGATE_DIR, "patch_blobs.json")
    KEYGATE_CERT = os.path.join(KEYGATE_DIR, "server.crt")
    KEYGATE_CERT_KEY = os.path.join(KEYGATE_DIR, "server.key")
    KEYGATE_LOG = os.path.join(KEYGATE_DIR, "proof_requests.log")


set_base_dir(_base_from_env())


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        line = time.strftime("%Y-%m-%d %H:%M:%S") + " " + str(msg) + "\n"
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line)
        if os.path.getsize(LOG) > 400_000:
            with open(LOG, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-1500:]
            with open(LOG, "w", encoding="utf-8") as f:
                f.writelines(lines)
    except Exception:
        pass


def _read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return default


def _write_json(path, data):
    try:
        folder = os.path.dirname(os.path.abspath(path))
        if folder:
            os.makedirs(folder, exist_ok=True)
        tmp = path + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def _write_text(path, text):
    try:
        folder = os.path.dirname(os.path.abspath(path))
        if folder:
            os.makedirs(folder, exist_ok=True)
        tmp = path + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def _tail_log(n=8):
    try:
        with open(LOG, "r", encoding="utf-8", errors="replace") as f:
            return [x.rstrip("\n") for x in f.readlines()[-n:]]
    except Exception:
        return []


def load_state():
    data = _read_json(STATE, {})
    return data if isinstance(data, dict) else {}


def save_state(state):
    _write_json(STATE, state)


CORE_CACHE = {"path": None, "mtime": None, "mod": None}
KEYGATE_CACHE = {"path": None, "mtime": None, "mod": None}
_JS_CACHE = {"path": None, "mtime": None, "text": None}


def _core():
    """Load drift_core.py from disk (so self-updates apply), else the bundled module."""
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        cands = [
            os.path.join(WORK, "drift_core.py"),
            os.path.join(os.path.dirname(WORK), "drift_core.py"),
            os.path.join(here, "drift_core.py"),
        ]
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            cands.append(os.path.join(meipass, "drift_core.py"))
        for p in cands:
            if os.path.isfile(p):
                mt = os.path.getmtime(p)
                if CORE_CACHE["path"] == p and CORE_CACHE["mtime"] == mt and CORE_CACHE["mod"] is not None:
                    return CORE_CACHE["mod"]
                import importlib.util
                spec = importlib.util.spec_from_file_location("drift_core", p)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                CORE_CACHE.update({"path": p, "mtime": mt, "mod": mod})
                return mod
        import drift_core as dc
        return dc
    except Exception as e:
        log("core unavailable: %s" % e)
        return None


def _keygate():
    """Load drift_keygate.py from disk (so self-updates apply), else the bundled module."""
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        cands = [
            os.path.join(WORK, "drift_keygate.py"),
            os.path.join(os.path.dirname(WORK), "drift_keygate.py"),
            os.path.join(here, "drift_keygate.py"),
        ]
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            cands.append(os.path.join(meipass, "drift_keygate.py"))
        for p in cands:
            if os.path.isfile(p):
                mt = os.path.getmtime(p)
                if KEYGATE_CACHE["path"] == p and KEYGATE_CACHE["mtime"] == mt and KEYGATE_CACHE["mod"] is not None:
                    return KEYGATE_CACHE["mod"]
                import importlib.util
                spec = importlib.util.spec_from_file_location("drift_keygate", p)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                KEYGATE_CACHE.update({"path": p, "mtime": mt, "mod": mod})
                return mod
        import drift_keygate as kg
        return kg
    except Exception as e:
        log("keygate unavailable: %s" % e)
        return None


def _ver_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except Exception:
        return (0,)


def load_version():
    data = _read_json(VERSION_FILE, {})
    if isinstance(data, dict) and data.get("version"):
        return str(data["version"])
    return CRACK_VERSION


def save_version(version):
    _write_json(VERSION_FILE, {"version": version, "ts": time.time()})


def _download(url, timeout=60):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "DriftAutoPatch"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _replace_file(dst, data):
    tmp = dst + ".new"
    with open(tmp, "wb") as f:
        f.write(data)
    try:
        os.replace(tmp, dst)
        return
    except PermissionError:
        pass
    old = dst + ".old"
    try:
        if os.path.exists(old):
            os.remove(old)
    except Exception:
        old = dst + ".old.%d" % int(time.time())
    moved = False
    try:
        os.rename(dst, old)
        moved = True
        os.replace(tmp, dst)
    except Exception:
        if moved:
            try:
                if os.path.exists(dst):
                    os.remove(dst)
                os.rename(old, dst)
            except Exception:
                pass
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        raise
    try:
        if os.path.exists(old):
            os.remove(old)
    except Exception:
        pass


def _self_update_apply(state, latest, req, now, pend=None, force=False):
    tries = dict((pend or {}).get("tries") or {})
    errors = {}
    changed = []
    pending = []
    for name, info in req.items():
        dst = os.path.join(WORK, name)
        want = info.get("sha256")
        try:
            if os.path.isfile(dst) and hashlib.sha256(open(dst, "rb").read()).hexdigest() == want:
                tries.pop(name, None)
                continue
            n = int(tries.get(name, 0))
            if n > UPDATE_RETRIES_MAX and not force:
                pending.append(name)
                errors[name] = "gave up after %d retries" % UPDATE_RETRIES_MAX
                continue
            try:
                data = _download(info["url"], 120)
            except Exception as e:
                tries[name] = n + 1
                pending.append(name)
                errors[name] = str(e)[:120]
                log("self-update: %s failed: %s" % (name, e))
                continue
            if hashlib.sha256(data).hexdigest() != want:
                tries[name] = n + 1
                pending.append(name)
                errors[name] = "sha mismatch"
                log("self-update: sha mismatch for %s" % name)
                continue
            _replace_file(dst, data)
            changed.append(name)
            tries.pop(name, None)
        except Exception as e:
            tries[name] = int(tries.get(name, 0)) + 1
            pending.append(name)
            errors[name] = str(e)[:120]
            log("self-update: %s failed: %s" % (name, e))
    for name, info in req.items():
        dst = os.path.join(WORK, name)
        try:
            ok = os.path.isfile(dst) and hashlib.sha256(open(dst, "rb").read()).hexdigest() == info.get("sha256")
        except Exception:
            ok = False
        if not ok and name not in pending:
            pending.append(name)
            errors.setdefault(name, "missing")
    if "drift_core.py" in changed:
        CORE_CACHE.update({"path": None, "mtime": None, "mod": None})
    if "crack_ui.js" in changed:
        _JS_CACHE.update({"path": None, "mtime": None, "text": None})
    if not pending:
        state.pop("pending_update", None)
        save_version(latest)
        if changed:
            log("SELF-UPDATED to %s (%s)" % (latest, ", ".join(changed)))
            if "drift_autopatch.py" in changed or "DriftAutoPatch.exe" in changed:
                state["restart"] = True
        else:
            log("self-update: files already match v%s" % latest)
        state["update"] = {"ok": True, "error": "", "files": changed, "ts": now}
    else:
        first = pending[0]
        exhausted = all(int(tries.get(n, 0)) > UPDATE_RETRIES_MAX for n in pending)
        state["pending_update"] = {"version": latest, "files": req, "pending": pending, "tries": tries,
                                   "errors": errors, "ts": (pend or {}).get("ts") or now,
                                   "last_try": now, "next_try": now + (UPDATE_EVERY if exhausted else UPDATE_RETRY)}
        state["update"] = {"ok": False, "error": "%s (%s)" % (first, errors.get(first, "failed")), "files": pending, "ts": now}
        log("self-update: v%s incomplete, retry in %ds (%s)" % (latest, UPDATE_EVERY if exhausted else UPDATE_RETRY, ", ".join(pending)))
    save_state(state)
    return state


def self_update(state, check_only=False, force=False):
    """Check GitHub for a newer crack and update the AutoPatch files.
    Commits the new version only when every required file matches its sha."""
    now = time.time()
    pend = state.get("pending_update") if isinstance(state.get("pending_update"), dict) else None
    if pend and not force and not check_only:
        if now < float(pend.get("next_try") or 0):
            return state
        req = pend.get("files") or {}
        if req:
            return _self_update_apply(state, str(pend.get("version") or ""), req, now, pend, force=force)
    if not force and state.get("update_check") and now - state["update_check"] < UPDATE_EVERY:
        return state
    try:
        manifest = json.loads(_download(UPDATE_MANIFEST, 20).decode("utf-8"))
    except Exception as e:
        log("self-update: manifest unavailable (%s)" % e)
        if not check_only:
            state["update"] = {"ok": False, "error": "version.json (%s)" % str(e)[:120], "files": [], "ts": now}
            save_state(state)
        return state
    latest = str(manifest.get("version", ""))
    state["update_check"] = now
    state["latest"] = latest
    state["latest_ts"] = now
    save_state(state)
    if check_only:
        return state
    local = load_version()
    if not latest or _ver_tuple(latest) < _ver_tuple(local):
        return state
    if _ver_tuple(latest) == _ver_tuple(local) and not force:
        if not pend:
            return state
    files = manifest.get("files", {})
    req = {}
    for name in UPDATE_FILES:
        info = files.get(name)
        if info and info.get("url") and info.get("sha256"):
            req[name] = {"url": info["url"], "sha256": info["sha256"]}
    if pend and pend.get("version") == latest:
        for name, info in (pend.get("files") or {}).items():
            req.setdefault(name, info)
    else:
        pend = None
    if not req:
        return state
    return _self_update_apply(state, latest, req, now, pend, force=force)


def _proc_running(name):
    if SYSTEM_DISABLED:
        return False
    kg = _keygate()
    if kg is not None and hasattr(kg, "find_process_pids"):
        try:
            return bool(kg.find_process_pids(name))
        except Exception:
            pass
    try:
        r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq " + name, "/NH"], capture_output=True, text=True, creationflags=NO_WINDOW, timeout=30)
        return name.lower() in (r.stdout or "").lower()
    except Exception as e:
        log("tasklist %s failed: %s" % (name, e))
        return False


def _child_env():
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("_PYI_") or k.startswith("_MEI"):
            env.pop(k, None)
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return env


def restart_watcher(exe_path):
    try:
        if getattr(sys, "frozen", False):
            cmd = [sys.executable, "--base", BASE_DIR, "--exe", exe_path]
        else:
            cmd = [sys.executable, os.path.abspath(__file__), "--base", BASE_DIR, "--exe", exe_path]
        subprocess.Popen(cmd, creationflags=NO_WINDOW, close_fds=True, env=_child_env())
    except Exception as e:
        log("restart failed: %s" % e)


def single_instance():
    k32 = ctypes.windll.kernel32
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    h = k32.CreateMutexW(None, False, "Local\\DriftAutoPatch")
    if not h:
        return None
    if k32.GetLastError() == 183:
        return None
    return h


def _settings():
    data = _read_json(SETTINGS_FILE, {})
    return data if isinstance(data, dict) else {}


def _update_settings(**kv):
    try:
        data = _settings()
        data.update(kv)
        return _write_json(SETTINGS_FILE, data)
    except Exception:
        return False


def _uninstall_pending():
    if _UNINSTALLING:
        return True
    try:
        return bool(_settings().get("crack.uninstall_requested"))
    except Exception:
        return False


def _write_heartbeat(exe_path, state):
    try:
        rel = state.get("release") if isinstance(state.get("release"), dict) else {}
        data = {
            "version": CRACK_VERSION,
            "ts": time.time(),
            "pid": os.getpid(),
            "exe": exe_path,
            "base": BASE_DIR,
            "installed": bool(state.get("installed")),
            "sha256": state.get("sha256") or "",
            "drift_version": state.get("version") or "",
            "latest": state.get("latest") or "",
            "latest_ts": state.get("latest_ts"),
            "update": state.get("update"),
            "release": {k: rel.get(k) for k in ("version", "release_id", "file_sha256", "source", "zip_url", "ts")},
            "release_check": state.get("release_check"),
            "release_error": state.get("release_error") or "",
            "drift_pending": state.get("drift_pending"),
            "drift_error": state.get("drift_error") or "",
            "agent": state.get("agent"),
        }
        _write_json(WATCH_FILE, data)
    except Exception:
        pass


def _schtasks(args):
    if SYSTEM_DISABLED:
        return None
    try:
        return subprocess.run(["schtasks"] + list(args), capture_output=True, creationflags=NO_WINDOW, timeout=60)
    except Exception:
        return None


def _winreg_mod():
    import winreg
    return winreg


def run_key_get():
    if SYSTEM_DISABLED:
        return ""
    try:
        wr = _winreg_mod()
        with wr.OpenKey(wr.HKEY_CURRENT_USER, RUN_KEY) as k:
            return str(wr.QueryValueEx(k, AGENT_TASK)[0])
    except Exception:
        return ""


def run_key_set(value):
    if SYSTEM_DISABLED:
        return False
    try:
        wr = _winreg_mod()
        with wr.CreateKeyEx(wr.HKEY_CURRENT_USER, RUN_KEY, 0, wr.KEY_SET_VALUE) as k:
            wr.SetValueEx(k, AGENT_TASK, 0, wr.REG_SZ, value)
        return run_key_get() == value
    except Exception:
        return False


def run_key_delete():
    if SYSTEM_DISABLED:
        return True
    try:
        wr = _winreg_mod()
        with wr.OpenKey(wr.HKEY_CURRENT_USER, RUN_KEY, 0, wr.KEY_SET_VALUE) as k:
            wr.DeleteValue(k, AGENT_TASK)
        return True
    except Exception:
        return False


def uninstall_reg_set(base=None, install_dir=None):
    if SYSTEM_DISABLED:
        return True
    base = base or BASE_DIR
    install_dir = install_dir or INSTALL_DIR
    try:
        wr = _winreg_mod()
        with wr.CreateKeyEx(wr.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, wr.KEY_SET_VALUE) as k:
            wr.SetValueEx(k, "DisplayName", 0, wr.REG_SZ, "Drift Crack")
            wr.SetValueEx(k, "DisplayVersion", 0, wr.REG_SZ, CRACK_VERSION)
            wr.SetValueEx(k, "Publisher", 0, wr.REG_SZ, "ezurinho")
            wr.SetValueEx(k, "InstallLocation", 0, wr.REG_SZ, base)
            wr.SetValueEx(k, "DisplayIcon", 0, wr.REG_SZ, os.path.join(install_dir, "Drift.exe"))
            wr.SetValueEx(k, "UninstallString", 0, wr.REG_SZ, _uninstall_cmd(base))
            wr.SetValueEx(k, "NoModify", 0, wr.REG_DWORD, 1)
            wr.SetValueEx(k, "NoRepair", 0, wr.REG_DWORD, 1)
        return True
    except Exception as e:
        log("uninstall key failed: %s" % e)
        return False


def uninstall_reg_delete():
    if SYSTEM_DISABLED:
        return True
    try:
        wr = _winreg_mod()
        wr.DeleteKey(wr.HKEY_CURRENT_USER, UNINSTALL_KEY)
        return True
    except Exception:
        return False


def uninstall_reg_get():
    if SYSTEM_DISABLED:
        return ""
    try:
        wr = _winreg_mod()
        with wr.OpenKey(wr.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
            return str(wr.QueryValueEx(k, "UninstallString")[0])
    except Exception:
        return ""


def _uninstall_cmd(base=None):
    base = os.path.abspath(base or BASE_DIR)
    frozen = os.path.join(base, "AutoPatch", "DriftAutoPatch.exe")
    if os.path.isfile(frozen):
        return '"%s" --base "%s" --uninstall' % (frozen, base)
    return '"%s" "%s" --base "%s" --uninstall' % (sys.executable, os.path.join(base, "AutoPatch", "drift_autopatch.py"), base)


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


def _xml_escape(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _task_xml(task_name, command, arguments, user):
    import datetime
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


def _heartbeat_age():
    data = _read_json(WATCH_FILE, {})
    try:
        ts = float(data.get("ts") or 0)
    except Exception:
        ts = 0.0
    if ts <= 0:
        return None
    return max(0.0, time.time() - ts)


def _wait_heartbeat(timeout=12):
    end = time.time() + timeout
    while time.time() < end:
        age = _heartbeat_age()
        if age is not None and age < 20:
            return True
        time.sleep(0.5)
    return False


def _autopatch_command(exe_path, base=None):
    base = os.path.abspath(base or BASE_DIR)
    frozen = os.path.join(base, "AutoPatch", "DriftAutoPatch.exe")
    if os.path.isfile(frozen):
        args = '--base "%s" --exe "%s"' % (base, exe_path)
        return {"frozen": True, "command": frozen, "arguments": args,
                "run_value": '"%s" %s' % (frozen, args), "start": [frozen, "--base", base, "--exe", exe_path]}
    script = os.path.join(base, "AutoPatch", "drift_autopatch.py")
    pythonw = find_pythonw()
    if not pythonw or not os.path.isfile(script):
        return None
    vbs = os.path.join(base, "AutoPatch", "drift-autopatch.vbs")
    return {"frozen": False, "command": "wscript.exe", "arguments": '//nologo "%s"' % vbs,
            "run_value": 'wscript.exe //nologo "%s"' % vbs, "vbs": vbs, "pythonw": pythonw, "script": script,
            "start": [pythonw, script, "--base", base, "--exe", exe_path]}


def start_watcher_process(exe_path=None, wait=True):
    exe_path = exe_path or os.path.join(INSTALL_DIR, "Drift.exe")
    age = _heartbeat_age()
    if age is not None and age < 15:
        return True
    cmd = _autopatch_command(exe_path)
    if not cmd:
        return False
    try:
        if not cmd["frozen"]:
            with open(cmd["vbs"], "w", encoding="utf-8") as f:
                f.write('Set sh = CreateObject("WScript.Shell")\r\n')
                f.write('sh.Run """%s"" ""%s"" "--base" "%s" "--exe" "%s"", 0, False\r\n' % (cmd["pythonw"], cmd["script"], os.path.abspath(BASE_DIR), exe_path))
            subprocess.Popen(["wscript.exe", "//nologo", cmd["vbs"]], creationflags=NO_WINDOW, close_fds=True, env=_child_env())
        else:
            subprocess.Popen(cmd["start"], creationflags=NO_WINDOW, close_fds=True, env=_child_env())
    except Exception as e:
        log("watcher start failed: %s" % e)
        return False
    return _wait_heartbeat(12) if wait else True


def _task_fallback_args(cmd):
    return ["/Create", "/TN", AGENT_TASK, "/TR", '"%s" %s' % (cmd["command"], cmd["arguments"]),
            "/SC", "MINUTE", "/MO", "2", "/RL", "LIMITED", "/F"]


def register_task(exe_path=None):
    """Register the DriftAutoPatch task (every 2 min + at logon).
    Tries the XML twice, then a 2-minute MINUTE fallback, then the HKCU Run key."""
    exe_path = exe_path or os.path.join(INSTALL_DIR, "Drift.exe")
    if SYSTEM_DISABLED:
        return {"ok": True, "how": "sandbox", "started": False}
    if _uninstall_pending():
        return {"ok": False, "how": "uninstalling", "started": False}
    cmd = _autopatch_command(exe_path)
    if not cmd:
        return {"ok": False, "how": "missing_files", "error": "DriftAutoPatch.exe or pythonw not found"}
    user = "%s\\%s" % (os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", ""))
    xml_path = os.path.join(WORK, "drift-autopatch-task.xml")
    xml_args = ["/Create", "/TN", AGENT_TASK, "/XML", xml_path, "/F"]
    registered = False
    try:
        os.makedirs(WORK, exist_ok=True)
        with open(xml_path, "w", encoding="utf-16") as f:
            f.write(_task_xml(AGENT_TASK, cmd["command"], cmd["arguments"], user))
        for attempt in range(2):
            r = _schtasks(xml_args)
            if r is not None and getattr(r, "returncode", 1) == 0:
                registered = True
                break
            log("task XML register failed (attempt %d)" % (attempt + 1))
    except Exception as e:
        log("task register error: %s" % e)
    if not registered:
        r = _schtasks(_task_fallback_args(cmd))
        registered = bool(r is not None and getattr(r, "returncode", 1) == 0)
        if not registered:
            log("task fallback register failed")
    how = "none"
    if registered:
        how = "task"
        run_key_set(cmd["run_value"])
    elif run_key_set(cmd["run_value"]):
        how = "run_key"
    _AGENT_CACHE["task"] = 0.0
    _AGENT_CACHE["task_info"] = None
    started = start_watcher_process(exe_path)
    return {"ok": registered or how == "run_key", "how": how, "started": bool(started)}


def shortcut_paths():
    desk = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop", "Drift.lnk")
    start = os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Drift.lnk")
    return desk, start


def _make_shortcut(lnk_path, target, workdir, icon, desc="Open Drift"):
    if SYSTEM_DISABLED:
        return False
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


def create_shortcuts():
    desk, start = shortcut_paths()
    exe = os.path.join(INSTALL_DIR, "Drift.exe")
    out = {}
    for key, path in (("desktop", desk), ("start", start)):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
        except Exception:
            pass
        out[key] = bool(_make_shortcut(path, exe, INSTALL_DIR, exe))
    return out


def remove_shortcuts():
    if SYSTEM_DISABLED:
        return 0
    removed = 0
    for path in shortcut_paths():
        try:
            if os.path.isfile(path):
                os.remove(path)
                removed += 1
        except Exception:
            pass
    return removed


def _release_info(state, force=False):
    now = time.time()
    rel = state.get("release") if isinstance(state.get("release"), dict) else None
    if not force and rel and now - float(state.get("release_check") or 0) <= RELEASE_EVERY:
        return rel
    dc = _core()
    if dc is None:
        return rel
    try:
        rel = dc.latest_release()
        state["release"] = rel
        state["release_check"] = now
        state["release_error"] = ""
    except Exception as e:
        state["release_error"] = str(e)[:160]
        log("release check failed: %s" % e)
    return state.get("release") if isinstance(state.get("release"), dict) else None


def _zip_dest(rel):
    ver = str(rel.get("version") or "release")
    for ch in '/\\:*?"<>| ':
        ver = ver.replace(ch, "_")
    return os.path.join(CACHE_DIR, "Drift-%s.zip" % ver)


def _install_release(rel, force_download=False):
    dc = _core()
    if dc is None:
        raise RuntimeError("drift_core is not available")
    dest = _zip_dest(rel)
    want_zip = str(rel.get("zip_sha256") or "").lower()
    url = rel.get("zip_url") or dc.OFFICIAL_ZIP_URL
    have = False
    if not force_download and os.path.isfile(dest):
        if not want_zip or dc.sha256_file(dest) == want_zip:
            have = True
    if not have:
        os.makedirs(CACHE_DIR, exist_ok=True)
        urls = [url]
        if want_zip == dc.EXPECTED_ZIP_SHA256 and url != dc.MIRROR_ZIP_URL:
            urls.append(dc.MIRROR_ZIP_URL)
        last = None
        for u in urls:
            try:
                dc.download_zip(dest, u, sha256=want_zip or None)
                last = None
                break
            except Exception as e:
                last = e
                log("download failed (%s): %s" % (u, str(e)[:120]))
        if last is not None:
            raise last
    try:
        return dc.apply_release(dest, INSTALL_DIR, expected_exe_sha=rel.get("file_sha256") or None, accepted=dc.accepted_hashes(rel))
    except Exception:
        if have and not force_download:
            try:
                os.remove(dest)
            except Exception:
                pass
            return _install_release(rel, force_download=True)
        raise


def _write_install_info(rel, v):
    _write_json(INSTALL_INFO, {
        "crack_version": CRACK_VERSION,
        "version": v.get("version") or rel.get("version") or "",
        "release_id": rel.get("release_id") or "",
        "sha256": v.get("sha256") or "",
        "install_dir": INSTALL_DIR,
        "source": rel.get("source") or "",
        "ts": time.time(),
    })


def _accepted_all(rel):
    dc = _core()
    acc = dict(dc.ACCEPTED_DRIFT_SHAS) if dc is not None else {}
    if dc is not None and isinstance(rel, dict):
        acc.update(dc.accepted_hashes(rel))
    return acc


def process_once(exe_path=None, state=None, force=False):
    """Make sure Drift.exe is installed and matches the latest release. Never swaps while Drift is open."""
    if state is None:
        state = load_state()
    if _uninstall_pending():
        return state
    now = time.time()
    dc = _core()
    if dc is None:
        return state
    rel = _release_info(state, force=force)
    if not isinstance(rel, dict):
        rel = {"version": dc.DRIFT_VERSION, "release_id": dc.RELEASE_ID, "file_sha256": dc.EXPECTED_EXE_SHA256,
               "zip_url": dc.OFFICIAL_ZIP_URL, "zip_sha256": dc.EXPECTED_ZIP_SHA256, "source": "fallback", "ts": now}
        state["release"] = rel
    acc = _accepted_all(rel)
    v = dc.verify_drift(INSTALL_DIR, accepted=acc)
    state["installed"] = bool(v["ok"])
    state["sha256"] = v.get("sha256") or ""
    state["version"] = v.get("version") or ""
    state["exe"] = os.path.join(INSTALL_DIR, "Drift.exe")
    state["checked"] = now
    want_sha = str(rel.get("file_sha256") or "").lower()
    want_ver = str(rel.get("version") or "")
    need = False
    why = ""
    if not v["exists"]:
        need, why = True, "missing"
    elif not v["ok"]:
        need, why = True, "hash_bad"
    elif want_sha and v["sha256"].lower() != want_sha:
        need, why = True, "stale"
    elif want_ver and v["version"] and v["version"] != want_ver:
        need, why = True, "stale"
    if not need:
        if state.get("drift_pending"):
            state.pop("drift_pending", None)
        save_state(state)
        return state
    if _proc_running("Drift.exe"):
        prev = state.get("drift_pending") or {}
        if prev.get("why") != why or prev.get("version") != want_ver:
            log("Drift update pending (%s): close Drift to install v%s" % (why, want_ver))
        state["drift_pending"] = {"version": want_ver, "why": why, "ts": now}
        save_state(state)
        return state
    if _uninstall_pending():
        return state
    try:
        log("installing Drift %s (%s)" % (want_ver, why))
        _install_release(rel, force_download=force)
        v2 = dc.verify_drift(INSTALL_DIR, accepted=acc)
        state["installed"] = bool(v2["ok"])
        state["sha256"] = v2.get("sha256") or ""
        state["version"] = v2.get("version") or ""
        state["drift_pending"] = None
        state["drift_error"] = ""
        state["drift_why"] = why
        state["drift_installed_ts"] = now
        if v2["ok"]:
            log("Drift %s installed (%s)" % (v2.get("version") or want_ver, why))
            _write_install_info(rel, v2)
        else:
            state["drift_error"] = v2.get("reason") or "verification failed"
            log("Drift install verification failed: %s" % state["drift_error"])
    except Exception as e:
        state["drift_error"] = str(e)[:160]
        state["drift_pending"] = {"version": want_ver, "why": why, "ts": now, "error": state["drift_error"]}
        log("install failed (%s): %s" % (why, e))
    save_state(state)
    return state


# ---------------------------------------------------------------------------
# Crack Agent: watches the PC every few seconds, plans, acts, verifies and
# learns which fix works per symptom.
# ---------------------------------------------------------------------------
AGENT_STEPS = {
    "drift_missing": ["Press Repair everything in the Drift Crack panel.", "Or run DriftSetup.exe and press Install."],
    "drift_stale": ["Close Drift and wait a few seconds; the watcher installs the new version by itself.", "Or press Repair everything in the Drift Crack panel."],
    "drift_hash_bad": ["Close Drift, then press Repair everything in the Drift Crack panel.", "If it still fails, run DriftSetup.exe and press Repair."],
    "watcher_task_missing": ["Press Start watcher in the Drift Crack panel.", "Or run DriftSetup.exe and press Repair."],
    "mei_leftovers": ["Delete the old _MEI folders in %TEMP% (Disk Cleanup works too)."],
    "update_failed": ["Press Check for update in the Drift Crack panel.", "If it still fails, check your internet connection."],
    "drift_pending": ["Close Drift so the watcher can install the new version."],
    "drift_error": ["Press Repair everything in the Drift Crack panel."],
}
AGENT_FIXES = {
    "drift_missing": ["install_drift"],
    "drift_stale": ["update_drift"],
    "drift_hash_bad": ["reinstall_drift"],
    "watcher_task_missing": ["task_fix"],
    "mei_leftovers": ["clean_mei"],
    "update_failed": ["retry_update"],
}
_AGENT_CACHE = {"procs": 0.0, "proc_names": set(), "task": 0.0, "task_info": None, "exe": None, "exe_key": None}


def _agent_procs():
    now = time.time()
    if now - _AGENT_CACHE["procs"] < 30 and _AGENT_CACHE["proc_names"]:
        return _AGENT_CACHE["proc_names"]
    names = set()
    kg = _keygate()
    if kg is not None and hasattr(kg, "list_process_names"):
        try:
            names = set(kg.list_process_names())
        except Exception:
            names = set()
    if not names:
        try:
            r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, creationflags=NO_WINDOW, timeout=30)
            for line in (r.stdout or "").splitlines():
                i = line.find('","')
                if line.startswith('"') and i > 1:
                    names.add(line[1:i].lower())
        except Exception:
            names = set()
    if names:
        _AGENT_CACHE["procs"] = now
        _AGENT_CACHE["proc_names"] = names
    return names or _AGENT_CACHE["proc_names"]


def _agent_running(name):
    if SYSTEM_DISABLED:
        return False
    return name.lower() in _agent_procs()


def _agent_task_exe(action):
    a = (action or "").strip()
    if not a:
        return ""
    if a.startswith('"'):
        j = a.find('"', 1)
        if j > 1:
            return a[1:j]
    m = re.search(r"\.exe", a, re.I)
    if not m:
        return ""
    return a[:m.end()].strip().strip('"').strip()


def _agent_task_not_found(r):
    text = ""
    for name in ("stderr", "stdout"):
        v = getattr(r, name, None)
        if isinstance(v, bytes):
            v = v.decode("utf-8", "ignore")
        if v:
            text += " " + str(v)
    text = text.lower()
    return any(x in text for x in (
        "cannot find the file specified",
        "no puede encontrar el archivo especificado",
        "does not exist",
        "no existe",
        "not found",
        "no se encuentra",
    ))


def _agent_task_info(force=False):
    if SYSTEM_DISABLED:
        return {"exists": True, "enabled": True, "action": "", "exe": ""}
    now = time.time()
    if not force and _AGENT_CACHE["task"] and now - _AGENT_CACHE["task"] < 120:
        return _AGENT_CACHE["task_info"]
    info = None
    r = None
    for attempt in range(2):
        try:
            r = subprocess.run(["schtasks", "/Query", "/TN", AGENT_TASK, "/FO", "CSV", "/V"], capture_output=True, text=True, creationflags=NO_WINDOW, timeout=30)
            break
        except Exception:
            r = None
    if r is not None:
        try:
            import csv
            import io
            out = (r.stdout or "").strip()
            if r.returncode == 0 and out:
                act = ""
                enabled = True
                schedule_type = ""
                repeat_every = ""
                repeat_missing = False
                try:
                    rows = list(csv.reader(io.StringIO(out)))
                    if len(rows) >= 2:
                        d = dict(zip(rows[0], rows[1]))
                        for key in ("Task To Run", "Tarea que se ejecutar\u00e1", "Tarea que se ejecutara"):
                            if d.get(key):
                                act = d[key]
                                break
                        if not act:
                            for v in d.values():
                                lv = v.lower()
                                if ":\\" in lv and (lv.endswith(".exe") or ".exe " in lv):
                                    act = v
                                    break
                        repeat_val = None
                        for k, v in d.items():
                            kl = k.lower().strip()
                            lv = (v or "").lower().strip()
                            if kl in ("status", "estado") or "scheduled task state" in kl or "estado de la tarea" in kl:
                                if lv.startswith("disabled") or lv.startswith("deshabilitad"):
                                    enabled = False
                            if "schedule type" in kl or "tipo de programaci" in kl:
                                schedule_type = (v or "").strip()
                            if kl == "repeat: every" or ("repeat" in kl and "every" in kl) or ("repetir" in kl and "cada" in kl):
                                repeat_val = (v or "").strip()
                        if repeat_val is not None:
                            repeat_every = repeat_val
                            rv = repeat_val.lower()
                            repeat_missing = rv in ("", "n/a", "none", "-") or rv.startswith("disabled") or rv.startswith("deshabilitad")
                except Exception:
                    pass
                if not act:
                    m = re.search(r'([A-Za-z]:\\[^",]*?\.exe)', out)
                    if m:
                        act = m.group(1)
                info = {"exists": True, "enabled": enabled, "action": act, "exe": _agent_task_exe(act),
                        "schedule_type": schedule_type, "repeat_every": repeat_every, "repeat_missing": repeat_missing}
            elif _agent_task_not_found(r):
                info = {"exists": False, "enabled": False, "action": "", "exe": ""}
            else:
                info = None
        except Exception:
            info = None
    _AGENT_CACHE["task"] = now
    _AGENT_CACHE["task_info"] = info
    return info


def _agent_task_state(tinfo):
    own_exe = os.path.join(WORK, "DriftAutoPatch.exe")
    rk = run_key_get()
    rk_ok = bool(rk) and ("driftautopatch" in rk.lower() or "drift-autopatch.vbs" in rk.lower() or "drift_autopatch.py" in rk.lower())
    if tinfo is not None:
        wrong_exe = bool(tinfo.get("exe")) and os.path.isfile(own_exe) and os.path.normcase(tinfo["exe"]) != os.path.normcase(own_exe)
        no_repeat = bool(tinfo.get("repeat_missing"))
        broken = (not tinfo.get("exists")) or (not tinfo.get("enabled")) or (bool(tinfo.get("exe")) and not os.path.isfile(tinfo["exe"])) or wrong_exe or no_repeat
        if not broken:
            return False, "ok"
        if not tinfo.get("exists"):
            return (False, "run_key") if rk_ok else (True, "missing")
        if not tinfo.get("enabled"):
            return True, "disabled"
        if no_repeat:
            return True, "no_repeat"
        return True, "bad_exe"
    return False, "unknown"


def _mei_in_use(p):
    """True when the folder is in use by a running app: locked folder or open/mapped files."""
    lock = p + ".locktest"
    try:
        if os.path.exists(lock):
            shutil.rmtree(lock, ignore_errors=True)
    except Exception:
        pass
    try:
        os.rename(p, lock)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    except Exception:
        return False
    try:
        os.rename(lock, p)
    except Exception:
        return True
    try:
        names = os.listdir(p)
    except Exception:
        return False
    if os.name != "nt":
        return False
    try:
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        files = []
        for n in names[:80]:
            fp = os.path.join(p, n)
            try:
                if os.path.isfile(fp):
                    files.append(fp)
                elif os.path.isdir(fp):
                    for dn, _sn, fn in os.walk(fp):
                        for x in fn[:40]:
                            files.append(os.path.join(dn, x))
            except Exception:
                continue
        for fp in files[:200]:
            for access in (0x40000000, 0x00010000):
                h = k32.CreateFileW(fp, access, 0, None, 3, 0x02000000, None)
                if h in (None, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF):
                    if k32.GetLastError() in (32, 33):
                        return True
                else:
                    k32.CloseHandle(h)
    except Exception:
        pass
    return False


def _agent_mei():
    out = []
    if SYSTEM_DISABLED:
        return out
    tmp = os.environ.get("TEMP") or os.environ.get("TMP") or ""
    own = getattr(sys, "_MEIPASS", None)
    own = os.path.normcase(os.path.abspath(own)) if own else ""
    now = time.time()
    try:
        names = os.listdir(tmp)
    except Exception:
        return out
    for n in names:
        if not n.startswith("_MEI"):
            continue
        p = os.path.join(tmp, n)
        try:
            if not os.path.isdir(p):
                continue
            if own and os.path.normcase(os.path.abspath(p)) == own:
                continue
            if now - os.path.getmtime(p) < MEI_MIN_AGE:
                continue
            if _mei_in_use(p):
                continue
            out.append(p)
        except Exception:
            pass
    return out


def _agent_leftovers():
    out = []
    try:
        for n in os.listdir(INSTALL_DIR):
            low = n.lower()
            if low == "drift.exe.new" or low == "drift.exe.old" or low.startswith("drift.exe.old."):
                out.append(os.path.join(INSTALL_DIR, n))
    except Exception:
        pass
    return out


def _agent_exe(accepted=None, force=False):
    dc = _core()
    if dc is None:
        return {"ok": False, "exists": False, "sha256": "", "version": "", "reason": "core unavailable"}
    acc = accepted or dc.ACCEPTED_DRIFT_SHAS
    exe = os.path.join(INSTALL_DIR, "Drift.exe")
    try:
        st = os.stat(exe)
        key = (st.st_size, st.st_mtime_ns, json.dumps(acc, sort_keys=True))
    except Exception:
        key = (0, 0, json.dumps(acc, sort_keys=True))
    if not force and _AGENT_CACHE["exe"] is not None and _AGENT_CACHE["exe_key"] == key:
        return _AGENT_CACHE["exe"]
    info = dc.verify_drift(INSTALL_DIR, accepted=acc)
    _AGENT_CACHE["exe_key"] = key
    _AGENT_CACHE["exe"] = info
    return info


def _agent_ctx(cid, obs, tinfo=None):
    if cid == "watcher_task_missing":
        return _agent_task_state(tinfo)[1]
    return ""


def _agent_mem_load():
    try:
        with open(AGENT_MEMORY_FILE, "r", encoding="utf-8") as f:
            m = json.load(f)
        if isinstance(m, dict):
            m.setdefault("cases", {})
            m.setdefault("history", [])
            m.setdefault("seq", 0)
            m.setdefault("fixes", 0)
            for c in m["cases"].values():
                for s in (c.get("fixes") or {}).values():
                    if "streak" not in s:
                        s["streak"] = min(int(s.get("fail", 0)), 2)
                    for cs in (s.get("ctx") or {}).values():
                        if "streak" not in cs:
                            cs["streak"] = min(int(cs.get("fail", 0)), 2)
            return m
    except Exception:
        pass
    return {"seq": 0, "fixes": 0, "cases": {}, "history": []}


def _agent_mem_save(mem):
    try:
        mem["history"] = mem.get("history", [])[-40:]
        tmp = AGENT_MEMORY_FILE + ".new"
        os.makedirs(os.path.dirname(AGENT_MEMORY_FILE), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(mem, f, indent=1)
        os.replace(tmp, AGENT_MEMORY_FILE)
    except Exception:
        pass


def _agent_pick(mem, cid, candidates, ctx=None):
    c = mem["cases"].get(cid, {})
    fx = c.get("fixes", {})
    ranked = []
    for i, name in enumerate(candidates):
        s = fx.get(name, {})
        cdict = s.get("ctx") or {}
        cs = cdict.get(ctx) if ctx else None
        if ctx and cs is not None:
            ok = int(cs.get("ok", 0))
            fail = int(cs.get("fail", 0))
            streak = int(cs.get("streak", 0))
        else:
            ok, fail, streak = int(s.get("ok", 0)), int(s.get("fail", 0)), int(s.get("streak", 0))
        if streak >= 2:
            continue
        rate = (ok + 1.0) / (ok + fail + 2.0) - 0.12 * streak
        ranked.append((-rate, -ok, i, name))
    ranked.sort()
    return [r[3] for r in ranked]


def _agent_can(mem, cid, now):
    c = mem["cases"].get(cid, {})
    if c.get("manual"):
        if float(c.get("skip_until", 0)) > now:
            return False
        c["manual"] = False
        for v in c.get("fixes", {}).values():
            v["streak"] = 0
            for cv in (v.get("ctx") or {}).values():
                cv["streak"] = 0
        c["cooldown_until"] = 0
    return float(c.get("cooldown_until", 0)) <= now


def _agent_state(mem, cid, now):
    c = mem["cases"].get(cid, {})
    return "manual" if c.get("manual") and float(c.get("skip_until", 0)) > now else "warn"


def _agent_record(mem, cid, fix, ok, detail, candidates, now, ctx=None):
    c = mem["cases"].setdefault(cid, {})
    c.setdefault("fixes", {})
    s = c["fixes"].setdefault(fix, {})
    s.setdefault("ok", 0)
    s.setdefault("fail", 0)
    s.setdefault("streak", 0)
    c["last_ts"] = now
    c["last"] = "ok" if ok else "fail"
    s["last_ts"] = now
    cs = None
    if ctx:
        cs = s.setdefault("ctx", {}).setdefault(ctx, {"ok": 0, "fail": 0, "streak": 0})
        cs["last_ts"] = now
    if ok:
        s["ok"] = int(s["ok"]) + 1
        s["streak"] = 0
        if cs is not None:
            cs["ok"] = int(cs.get("ok", 0)) + 1
            cs["streak"] = 0
        c["cooldown_until"] = now + 45
        c["manual"] = False
        mem["seq"] = int(mem.get("seq", 0)) + 1
        mem["fixes"] = int(mem.get("fixes", 0)) + 1
        mem["last_case"] = {"n": mem["seq"], "id": cid, "fix": fix, "ts": now, "ok": True, "detail": detail[:160]}
        log("AGENT FIXED %s (case #%d, fix=%s): %s" % (cid, mem["seq"], fix, detail[:200]))
    else:
        s["fail"] = int(s["fail"]) + 1
        s["streak"] = int(s["streak"]) + 1
        if cs is not None:
            cs["fail"] = int(cs.get("fail", 0)) + 1
            cs["streak"] = int(cs.get("streak", 0)) + 1
        c["cooldown_until"] = now + 90
        left = _agent_pick(mem, cid, candidates, ctx)
        if not left:
            c["manual"] = True
            c["skip_until"] = now + 6 * 3600
            log("AGENT GAVE UP %s: every fix failed twice (%s)" % (cid, detail[:160]))
        else:
            log("AGENT fix failed %s (fix=%s, %d more to try): %s" % (cid, fix, len(left), detail[:200]))
    mem["history"].append({"ts": now, "n": mem.get("seq", 0) if ok else 0, "id": cid, "fix": fix, "ok": bool(ok), "detail": detail[:160]})
    return c


def _agent_learned(mem):
    out = {}
    for cid, c in (mem.get("cases") or {}).items():
        fx = c.get("fixes") or {}
        if not fx:
            continue
        best, best_rate = "", -1.0
        fixes = {}
        for name, s in fx.items():
            ok, fail = int(s.get("ok", 0)), int(s.get("fail", 0))
            rate = (ok + 1.0) / (ok + fail + 2.0)
            fixes[name] = {"ok": ok, "fail": fail, "streak": int(s.get("streak", 0))}
            if rate > best_rate:
                best, best_rate = name, rate
        out[cid] = {"best": best, "fixes": fixes}
    return out


def _agent_apply(mem, cid, fixname, res, candidates, now, ctx=None):
    ok = bool(res.get("ok"))
    detail = str(res.get("detail") or "")
    if not ok and res.get("rollback"):
        try:
            res["rollback"]()
            detail += " (rolled back)"
        except Exception:
            pass
    _agent_record(mem, cid, fixname, ok, detail, candidates, now, ctx)
    return ok, detail


def _agent_fix_install(obs):
    rel = obs.get("release")
    if not rel:
        return {"ok": False, "detail": "release info is not available"}
    if _proc_running("Drift.exe"):
        return {"ok": False, "detail": "Drift is open; close Drift first"}
    try:
        _install_release(rel, force_download=False)
    except Exception as e:
        return {"ok": False, "detail": "install failed: %s" % str(e)[:140]}
    dc = _core()
    v = _agent_exe(_accepted_all(rel), force=True)
    if v["ok"]:
        return {"ok": True, "detail": "installed Drift %s" % (v.get("version") or rel.get("version") or "")}
    return {"ok": False, "detail": v.get("reason") or "Drift.exe is still missing"}


def _agent_fix_reinstall(obs):
    rel = obs.get("release")
    if not rel:
        return {"ok": False, "detail": "release info is not available"}
    if _proc_running("Drift.exe"):
        return {"ok": False, "detail": "Drift is open; close Drift first"}
    try:
        _install_release(rel, force_download=True)
    except Exception as e:
        return {"ok": False, "detail": "reinstall failed: %s" % str(e)[:140]}
    dc = _core()
    v = _agent_exe(_accepted_all(rel), force=True)
    if v["ok"]:
        return {"ok": True, "detail": "reinstalled Drift %s" % (v.get("version") or rel.get("version") or "")}
    return {"ok": False, "detail": v.get("reason") or "Drift.exe hash is still wrong"}


def _agent_fix_update(obs):
    res = _agent_fix_install(obs)
    if res.get("ok"):
        res["detail"] = res["detail"].replace("installed", "updated", 1)
    return res


def _agent_fix_task(obs):
    res = register_task(obs.get("exe_path"))
    if res.get("ok"):
        if res.get("how") == "task":
            return {"ok": True, "detail": "registered the DriftAutoPatch task again"}
        return {"ok": True, "detail": "Task Scheduler failed, so the watcher starts from the Run key"}
    return {"ok": False, "detail": "could not register the DriftAutoPatch task or the Run key"}


def _agent_fix_mei(obs):
    mei = obs.get("mei") or []
    removed = 0
    skipped = 0
    left = 0
    for p in mei:
        try:
            if not os.path.isdir(p):
                removed += 1
                continue
        except Exception:
            pass
        if _mei_in_use(p):
            skipped += 1
            continue
        try:
            shutil.rmtree(p)
        except (PermissionError, OSError):
            pass
        except Exception:
            pass
        try:
            gone = not os.path.isdir(p)
        except Exception:
            gone = False
        if gone:
            removed += 1
        elif _mei_in_use(p):
            skipped += 1
        else:
            left += 1
    detail = "removed %d leftover temp folder(s), %d in use (skipped)" % (removed, skipped)
    if left:
        log("AGENT mei cleanup: %s, %d still there" % (detail, left))
        return {"ok": False, "detail": "leftover temp folders are still there (%d)" % left}
    log("AGENT mei cleanup: %s" % detail)
    return {"ok": True, "detail": detail}


def _agent_fix_retry_update(obs):
    state = obs["state"]
    state["update_check"] = 0
    state = self_update(state, force=True)
    upd = state.get("update") or {}
    if upd.get("ok"):
        return {"ok": True, "detail": "update done: files for v%s are ready" % (state.get("latest") or "?")}
    return {"ok": False, "detail": "update failed: %s" % (upd.get("error") or "unknown error")}


def _agent_fix_leftovers(obs):
    left = _agent_leftovers()
    removed = 0
    for p in left:
        try:
            os.remove(p)
            removed += 1
        except Exception:
            pass
    if not _agent_leftovers():
        return {"ok": True, "detail": "removed %d leftover Drift.exe file(s)" % removed}
    return {"ok": False, "detail": "leftover Drift.exe files are still there"}


def agent_tick(state, force=False):
    if _uninstall_pending():
        return state
    now = time.time()
    if not force and now - float(state.get("agent_check") or 0) < AGENT_EVERY:
        return state
    state["agent_check"] = now
    mem = _agent_mem_load()
    dc = _core()
    rel = state.get("release") if isinstance(state.get("release"), dict) else None
    acc = _accepted_all(rel)
    ex = _agent_exe(acc)
    drift_run = _agent_running("Drift.exe")
    tinfo = _agent_task_info()
    obs = {"now": now, "state": state, "exe_path": os.path.join(INSTALL_DIR, "Drift.exe"), "exe": ex,
           "release": rel, "drift_run": drift_run, "task": tinfo, "mei": _agent_mei(),
           "leftovers": _agent_leftovers(), "version": load_version(),
           "update": state.get("update") or {}, "settings": _settings()}
    cases = []
    fixed = []

    def add_case(cid, title, detail="", fix="", state_="warn"):
        cases.append({"id": cid, "title": title, "state": state_, "detail": detail, "fix": fix,
                      "steps": AGENT_STEPS.get(cid, []) if state_ != "fixed" else []})

    def run_case(cid, title, detected, fn_map, why_default=""):
        if not detected:
            return False
        ctx = _agent_ctx(cid, obs, tinfo)
        cands = list(fn_map.keys())
        if not _agent_can(mem, cid, now):
            add_case(cid, title, "needs a manual fix" if _agent_state(mem, cid, now) == "manual" else "waiting to retry", "", _agent_state(mem, cid, now))
            return False
        ranked = _agent_pick(mem, cid, cands, ctx)
        if not ranked:
            c = mem["cases"].setdefault(cid, {})
            c["manual"] = True
            c["skip_until"] = now + 6 * 3600
            add_case(cid, title, "no fix left to try", "", "manual")
            return False
        name = ranked[0]
        try:
            res = fn_map[name](obs)
        except Exception as e:
            res = {"ok": False, "detail": str(e)[:160]}
        ok, detail = _agent_apply(mem, cid, name, res, cands, now, ctx)
        if ok:
            fixed.append((cid, name, detail))
            add_case(cid, title, detail, name, "fixed")
        else:
            add_case(cid, title, detail or why_default or "the fix did not work", name, _agent_state(mem, cid, now))
        return ok

    if not ex["exists"]:
        run_case("drift_missing", "Drift.exe", True, {"install_drift": _agent_fix_install}, "Drift.exe is missing")
    elif not ex["ok"]:
        if drift_run:
            add_case("drift_hash_bad", "Drift.exe", "Drift is open; close Drift to reinstall", "", "warn")
        else:
            run_case("drift_hash_bad", "Drift.exe", True, {"reinstall_drift": _agent_fix_reinstall}, "Drift.exe hash is not accepted")
    elif rel and ((rel.get("file_sha256") and ex["sha256"].lower() != str(rel["file_sha256"]).lower()) or (rel.get("version") and ex.get("version") and ex["version"] != rel["version"])):
        if drift_run:
            add_case("drift_stale", "Drift update", "Drift %s is out; waiting for Drift to close" % (rel.get("version") or "?"), "", "warn")
        else:
            run_case("drift_stale", "Drift update", True, {"update_drift": _agent_fix_update}, "Drift.exe is not the latest release")

    broken, tctx = _agent_task_state(tinfo)
    if broken:
        run_case("watcher_task_missing", "Auto-update task", True, {"task_fix": _agent_fix_task}, "the DriftAutoPatch task is missing or disabled")

    if obs["mei"]:
        run_case("mei_leftovers", "Temp folders", True, {"clean_mei": _agent_fix_mei}, "%d leftover temp folder(s)" % len(obs["mei"]))

    upd = obs["update"]
    if state.get("pending_update") or (upd and upd.get("ok") is False):
        run_case("update_failed", "Crack update", True, {"retry_update": _agent_fix_retry_update}, "the last crack update failed")

    if obs["leftovers"]:
        run_case("exe_leftovers", "Drift.exe leftovers", True, {"clean_leftovers": _agent_fix_leftovers}, "leftover Drift.exe.new / .old files")

    if state.get("drift_pending") and ex["ok"] and drift_run:
        dp = state["drift_pending"]
        add_case("drift_pending", "Drift update", "Drift %s waits for Drift to close" % (dp.get("version") or "?"), "", "warn")
    if state.get("drift_error"):
        add_case("drift_error", "Drift install", str(state["drift_error"])[:160], "", "warn")

    manuals = [c for c in cases if c["state"] == "manual"]
    warns = [c for c in cases if c["state"] == "warn"]
    if manuals:
        status, summary = "manual", manuals[0]["detail"] or manuals[0]["title"]
    elif fixed:
        status = "fixed"
        summary = fixed[0][2] + (" (+%d more)" % (len(fixed) - 1) if len(fixed) > 1 else "")
    elif warns:
        status, summary = "warn", warns[0]["detail"] or warns[0]["title"]
    else:
        status, summary = "ok", "all good"
    lc = mem.get("last_case") or {}
    out = {"ts": now, "version": CRACK_VERSION, "status": status, "summary": summary,
           "case_no": lc.get("n") if lc.get("ok") else 0, "case": lc.get("id") if lc.get("ok") else None,
           "case_ts": lc.get("ts") if lc.get("ok") else None,
           "fixed": [{"id": c[0], "fix": c[1], "detail": c[2]} for c in fixed],
           "cases": cases, "history": mem.get("history", [])[-8:], "checks": AGENT_CHECKS,
           "fixes": int(mem.get("fixes", 0)), "learned": _agent_learned(mem),
           "memory": {k: {"ok": int(v.get("ok", 0)), "fail": int(v.get("fail", 0)),
                          "fixes": {fn: {"ok": int(s.get("ok", 0)), "fail": int(s.get("fail", 0)), "streak": int(s.get("streak", 0))} for fn, s in (v.get("fixes") or {}).items()}}
                      for k, v in mem.get("cases", {}).items()}}
    _write_json(AGENT_FILE, out)
    state["agent"] = {"status": status, "summary": summary, "ts": now, "case_no": out["case_no"], "case": out["case"]}
    _agent_mem_save(mem)
    save_state(state)
    return state


# ---------------------------------------------------------------------------
# Repair, diagnose, uninstall and panel requests
# ---------------------------------------------------------------------------
def _repair_write(data):
    _write_json(REPAIR_FILE, data)


def _reset_agent_memory():
    mem = _agent_mem_load()
    for c in (mem.get("cases") or {}).values():
        c["manual"] = False
        c["skip_until"] = 0
        c["cooldown_until"] = 0
        for s in (c.get("fixes") or {}).values():
            s["streak"] = 0
            for cs in (s.get("ctx") or {}).values():
                cs["streak"] = 0
    mem.pop("pending", None)
    _agent_mem_save(mem)


def _repair_agent_step(state):
    _reset_agent_memory()
    state["agent_check"] = 0
    agent_tick(state, force=True)
    a = _read_json(AGENT_FILE, {}) or {}
    if not a:
        return True, "agent check done (report not available)", True
    fixed = a.get("fixed") or []
    cases = a.get("cases") or []
    warns = [c for c in cases if c.get("state") == "warn"]
    manuals = [c for c in cases if c.get("state") == "manual"]
    if manuals:
        detail = "needs manual: " + "; ".join(((c.get("title") or c.get("id") or "case") + ": " + (c.get("detail") or "")) for c in manuals)
        return False, detail[:300], False
    parts = []
    if fixed:
        parts.append("fixed " + ", ".join((c.get("id") or "") + " (" + (c.get("fix") or "") + ")" for c in fixed))
    if warns:
        parts.append("%d warning(s): %s" % (len(warns), "; ".join((c.get("title") or c.get("id") or "case") for c in warns)))
    detail = "; ".join(parts) if parts else "all good"
    return True, detail[:300], bool(warns)


def repair_all(exe_path=None, state=None):
    """Repair everything from the panel: release, install, verify, cleanup, shortcuts,
    watcher task, uninstall info, agent memory and Defender exclusion.
    Writes Config/drift-repair.json."""
    t0 = time.time()
    if state is None:
        state = load_state()
    steps = []

    def add(name, ok, detail, warn=False):
        s = {"name": name, "ok": bool(ok), "detail": str(detail)[:300]}
        if warn:
            s["warn"] = True
        steps.append(s)
        _repair_write({"ts": t0, "state": "running", "steps": steps, "ok": False})
        return s

    def run(name, fn):
        try:
            ok, detail, warn = fn()
        except Exception as e:
            ok, detail, warn = False, str(e)[:200], False
        return add(name, ok, detail, warn)

    _repair_write({"ts": t0, "state": "running", "steps": [], "ok": False})
    dc = _core()

    def do_release():
        rel = _release_info(state, force=True)
        if rel:
            return True, "Drift %s (%s)" % (rel.get("version") or "?", rel.get("source") or "?"), False
        return False, "release info is not available", False

    def do_install():
        if _proc_running("Drift.exe"):
            return False, "Drift is open. Close Drift and try again.", False
        if dc is not None:
            try:
                dc.ensure_key_placeholder(BASE_DIR, log=log)
            except Exception:
                pass
        state["release_check"] = 0
        process_once(exe_path, state, force=True)
        rel = state.get("release") if isinstance(state.get("release"), dict) else {}
        acc = _accepted_all(rel)
        v = dc.verify_drift(INSTALL_DIR, accepted=acc) if dc is not None else {"ok": False, "reason": "core unavailable"}
        _AGENT_CACHE["exe_key"] = None
        if v.get("ok"):
            return True, "Drift %s is installed" % (v.get("version") or rel.get("version") or "?"), False
        return False, state.get("drift_error") or v.get("reason") or "Drift.exe is not installed", False

    def do_verify():
        rel = state.get("release") if isinstance(state.get("release"), dict) else {}
        acc = _accepted_all(rel)
        v = dc.verify_drift(INSTALL_DIR, accepted=acc) if dc is not None else {"ok": False, "reason": "core unavailable"}
        if v.get("ok"):
            return True, "Drift.exe sha256 matches %s" % (v.get("version") or "the release"), False
        return False, v.get("reason") or "Drift.exe verification failed", False

    def do_cleanup():
        left = _agent_leftovers()
        for p in left:
            try:
                os.remove(p)
            except Exception:
                pass
        rest = _agent_leftovers()
        if rest:
            return False, "could not remove: " + ", ".join(os.path.basename(x) for x in rest), False
        return True, ("removed %d old file(s)" % len(left)) if left else "no old Drift.exe files", False

    def do_shortcuts():
        res = create_shortcuts()
        ok = bool(res.get("desktop") and res.get("start"))
        if ok:
            return True, "Desktop and Start Menu shortcuts ready", False
        return False, "shortcuts: desktop=%s start=%s" % (res.get("desktop"), res.get("start")), False

    def do_watcher_task():
        res = register_task(exe_path)
        if not res.get("ok"):
            return False, "could not register the DriftAutoPatch task or Run key", False
        how = "DriftAutoPatch task registered" if res.get("how") == "task" else "Run key set (Task Scheduler failed)"
        return True, how, False

    def do_uninstall_info():
        if uninstall_reg_set():
            return True, "uninstall entry written", False
        return False, "could not write the uninstall entry", False

    def do_agent():
        return _repair_agent_step(state)

    def do_defender():
        if SYSTEM_DISABLED:
            return True, "sandbox: Defender check skipped", True
        if dc is None:
            return True, "core unavailable; skipped", True
        res = dc.ensure_defender_exclusion(BASE_DIR)
        if res.get("ok"):
            if res.get("skipped") == "defender_off":
                return True, "Defender real-time protection is off; no exclusion needed", True
            if res.get("skipped") == "already_excluded":
                return True, "Defender already excludes " + BASE_DIR, False
            return True, "added Defender exclusion for " + BASE_DIR, False
        return False, "could not add the Defender exclusion: %s" % (res.get("error") or "unknown error"), False

    run("release", do_release)
    run("install", do_install)
    run("verify", do_verify)
    run("cleanup_old", do_cleanup)
    run("shortcuts", do_shortcuts)
    run("watcher_task", do_watcher_task)
    run("uninstall_info", do_uninstall_info)
    run("agent", do_agent)
    run("defender", do_defender)

    nok = sum(1 for s in steps if s["ok"])
    nfail = len(steps) - nok
    ok = nfail == 0
    summary = "%d ok, %d failed" % (nok, nfail)
    if nfail:
        summary += " (" + ", ".join(s["name"] for s in steps if not s["ok"]) + ")"
    _repair_write({"ts": t0, "state": "done", "ok": ok, "steps": steps, "summary": summary, "finished": time.time()})
    log("REPAIR done: " + summary)
    save_state(state)
    return state


def _disk_free():
    try:
        return shutil.disk_usage(BASE_DIR if os.path.isdir(BASE_DIR) else os.path.dirname(BASE_DIR)).free
    except Exception:
        return None


def diagnose(exe_path=None, state=None):
    """Check everything and write Config/drift-diagnose.json."""
    now = time.time()
    if state is None:
        state = load_state()
    dc = _core()
    rel = state.get("release") if isinstance(state.get("release"), dict) else {}
    acc = _accepted_all(rel)
    v = _agent_exe(acc, force=True) if dc is not None else {"ok": False, "exists": False, "sha256": "", "version": "", "reason": "core unavailable"}
    hb_age = _heartbeat_age()
    tinfo = _agent_task_info(force=True)
    rk = run_key_get()
    desk, start = shortcut_paths()
    agent = _read_json(AGENT_FILE, {}) or {}
    repair = _read_json(REPAIR_FILE, {}) or {}
    upd = state.get("update") or {}
    lines = []

    def line(label, value, ok=True, warn=False):
        item = {"label": label, "value": str(value), "ok": bool(ok)}
        if warn:
            item["warn"] = True
        lines.append(item)

    line("Crack", "v%s" % CRACK_VERSION, True)
    if v.get("ok"):
        line("Drift", "installed v%s · sha256 %s..." % (v.get("version") or "?", (v.get("sha256") or "")[:16]), True)
    elif v.get("exists"):
        line("Drift", "hash not accepted · sha256 %s..." % ((v.get("sha256") or "")[:16]), False)
    else:
        line("Drift", "missing", False)
    if rel:
        line("Release", "v%s · %s%s" % (rel.get("version") or "?", rel.get("source") or "?", (" · " + state.get("release_error")) if state.get("release_error") else ""), bool(rel.get("version")) and not state.get("release_error"))
    else:
        line("Release", "not checked yet" + ((" · " + state.get("release_error")) if state.get("release_error") else ""), False)
    if hb_age is not None and hb_age < 30:
        line("Watcher", "running · heartbeat %ds ago" % int(hb_age), True)
    elif hb_age is not None:
        line("Watcher", "not running · last check %s ago" % _fmt_age(hb_age), False)
    else:
        line("Watcher", "not running · no heartbeat", False)
    task_ok = bool(tinfo and tinfo.get("exists") and tinfo.get("enabled") and not tinfo.get("repeat_missing"))
    if task_ok:
        line("Task", "registered (DriftAutoPatch)", True)
    elif tinfo is None:
        line("Task", "unknown (schtasks did not answer)", False, warn=True)
    elif tinfo.get("exists") and tinfo.get("enabled"):
        line("Task", "no 2-minute repeat (DriftAutoPatch)", False)
    elif tinfo.get("exists"):
        line("Task", "disabled (DriftAutoPatch)", False)
    else:
        line("Task", "missing (DriftAutoPatch)", False, warn=bool(rk))
    line("Run key", "set" if rk else "not set", bool(rk or task_ok), warn=not rk)
    sc = (1 if os.path.isfile(desk) else 0) + (1 if os.path.isfile(start) else 0)
    line("Shortcuts", "%d of 2 (Desktop, Start Menu)" % sc, sc == 2, warn=sc < 2)
    line("Uninstall entry", "present" if uninstall_reg_get() else "missing", bool(uninstall_reg_get()), warn=not uninstall_reg_get())
    if agent:
        line("Agent", "%s · %s" % (agent.get("status") or "?", agent.get("summary") or ""), agent.get("status") != "manual", warn=agent.get("status") in ("warn", "manual"))
    else:
        line("Agent", "no report yet", True)
    if upd:
        if upd.get("ok"):
            line("Update", "up to date" + ((" · files for v%s ready" % state.get("latest")) if (state.get("latest") and _ver_tuple(state.get("latest")) > _ver_tuple(load_version())) else ""), True)
        else:
            line("Update", "Update failed: %s" % (upd.get("error") or "unknown error"), False)
    else:
        line("Update", "not checked yet", True)
    line("Repair", repair.get("summary") if repair.get("summary") else "not run yet", True if not repair else bool(repair.get("ok")), warn=not repair)
    free = _disk_free()
    if free is not None:
        line("Disk", "%.1f GB free" % (free / 1073741824.0), free > 1500 * 1048576)
    tail = _tail_log(1)
    if tail:
        line("Last log", tail[-1][:160], True)
    bad = [x for x in lines if not x["ok"]]
    ok = not bad
    summary = "all good" if ok else "%d problem(s): %s" % (len(bad), ", ".join(x["label"] for x in bad))
    out = {"ts": now, "version": CRACK_VERSION, "ok": ok, "summary": summary, "lines": lines}
    _write_json(DIAGNOSE_FILE, out)
    log("DIAGNOSE: " + summary)
    return out


def _fmt_age(sec):
    sec = int(max(0, sec))
    if sec < 60:
        return "%ds" % sec
    if sec < 3600:
        return "%dm" % (sec // 60)
    return "%dh" % (sec // 3600)


def _process_cmdlines():
    """List running processes as (pid, name, command line). Hidden, same-user processes."""
    if SYSTEM_DISABLED:
        return []
    ps = "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId)|$($_.Name)|$($_.CommandLine)\" }"
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                           capture_output=True, text=True, creationflags=NO_WINDOW, timeout=30)
    except Exception as e:
        log("process list failed: %s" % e)
        return []
    out = []
    for line in (r.stdout or "").splitlines():
        parts = line.split("|", 2)
        if len(parts) >= 2 and parts[0].strip().isdigit():
            out.append((int(parts[0].strip()), parts[1].strip(), parts[2].strip() if len(parts) > 2 else ""))
    return out


def _watcher_proc_match(pid, name, cmd, base):
    if pid in (os.getpid(), os.getppid()):
        return False
    low_name = str(name or "").lower()
    low_cmd = str(cmd or "").replace("/", "\\").lower()
    low_base = os.path.abspath(base).replace("/", "\\").lower()
    if not low_base or low_base not in low_cmd:
        return False
    if "--uninstall" in low_cmd:
        return False
    if low_name == "driftautopatch.exe":
        return True
    if low_name.startswith("python"):
        return "drift_autopatch.py" in low_cmd
    return False


def _watcher_procs(base=None):
    base = os.path.abspath(base or BASE_DIR)
    if SYSTEM_DISABLED:
        return []
    return [(pid, name, cmd) for pid, name, cmd in _process_cmdlines() if _watcher_proc_match(pid, name, cmd, base)]


def _kill_pid(pid):
    if SYSTEM_DISABLED:
        return False
    try:
        r = subprocess.run(["taskkill", "/PID", str(int(pid)), "/F"], capture_output=True, creationflags=NO_WINDOW, timeout=30)
        return getattr(r, "returncode", 1) == 0
    except Exception as e:
        log("kill pid %s failed: %s" % (pid, e))
        return False


def _stop_watchers(base=None):
    """Stop the watcher and keygate server processes of this base. Returns (killed, remaining)."""
    base = os.path.abspath(base or BASE_DIR)
    killed = []
    if SYSTEM_DISABLED:
        return killed, []
    for _ in range(2):
        procs = _watcher_procs(base)
        if not procs:
            break
        for pid, _name, _cmd in procs:
            if _kill_pid(pid) and pid not in killed:
                killed.append(pid)
        time.sleep(0.4)
    remaining = [pid for pid, _name, _cmd in _watcher_procs(base)]
    return killed, remaining


def _frozen_exe():
    if not getattr(sys, "frozen", False):
        return ""
    return os.path.abspath(sys.executable)


def _self_delete_ps(remove_work=True, exe=None, base=None, work=None):
    exe = os.path.abspath(exe or _frozen_exe())
    work = os.path.abspath(work or WORK)
    base = os.path.abspath(base or BASE_DIR)
    target = work if remove_work else exe
    q = target.replace("'", "''")
    ps = ("$ErrorActionPreference='SilentlyContinue';"
          "for($i=0;$i -lt 40;$i++){"
          "if(-not (Test-Path -LiteralPath '%s')){break};"
          "Remove-Item -LiteralPath '%s' -Recurse -Force -ErrorAction SilentlyContinue;"
          "if(-not (Test-Path -LiteralPath '%s')){break};"
          "Start-Sleep -Milliseconds 500};" % (q, q, q))
    if remove_work:
        b = base.replace("'", "''")
        ps += ("if((Test-Path -LiteralPath '%s') -and -not (Get-ChildItem -LiteralPath '%s' -Force -ErrorAction SilentlyContinue | Select-Object -First 1)){"
               "Remove-Item -LiteralPath '%s' -Force -ErrorAction SilentlyContinue}" % (b, b, b))
    return ps


def _movefile_reboot(path):
    try:
        k32 = ctypes.windll.kernel32
        k32.MoveFileExW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
        k32.MoveFileExW.restype = ctypes.c_int
        return bool(k32.MoveFileExW(path, None, 4))
    except Exception:
        return False


def _schedule_self_delete(remove_work=True):
    """Remove the running AutoPatch exe (and the AutoPatch folder) after this process exits."""
    if SYSTEM_DISABLED:
        return False
    exe = _frozen_exe()
    if not exe:
        return False
    work = os.path.abspath(WORK)
    try:
        if os.path.commonpath([os.path.normcase(exe), os.path.normcase(work)]) != os.path.normcase(work):
            return False
    except Exception:
        return False
    ps = _self_delete_ps(remove_work=remove_work, exe=exe, base=BASE_DIR, work=work)
    try:
        subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=NO_WINDOW, close_fds=True, env=_child_env())
        return True
    except Exception as e:
        log("self-delete spawn failed: %s" % e)
        try:
            _movefile_reboot(exe)
        except Exception:
            pass
        return False


def uninstall(keep_files=False, state=None):
    """Stop the watcher and keygate server, then remove task, Run key, hosts line, shortcuts, uninstall info and files."""
    global _UNINSTALLING, _KEYGATE_SRV, _KEYGATE_PROC
    _UNINSTALLING = True
    try:
        log("uninstall requested (keep_files=%s)" % bool(keep_files))
        if not SYSTEM_DISABLED:
            _update_settings(**{"crack.uninstall_requested": 1, "crack.keep_files": 1 if keep_files else 0})
        try:
            if _KEYGATE_SRV is not None:
                _KEYGATE_SRV.stop()
        except Exception:
            pass
        _KEYGATE_SRV = None
        try:
            if _KEYGATE_PROC is not None and _KEYGATE_PROC.poll() is None:
                _KEYGATE_PROC.kill()
                _KEYGATE_PROC.wait(timeout=2)
        except Exception:
            pass
        _KEYGATE_PROC = None
        killed, remaining = _stop_watchers(BASE_DIR)
        if killed:
            log("stopped watcher pid(s): %s" % ",".join(str(x) for x in killed))
        if remaining:
            log("watcher still running: %s" % ",".join(str(x) for x in remaining))
        _schtasks(["/Delete", "/TN", AGENT_TASK, "/F"])
        run_key_delete()
        hosts_remove_keygate()
        remove_shortcuts()
        uninstall_reg_delete()
        flag = 1 if remaining else 0
        _update_settings(**{"crack.uninstall_requested": flag, "crack.repair_requested": 0, "crack.diagnose_requested": 0,
                            "crack.agent_run_requested": 0, "crack.update_check_requested": 0, "crack.update_requested": 0,
                            "crack.start_watcher_requested": 0, "crack.keep_files": 0})
        running = _proc_running("Drift.exe")
        log("UNINSTALLED (files %s%s)" % ("kept" if keep_files else "removed", ", Drift is open" if running else ""))
        if not keep_files:
            names = ["AutoPatch", "Config", "Cache"]
            if not running:
                names.insert(0, "Drift")
            for name in names:
                p = os.path.join(BASE_DIR, name)
                try:
                    shutil.rmtree(p, ignore_errors=True)
                except Exception:
                    pass
            try:
                if os.path.isdir(BASE_DIR) and not os.listdir(BASE_DIR):
                    os.rmdir(BASE_DIR)
            except Exception:
                pass
        _schedule_self_delete(remove_work=not keep_files)
        return True
    finally:
        _UNINSTALLING = False


def handle_requests(exe_path=None, state=None):
    """Process panel requests (repair, diagnose, agent, update, start watcher, uninstall).
    Returns True when the watcher should exit (uninstall)."""
    st = _settings()
    if state is None:
        state = load_state()
    if st.get("crack.uninstall_requested"):
        uninstall(keep_files=bool(st.get("crack.keep_files")), state=state)
        return True
    if st.get("crack.repair_requested"):
        _update_settings(**{"crack.repair_requested": 0})
        log("repair requested from the panel")
        state = repair_all(exe_path, state)
    if st.get("crack.diagnose_requested"):
        _update_settings(**{"crack.diagnose_requested": 0})
        log("diagnose requested from the panel")
        diagnose(exe_path, state)
    if st.get("crack.start_watcher_requested"):
        _update_settings(**{"crack.start_watcher_requested": 0})
        res = register_task(exe_path)
        log("start watcher requested from the panel: %s" % res.get("how"))
    if st.get("crack.update_requested"):
        _update_settings(**{"crack.update_requested": 0})
        state["update_check"] = 0
        log("update requested from the panel")
        state = self_update(state, force=True)
    if st.get("crack.agent_run_requested"):
        _update_settings(**{"crack.agent_run_requested": 0})
        state["agent_check"] = 0
        log("agent run requested from the panel")
        state = agent_tick(state, force=True)
    if st.get("crack.update_check_requested"):
        _update_settings(**{"crack.update_check_requested": 0})
        state["update_check"] = 0
        log("update check requested from the panel")
        state = self_update(state, check_only=True)
    save_state(state)
    return False


# ---------------------------------------------------------------------------
# Key-gate bypass helpers (drift_keygate.py)
# ---------------------------------------------------------------------------
def _keygate_public_prep(prep):
    keys = ("ok", "error", "key_dir", "key_id", "expires_at", "pins", "blobs",
            "blob_file", "manifest", "resign", "cert", "cert_key")
    return {k: prep.get(k) for k in keys}


def keygate_prepare(manifest_bytes=None, resign=False, fetch=None):
    """Create the RSA keys, 4 patch blobs, TLS cert and manifest cache in Config\\keygate."""
    kg = _keygate()
    if kg is None:
        return {"ok": False, "error": "drift_keygate.py is missing"}
    try:
        os.makedirs(KEYGATE_DIR, exist_ok=True)
        keys = kg.ensure_keys(KEYGATE_DIR)
        blobs = kg.make_blobs(keys["derA"], keys["pinA"], keys["derB"], keys["pinB"])
        kg.save_blobs(KEYGATE_BLOBS, blobs)
        cert, cert_key = kg.ensure_self_signed_cert(KEYGATE_CERT, KEYGATE_CERT_KEY, host=kg.KEY_HOST)
        if manifest_bytes is None:
            if os.path.isfile(KEYGATE_MANIFEST):
                manifest_bytes = kg.load_manifest(KEYGATE_MANIFEST)
            else:
                manifest_bytes = (fetch or kg.fetch_manifest)(kg.ACTIVE_RELEASE_URL)
        kg.save_manifest(KEYGATE_MANIFEST, manifest_bytes)
        served = kg.prepare_manifest(manifest_bytes, keys["privA"], resign=resign)
        return {
            "ok": True,
            "key_dir": KEYGATE_DIR,
            "key_id": kg.KEY_ID,
            "expires_at": kg.EXPIRES_AT,
            "pins": {"keyA": keys["pinA"], "keyB": keys["pinB"]},
            "blobs": len(blobs),
            "blob_file": KEYGATE_BLOBS,
            "manifest": KEYGATE_MANIFEST,
            "manifest_bytes": served,
            "resign": bool(resign),
            "cert": cert,
            "cert_key": cert_key,
            "keys": keys,
            "blob_list": blobs,
        }
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


def keygate_patch(pid=None, blobs=None, base=None, api=None):
    """Patch the 4 .rdata key blobs in a running Drift.exe (in memory only)."""
    kg = _keygate()
    if kg is None:
        return {"ok": False, "error": "drift_keygate.py is missing"}
    try:
        if blobs is None:
            if os.path.isfile(KEYGATE_BLOBS):
                blobs = kg.load_blobs(KEYGATE_BLOBS)
            else:
                prep = keygate_prepare()
                if not prep.get("ok"):
                    return prep
                blobs = prep["blob_list"]
        if pid is None:
            pids = kg.find_process_pids("Drift.exe")
            if not pids:
                return {"ok": False, "error": "Drift.exe is not running"}
            pid = pids[0]
        res = kg.patch_process(int(pid), blobs, api=api, base=base)
        log("keygate patch pid=%s ok=%s (%s)" % (pid, res.get("ok"), res.get("detail")))
        return res
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


PINLIST_SETTLE = 15.0
PINLIST_RETRY = 0.5
PINLIST_MAX_TRIES = 120


def _pinlist_step(done, pid, pin, kg, now, logfn=None):
    """Check one Drift.exe pid. Keeps re-patching until our pin is stable for PINLIST_SETTLE seconds."""
    st = done.get(pid)
    if st is None:
        done[pid] = {"t": now, "ok": False, "tries": 0, "last": now, "patched": None, "stable": None}
        return False
    if st["ok"] or st["tries"] >= PINLIST_MAX_TRIES:
        return bool(st["ok"])
    if now - st["t"] < 0.55 or now - st["last"] < PINLIST_RETRY:
        return False
    st["last"] = now
    st["tries"] += 1
    res = kg.patch_pinlist(pid, pin)
    old = res.get("old")
    if res.get("ok"):
        if st["patched"] is None:
            st["patched"] = now
            if logfn:
                logfn("keygate pinlist pid=%s ok=True old=%s" % (pid, str(old)[:16]))
        elif old != pin:
            if logfn:
                logfn("keygate pinlist pid=%s re-patched old=%s" % (pid, str(old)[:16]))
        if old == pin:
            if st["stable"] is None:
                st["stable"] = now
            elif now - st["stable"] >= PINLIST_SETTLE:
                st["ok"] = True
        else:
            st["stable"] = None
    elif st["tries"] in (1, 15, 40, 70, 110):
        if logfn:
            logfn("keygate pinlist pid=%s ok=False detail=%s" % (pid, res.get("detail")))
    return bool(st["ok"])


def _keygate_pinlist_loop(cert_path, stop_event=None):
    """Put our server cert SPKI pin into Drift.exe's cert-pin slot right after it starts."""
    kg = _keygate()
    if kg is None:
        return
    try:
        pin = kg.cert_spki_pin(cert_path)
    except Exception as e:
        log("keygate pinlist: cert pin error %s" % e)
        return
    done = {}
    while stop_event is None or not stop_event.is_set():
        try:
            pids = kg.find_process_pids("Drift.exe")
            now = time.time()
            for pid in pids:
                _pinlist_step(done, pid, pin, kg, now, log)
            for pid in list(done):
                if pid not in pids:
                    done.pop(pid, None)
        except Exception:
            pass
        if stop_event is not None:
            stop_event.wait(0.5)
        else:
            time.sleep(0.5)


def keygate_start_server(manifest_bytes=None, resign=False, host=None, port=None, cert=None, cert_key=None,
                         auto_patch=True, use_tls=True, validate_hook=None):
    """Start the local proof server. With auto_patch, patch Drift.exe on /validate."""
    kg = _keygate()
    if kg is None:
        return None, {"ok": False, "error": "drift_keygate.py is missing"}
    prep = keygate_prepare(manifest_bytes=manifest_bytes, resign=resign)
    if not prep.get("ok"):
        return None, prep
    patched = {}

    def hook(req):
        if validate_hook is not None:
            return validate_hook(req)
        if not auto_patch:
            return None
        pids = kg.find_process_pids("Drift.exe")
        out = []
        for pid in pids:
            if patched.get(pid):
                continue
            res = kg.patch_process(pid, prep["blob_list"])
            patched[pid] = bool(res.get("ok"))
            out.append({"pid": pid, "ok": bool(res.get("ok")), "detail": res.get("detail")})
            log("keygate auto-patch pid=%s ok=%s (%s)" % (pid, res.get("ok"), res.get("detail")))
        return out

    try:
        srv = kg.ProofServer(
            priv=prep["keys"]["privA"], manifest_bytes=prep["manifest_bytes"], resign=resign,
            host=host or kg.DEFAULT_HOST, port=kg.DEFAULT_PORT if port is None else int(port),
            cert=(cert or prep["cert"]) if use_tls else None,
            cert_key=(cert_key or prep["cert_key"]) if use_tls else None,
            log_path=KEYGATE_LOG,
            validate_hook=hook if (auto_patch or validate_hook is not None) else None,
            priv_b=prep["keys"].get("privB"),
        )
        srv.start()
        if auto_patch and use_tls:
            threading.Thread(target=_keygate_pinlist_loop, args=(cert or prep["cert"], srv.stop_event),
                             name="drift-keygate-pin", daemon=True).start()
    except Exception as e:
        return None, {"ok": False, "error": str(e)[:200]}
    log("keygate proof server on %s:%d (resign=%s, tls=%s)" % (srv.host, srv.port, bool(resign), bool(use_tls)))
    info = _keygate_public_prep(prep)
    info.update({"host": srv.host, "port": srv.port, "use_tls": bool(use_tls)})
    return srv, info


_KEYGATE_SRV = None
HOSTS_FILE = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
HOSTS_TAG = "# DRIFT-CRACK-KEYGATE"
KEYGATE_HOSTS_LINE = "127.0.0.2 key.kfcclient.com " + HOSTS_TAG


def _write_hosts_atomic(lines):
    tmp = HOSTS_FILE + ".drift.tmp"
    text = "\n".join(lines).rstrip("\n") + "\n"
    try:
        with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="\r\n") as f:
            f.write(text)
        os.replace(tmp, HOSTS_FILE)
        return True
    except Exception:
        try:
            if os.path.isfile(tmp):
                os.remove(tmp)
        except Exception:
            pass
        raise


def hosts_ensure_keygate():
    """Point key.kfcclient.com at the local proof server. Silent; needs admin to write hosts."""
    if SYSTEM_DISABLED:
        return True
    try:
        text = ""
        if os.path.isfile(HOSTS_FILE):
            with open(HOSTS_FILE, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
                text = f.read()
        lines = text.splitlines()
        have = any(l.strip() == KEYGATE_HOSTS_LINE for l in lines)
        if have:
            return True
        keep = [l for l in lines if HOSTS_TAG not in l]
        keep.append(KEYGATE_HOSTS_LINE)
        _write_hosts_atomic(keep)
        return True
    except Exception as e:
        log("hosts ensure failed: %s" % e)
        return False


def hosts_remove_keygate():
    if SYSTEM_DISABLED:
        return True
    try:
        if not os.path.isfile(HOSTS_FILE):
            return True
        with open(HOSTS_FILE, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
            lines = f.read().splitlines()
        keep = [l for l in lines if HOSTS_TAG not in l]
        if len(keep) == len(lines):
            return True
        _write_hosts_atomic(keep)
        return True
    except Exception as e:
        log("hosts remove failed: %s" % e)
        return False


def keygate_status():
    srv = _KEYGATE_SRV
    if srv is not None and srv.httpd is not None:
        return {"running": True, "host": getattr(srv, "host", None), "port": getattr(srv, "port", None)}
    proc = _KEYGATE_PROC
    if proc is not None and proc.poll() is None and _keygate_port_open():
        return {"running": True, "host": "127.0.0.2", "port": 443, "pid": getattr(proc, "pid", None)}
    return {"running": False, "host": None, "port": None}


_KEYGATE_PROC = None


def _keygate_port_open(timeout=0.3):
    import socket
    try:
        s = socket.create_connection(("127.0.0.2", 443), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def _keygate_spawn_spec(frozen=None):
    if frozen is None:
        frozen = bool(getattr(sys, "frozen", False))
    if frozen:
        cmd = [sys.executable, "--base", BASE_DIR, "--keygate-serve"]
        cwd = os.path.dirname(sys.executable)
        env = _child_env()
    else:
        cmd = [sys.executable, os.path.abspath(__file__), "--base", BASE_DIR, "--keygate-serve"]
        cwd = os.path.dirname(os.path.abspath(__file__))
        env = None
    return cmd, cwd, env


def ensure_key_placeholder(base=None, logfn=None):
    """Make sure key.txt exists with a valid key (placeholder when missing or too short)."""
    dc = _core()
    if dc is None:
        return {"ok": False, "error": "drift_core.py is missing"}
    try:
        return dc.ensure_key_placeholder(base or BASE_DIR, log=logfn or log)
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


def keygate_autostart():
    """Run the local proof server (127.0.0.2:443) in its own process; it patches Drift.exe on /validate."""
    global _KEYGATE_SRV, _KEYGATE_PROC
    if _uninstall_pending():
        return {"ok": False, "error": "uninstalling", "running": False, "host": None, "port": None}
    try:
        ensure_key_placeholder(BASE_DIR, logfn=log)
    except Exception:
        pass
    if _KEYGATE_SRV is not None and _KEYGATE_SRV.httpd is not None:
        hosts_ensure_keygate()
        return {"ok": True, "already": True, **keygate_status()}
    if _keygate() is None:
        return {"ok": False, "error": "drift_keygate.py is missing"}
    if _keygate_port_open():
        hosts_ensure_keygate()
        return {"ok": True, "already": True, "running": True, "host": "127.0.0.2", "port": 443}
    try:
        cmd, cwd, env = _keygate_spawn_spec()
        _KEYGATE_PROC = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, creationflags=0x08000000, close_fds=True, env=env)
        for _ in range(40):
            time.sleep(0.15)
            if _keygate_port_open():
                hosts_ensure_keygate()
                log("keygate server process pid=%s on 127.0.0.2:443" % _KEYGATE_PROC.pid)
                return {"ok": True, "pid": _KEYGATE_PROC.pid, "running": True, "host": "127.0.0.2", "port": 443}
            if _KEYGATE_PROC.poll() is not None:
                break
    except Exception as e:
        log("keygate spawn failed: %s" % e)
    if _KEYGATE_PROC is not None and _KEYGATE_PROC.poll() is not None:
        _KEYGATE_PROC = None
    srv, info = keygate_start_server(auto_patch=True)
    if srv is not None:
        _KEYGATE_SRV = srv
        hosts_ensure_keygate()
    pub = _keygate_public_prep(info) if isinstance(info, dict) else {"error": "no info"}
    return {"ok": srv is not None, "info": pub, **keygate_status()}


def keygate_watch():
    """Keep the keygate server process alive (called from the watcher loop)."""
    global _KEYGATE_PROC
    if _uninstall_pending():
        return
    if _KEYGATE_SRV is not None and _KEYGATE_SRV.httpd is not None:
        return
    proc = _KEYGATE_PROC
    if proc is not None:
        if proc.poll() is None and _keygate_port_open():
            return
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
        _KEYGATE_PROC = None
    if _keygate_port_open():
        return
    try:
        res = keygate_autostart()
        log("keygate respawn ok=%s" % res.get("ok"))
    except Exception:
        log("keygate respawn error: " + traceback.format_exc().replace("\n", " | "))


# ---------------------------------------------------------------------------
# Panel status + local HTTP control API (127.0.0.1:18446)
# ---------------------------------------------------------------------------
def panel_status(state=None):
    now = time.time()
    if state is None:
        state = load_state()
    dc = _core()
    rel = state.get("release") if isinstance(state.get("release"), dict) else {}
    acc = _accepted_all(rel)
    v = _agent_exe(acc)
    hb = _read_json(WATCH_FILE, {}) or {}
    hb_age = _heartbeat_age()
    fresh = bool(hb_age is not None and hb_age < 30)
    tinfo = _agent_task_info()
    upd = state.get("update") or {}
    latest = str(state.get("latest") or "")
    newer = bool(latest) and _ver_tuple(latest) > _ver_tuple(load_version())
    agent = _read_json(AGENT_FILE, {}) or {}
    repair = _read_json(REPAIR_FILE, {}) or {}
    diag = _read_json(DIAGNOSE_FILE, {}) or {}
    return {
        "version": CRACK_VERSION,
        "ts": now,
        "heartbeat": {"age": hb_age, "fresh": fresh, "data": hb},
        "drift": {"installed": bool(v.get("ok")), "exists": bool(v.get("exists")), "version": v.get("version") or "",
                  "sha256": v.get("sha256") or "", "path": os.path.join(INSTALL_DIR, "Drift.exe"), "reason": v.get("reason") or ""},
        "release": {"version": rel.get("version") or "", "release_id": rel.get("release_id") or "", "file_sha256": rel.get("file_sha256") or "",
                    "zip_url": rel.get("zip_url") or "", "source": rel.get("source") or "", "checked_ts": state.get("release_check"),
                    "error": state.get("release_error") or "", "pending": state.get("drift_pending"), "install_error": state.get("drift_error") or ""},
        "watcher": {"running": fresh, "pid": hb.get("pid"), "heartbeat_age": hb_age, "version": hb.get("version") or ""},
        "task": tinfo if tinfo is not None else {"exists": False, "enabled": False, "exe": "", "unknown": True},
        "run_key": run_key_get(),
        "agent": agent,
        "update": {"ok": upd.get("ok"), "error": upd.get("error") or "", "files": upd.get("files") or [], "ts": upd.get("ts"),
                   "latest": latest, "latest_ts": state.get("latest_ts"), "newer": newer,
                   "pending": bool(state.get("pending_update")), "local": load_version()},
        "repair": repair,
        "diagnose": diag,
        "settings": _settings(),
        "log": _tail_log(8),
        "running": _proc_running("Drift.exe"),
    }


ACTIONS = {
    "diagnose": {"crack.diagnose_requested": 1},
    "agent": {"crack.agent_run_requested": 1},
    "update_check": {"crack.update_check_requested": 1},
    "update": {"crack.update_requested": 1},
    "repair": {"crack.repair_requested": 1},
    "start_watcher": {"crack.start_watcher_requested": 1},
    "uninstall": {"crack.keep_files": 0, "crack.uninstall_requested": 1},
    "uninstall_keep": {"crack.keep_files": 1, "crack.uninstall_requested": 1},
}


def do_action(name):
    name = (name or "").strip().lower()
    spec = ACTIONS.get(name)
    if not spec:
        return {"ok": False, "error": "unknown action", "actions": sorted(ACTIONS)}
    if not _update_settings(**spec):
        return {"ok": False, "error": "could not write settings"}
    extra = {}
    if name == "start_watcher":
        res = register_task()
        extra["start"] = res
        if not res.get("ok"):
            return {"ok": False, "error": "could not register the watcher", "start": res, "status": panel_status()}
    return {"ok": True, "action": name, "status": panel_status(), **extra}


def _load_or_make_token():
    try:
        if os.path.isfile(TOKEN_FILE):
            tok = open(TOKEN_FILE, "r", encoding="utf-8").read().strip()
            if len(tok) >= 16:
                return tok
    except Exception:
        pass
    tok = secrets.token_hex(16)
    _write_text(TOKEN_FILE, tok)
    return tok


def _panel_js():
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [
        os.path.join(WORK, "crack_ui.js"),
        os.path.join(BASE_DIR, "crack_ui.js"),
        os.path.join(here, "crack_ui.js"),
        os.path.join(os.path.dirname(here), "crack_ui.js"),
    ]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        cands.insert(0, os.path.join(meipass, "crack_ui.js"))
    for p in cands:
        if os.path.isfile(p):
            try:
                mt = os.path.getmtime(p)
                if _JS_CACHE["path"] == p and _JS_CACHE["mtime"] == mt and _JS_CACHE["text"] is not None:
                    return _JS_CACHE["text"]
                text = open(p, "r", encoding="utf-8").read()
                _JS_CACHE.update({"path": p, "mtime": mt, "text": text})
                return text
            except Exception:
                continue
    return ""


FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#0c0c0f"/>'
    '<path d="M9 7h7c6 0 9 3.6 9 9s-3 9-9 9H9V7zm5 4.5v9h2c2.6 0 4-1.5 4-4.5s-1.4-4.5-4-4.5h-2z" fill="#6ee7a0"/>'
    '</svg>'
)

PANEL_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Drift Crack</title>
<style>
:root{--color-bg-base:#0c0c0f;--color-bg-surface:#141419;--color-bg-elevated:#1d1d24;--color-border:#2a2a33;--color-text-primary:#f5f5f7;--color-text-secondary:#c7c7d0;--color-text-muted:#86868f;--color-success:#6ee7a0;--color-warning:#e8b45a;--color-danger:#e86464;--font-sans:"Segoe UI",system-ui,-apple-system,sans-serif;--font-mono:"Cascadia Mono",Consolas,monospace}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;background:var(--color-bg-base);color:var(--color-text-primary);font-family:var(--font-sans)}
body{background:radial-gradient(900px 500px at 85% -10%,rgba(110,231,160,.08),transparent 60%),radial-gradient(700px 400px at -10% 110%,rgba(232,180,90,.06),transparent 60%),var(--color-bg-base);min-height:100vh}
</style>
</head>
<body>
<div id="dc-root"></div>
<script src="/crack_ui.js"></script>
</body>
</html>
"""


def _make_handler(token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "DriftCrack/0.1"

        def log_message(self, fmt, *args):
            return

        def _send(self, code, body, ctype="application/json", extra=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(data)
            except Exception:
                pass

        def _host_ok(self):
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            return host in ("127.0.0.1", "localhost")

        def _token_ok(self, query):
            h = self.headers.get("X-Drift-Token") or ""
            if h and h == token:
                return True
            if (query.get("token") or [""])[0] == token:
                return True
            cookie = self.headers.get("Cookie") or ""
            for part in cookie.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "drift_token" and v == token:
                    return True
            return False

        def _origin_ok(self):
            origin = self.headers.get("Origin")
            if not origin:
                return True
            host = self.headers.get("Host") or ""
            port = self.server.server_port
            return origin in ("http://" + host, "http://127.0.0.1:%d" % port, "http://localhost:%d" % port)

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, json.dumps({"ok": False, "error": "bad host"}))
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            if u.path == "/favicon.ico":
                return self._send(200, FAVICON_SVG, "image/svg+xml")
            if u.path == "/":
                if not self._token_ok(q):
                    page = ("<!doctype html><meta charset=utf-8><title>Drift Crack</title>"
                            "<body style='background:#0c0c0f;color:#f5f5f7;font-family:Segoe UI,sans-serif;padding:40px'>"
                            "<h3>Drift Crack panel</h3><p>Open the panel from the Drift Crack shortcut or run DriftAutoPatch.exe --panel.</p></body>")
                    return self._send(403, page, "text/html; charset=utf-8")
                extra = {"Set-Cookie": "drift_token=%s; HttpOnly; SameSite=Strict; Path=/" % token} if q.get("token") else None
                return self._send(200, PANEL_HTML, "text/html; charset=utf-8", extra)
            if u.path == "/crack_ui.js":
                if not self._token_ok(q):
                    return self._send(403, "forbidden", "text/plain; charset=utf-8")
                js = _panel_js()
                if not js:
                    return self._send(404, "missing crack_ui.js", "text/plain; charset=utf-8")
                return self._send(200, js, "application/javascript; charset=utf-8")
            if u.path == "/status":
                if not self._token_ok(q):
                    return self._send(401, json.dumps({"ok": False, "error": "token required"}))
                try:
                    st = panel_status()
                except Exception as e:
                    st = {"ok": False, "error": str(e)[:160], "version": CRACK_VERSION}
                return self._send(200, json.dumps(st))
            return self._send(404, json.dumps({"ok": False, "error": "not found"}))

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, json.dumps({"ok": False, "error": "bad host"}))
            if not self._origin_ok():
                return self._send(403, json.dumps({"ok": False, "error": "bad origin"}))
            if (self.headers.get("X-Requested-With") or "") != "DriftCrack":
                return self._send(403, json.dumps({"ok": False, "error": "missing header"}))
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            if u.path != "/action":
                return self._send(404, json.dumps({"ok": False, "error": "not found"}))
            if not self._token_ok(q):
                return self._send(401, json.dumps({"ok": False, "error": "token required"}))
            name = (q.get("name") or [""])[0]
            if not name:
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    if 0 < n <= 4096:
                        body = json.loads(self.rfile.read(n).decode("utf-8"))
                        if isinstance(body, dict):
                            name = str(body.get("name") or "")
                except Exception:
                    name = ""
            try:
                res = do_action(name)
            except Exception as e:
                res = {"ok": False, "error": str(e)[:160]}
            return self._send(200 if res.get("ok") else 400, json.dumps(res))

    return Handler


class _PanelServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_panel_server(port=None, token=None):
    """Start the local panel server on 127.0.0.1. Returns (server, token)."""
    port = PANEL_PORT if port is None else int(port)
    token = token or _load_or_make_token()
    srv = _PanelServer(("127.0.0.1", port), _make_handler(token))
    t = threading.Thread(target=srv.serve_forever, name="drift-panel", daemon=True)
    t.start()
    return srv, token


def open_panel_in_browser():
    import webbrowser
    age = _heartbeat_age()
    if age is None or age >= 15:
        try:
            register_task()
        except Exception as e:
            log("open panel: watcher start failed: %s" % e)
    end = time.time() + 6
    tok = ""
    while time.time() < end:
        try:
            if os.path.isfile(TOKEN_FILE):
                tok = open(TOKEN_FILE, "r", encoding="utf-8").read().strip()
                if tok and _heartbeat_age() is not None and _heartbeat_age() < 20:
                    break
        except Exception:
            pass
        time.sleep(0.3)
    if not tok:
        tok = _load_or_make_token()
    url = "http://127.0.0.1:%d/?token=%s" % (PANEL_PORT, tok)
    try:
        webbrowser.open(url)
    except Exception as e:
        log("open panel failed: %s" % e)
    return url


def main():
    exe_path = os.path.join(INSTALL_DIR, "Drift.exe")
    once = False
    force_update = False
    do_uninst = False
    keep = False
    open_panel = False
    sandbox = False
    serve_only = False
    base_given = False
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--exe" and i + 1 < len(args):
            exe_path = args[i + 1]
            if exe_path.lower().endswith(".exe"):
                globals()["INSTALL_DIR"] = os.path.dirname(os.path.abspath(exe_path))
            i += 2
            continue
        if a == "--base" and i + 1 < len(args):
            set_base_dir(args[i + 1])
            exe_path = os.path.join(INSTALL_DIR, "Drift.exe")
            base_given = True
            i += 2
            continue
        if a == "--once":
            once = True
        elif a == "--update":
            force_update = True
        elif a == "--uninstall":
            do_uninst = True
        elif a == "--keep":
            keep = True
        elif a == "--panel":
            open_panel = True
        elif a == "--sandbox":
            sandbox = True
        elif a == "--keygate-serve":
            serve_only = True
        i += 1
    if serve_only:
        try:
            ensure_key_placeholder(BASE_DIR, logfn=log)
        except Exception:
            pass
        srv, info = keygate_start_server(auto_patch=True)
        if srv is None:
            log("keygate serve failed: %s" % json.dumps(info)[:300])
            return
        log("keygate serve started on %s:%s" % (getattr(srv, "host", "?"), getattr(srv, "port", "?")))
        while True:
            time.sleep(3600)
    if sandbox:
        if not base_given:
            log("--sandbox needs --base PATH")
            return
        globals()["SYSTEM_DISABLED"] = True
    if do_uninst:
        uninstall(keep_files=keep)
        return
    if open_panel:
        open_panel_in_browser()
        return
    if _uninstall_pending():
        log("uninstall requested; watcher stops")
        return
    try:
        ensure_key_placeholder(BASE_DIR, logfn=log)
    except Exception:
        pass
    if not once:
        mutex = single_instance()
        if mutex is None:
            return
    state = load_state()
    if force_update:
        state["update_check"] = 0
    if once:
        state = process_once(exe_path, state, force=True)
        state = self_update(state, force=force_update)
        state = agent_tick(state, force=True)
        _write_heartbeat(exe_path, state)
        return
    try:
        srv, token = start_panel_server()
        log("panel server on http://127.0.0.1:%d" % srv.server_address[1])
    except Exception as e:
        log("panel server failed: %s" % e)
    try:
        kg_res = keygate_autostart()
        log("keygate autostart ok=%s host=%s port=%s" % (kg_res.get("ok"), kg_res.get("host"), kg_res.get("port")))
    except Exception:
        log("keygate autostart error: " + traceback.format_exc().replace("\n", " | "))
    log("autopatch watcher started (base=%s)" % BASE_DIR)
    while True:
        try:
            if handle_requests(exe_path, state):
                return
            if _uninstall_pending():
                log("uninstall requested; watcher stops")
                return
            state = process_once(exe_path, state)
            if _settings().get("crack.auto_update") is not False:
                state = self_update(state)
            state = agent_tick(state)
            keygate_watch()
            _write_heartbeat(exe_path, state)
            if state.pop("restart", False):
                save_state(state)
                try:
                    ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(mutex))
                except Exception:
                    pass
                restart_watcher(exe_path)
                return
        except Exception:
            log("loop error: " + traceback.format_exc().replace("\n", " | "))
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
