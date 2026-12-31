#!/usr/bin/env python3
"""Drift Crack sandbox tests. Runs offline in temp folders and prints DRIFT REPO OK."""
import base64
import contextlib
import ctypes
import hashlib
import hmac
import io
import json
import os
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
INSTALLER_DIR = os.path.join(ROOT, "installer")
if INSTALLER_DIR not in sys.path:
    sys.path.insert(0, INSTALLER_DIR)

import drift_core as dc  # noqa: E402
import drift_autopatch as ap  # noqa: E402
import drift_keygate as kg  # noqa: E402
import DriftSetup as setup  # noqa: E402

REAL_CORE = ap._core
REAL_TEMP = os.environ.get("TEMP")
REAL_TMP = os.environ.get("TMP")


class Patched:
    def __init__(self, obj, **kw):
        self.obj = obj
        self.kw = kw
        self.old = {}

    def __enter__(self):
        for k, v in self.kw.items():
            self.old[k] = getattr(self.obj, k)
            setattr(self.obj, k, v)
        return self

    def __exit__(self, *a):
        for k, v in self.old.items():
            setattr(self.obj, k, v)
        return False


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeKey:
    def __init__(self, store, path):
        self.store = store
        self.path = path

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeWinreg:
    HKEY_CURRENT_USER = "HKCU"
    KEY_SET_VALUE = 2
    REG_SZ = 1
    REG_DWORD = 4

    def __init__(self):
        self.values = {}
        self.keys = set()

    def CreateKeyEx(self, root, path, reserved=0, access=0):
        self.keys.add(path)
        return _FakeKey(self, path)

    def OpenKey(self, root, path, reserved=0, access=0):
        has_val = any(p == path for (p, _n) in self.values)
        if path not in self.keys and not has_val:
            raise FileNotFoundError(path)
        return _FakeKey(self, path)

    def SetValueEx(self, key, name, reserved, typ, value):
        self.values[(key.path, name)] = value

    def QueryValueEx(self, key, name):
        k = (key.path, name)
        if k not in self.values:
            raise FileNotFoundError(name)
        return self.values[k], self.REG_SZ

    def DeleteValue(self, key, name):
        k = (key.path, name)
        if k not in self.values:
            raise FileNotFoundError(name)
        del self.values[k]

    def DeleteKey(self, root, path):
        if path not in self.keys and not any(p == path for (p, _n) in self.values):
            raise FileNotFoundError(path)
        for k in [k for k in self.values if k[0] == path]:
            del self.values[k]
        self.keys.discard(path)


def file_url(path):
    return Path(os.path.abspath(path)).as_uri()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def make_exe(tag):
    return (b"MZ fake drift exe " + tag.encode() + b" " + b"x" * 2048)


def make_zip(path, exe_bytes, release_json=None, imgui=None, extra=None, fonts=True):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("Drift.exe", exe_bytes)
        z.writestr("Drift.release.json", release_json if release_json is not None else json.dumps({"schema": 1, "product": "drift", "channel": "main", "version": "1.3.68", "file_sha256": sha(exe_bytes)}))
        if fonts:
            z.writestr("fonts/", b"")
            z.writestr("fonts/PlusJakartaSans-Regular.ttf", b"FONT-REGULAR")
            z.writestr("fonts/OFL-PlusJakartaSans.txt", b"OFL")
        z.writestr("imgui.ini", imgui if imgui is not None else "[Window][Debug##Default]\nPos=60,60\n")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return path


def fake_release(zip_path, exe_bytes, version="1.3.68", source="api"):
    return {
        "ok": True,
        "source": source,
        "version": version,
        "release_id": "a" * 32,
        "file_sha256": sha(exe_bytes),
        "zip_url": "file:///" + os.path.abspath(zip_path).replace("\\", "/"),
        "zip_sha256": dc.sha256_file(zip_path),
        "status": "up",
        "driftext": None,
        "active": None,
        "errors": [],
        "ts": time.time(),
    }


class Sandbox:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="drift-test-")
        self.base = os.path.join(self.root, "DriftExternal")
        self.work = os.path.join(self.base, "AutoPatch")
        self.config = os.path.join(self.base, "Config")
        self.install = os.path.join(self.base, "Drift")
        self.temp = os.path.join(self.root, "Temp")
        for d in (self.work, self.config, self.install, self.temp):
            os.makedirs(d, exist_ok=True)

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def reset(self):
        ap.set_base_dir(self.base)
        ap.CORE_CACHE.update({"path": None, "mtime": None, "mod": None})
        ap.KEYGATE_CACHE.update({"path": None, "mtime": None, "mod": None})
        ap._JS_CACHE.update({"path": None, "mtime": None, "text": None})
        ap._AGENT_CACHE.update({"procs": 0.0, "proc_names": set(), "task": 0.0, "task_info": None, "exe": None, "exe_key": None})
        ap._core = lambda: dc
        os.environ["TEMP"] = self.temp
        os.environ["TMP"] = self.temp


@contextlib.contextmanager
def sandbox():
    sb = Sandbox()
    old_core = ap._core
    try:
        sb.reset()
        yield sb
    finally:
        ap._core = old_core
        if REAL_TEMP is not None:
            os.environ["TEMP"] = REAL_TEMP
        if REAL_TMP is not None:
            os.environ["TMP"] = REAL_TMP
        shutil.rmtree(sb.root, ignore_errors=True)


def http_req(url, method="GET", headers=None, data=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_latest_release_parse():
    driftext = {"Version": "1.3.68", "Status": "up", "SupportedClientVers": "version-dad5a61e875c45b3"}
    active = {"release_id": "b" * 32, "version": "1.3.69", "channel": "main", "file_sha256": "c" * 64,
              "download_url": "https://example.com/Drift.zip"}

    def fetch_ok(url):
        if "driftext" in url:
            return driftext
        if "active-release" in url:
            return active
        raise OSError("unexpected url " + url)

    rel = dc.latest_release(fetch=fetch_ok)
    assert rel["ok"] is True and rel["source"] == "api", rel
    assert rel["version"] == "1.3.69" and rel["release_id"] == "b" * 32, rel
    assert rel["file_sha256"] == "c" * 64 and rel["zip_url"] == "https://example.com/Drift.zip", rel
    assert rel["zip_sha256"] == "" and rel["status"] == "up", rel
    assert rel["driftext"]["version"] == "1.3.68" and rel["active"]["version"] == "1.3.69", rel

    pinned_active = {"release_id": dc.RELEASE_ID, "version": dc.DRIFT_VERSION, "channel": "main",
                     "file_sha256": dc.EXPECTED_EXE_SHA256, "download_url": dc.OFFICIAL_ZIP_URL}

    def fetch_pinned(url):
        if "driftext" in url:
            return driftext
        return pinned_active

    rel = dc.latest_release(fetch=fetch_pinned)
    assert rel["zip_sha256"] == dc.EXPECTED_ZIP_SHA256, rel
    assert rel["zip_url"] == dc.OFFICIAL_ZIP_URL, rel

    def fetch_fail(url):
        raise OSError("offline")

    rel = dc.latest_release(fetch=fetch_fail)
    assert rel["source"] == "fallback" and rel["ok"] is False, rel
    assert rel["version"] == dc.DRIFT_VERSION and rel["file_sha256"] == dc.EXPECTED_EXE_SHA256, rel
    assert rel["zip_sha256"] == dc.EXPECTED_ZIP_SHA256 and rel["zip_url"] == dc.OFFICIAL_ZIP_URL, rel
    assert rel["errors"], rel

    def fetch_bad_active(url):
        if "driftext" in url:
            return driftext
        return {"release_id": "x", "version": "1.3.69", "channel": "beta", "file_sha256": "c" * 64, "download_url": ""}

    rel = dc.latest_release(fetch=fetch_bad_active)
    assert rel["source"] == "driftext" and rel["ok"] is True, rel
    assert rel["version"] == dc.DRIFT_VERSION and rel["file_sha256"] == dc.EXPECTED_EXE_SHA256, rel

    def fetch_active_only(url):
        if "driftext" in url:
            raise OSError("no driftext")
        return active

    rel = dc.latest_release(fetch=fetch_active_only)
    assert rel["source"] == "api" and rel["ok"] is True and rel["status"] == "", rel

    try:
        dc.parse_active_release({"release_id": "z" * 32, "version": "1", "channel": "main", "file_sha256": "a" * 64, "download_url": ""})
        raise AssertionError("bad release_id should fail")
    except ValueError:
        pass
    try:
        dc.parse_active_release({"release_id": "a" * 32, "version": "", "channel": "main", "file_sha256": "a" * 64, "download_url": ""})
        raise AssertionError("empty version should fail")
    except ValueError:
        pass
    try:
        dc.parse_active_release({"release_id": "a" * 32, "version": "1.0", "channel": "main", "file_sha256": "a" * 64, "download_url": "ftp://x"})
        raise AssertionError("bad url should fail")
    except ValueError:
        pass

    acc = dc.accepted_hashes({"file_sha256": "d" * 64, "version": "2.0.0", "source": "api"})
    assert "d" * 64 in acc and acc[dc.EXPECTED_EXE_SHA256] == dc.DRIFT_VERSION, acc
    acc2 = dc.accepted_hashes({"file_sha256": "d" * 64, "version": "2.0.0", "source": "fallback"})
    assert "d" * 64 not in acc2, acc2


def test_download_zip():
    with sandbox() as sb:
        src = sb.path("src.zip")
        data = b"hello drift zip " * 500
        with open(src, "wb") as f:
            f.write(data)
        good = sha(data)
        dest = sb.path("out", "Drift.zip")
        seen = []
        res = dc.download_zip(dest, file_url(src), sha256=good, progress=lambda d, t: seen.append((d, t)), retries=1)
        assert res["ok"] and res["sha256"] == good and res["size"] == len(data), res
        assert os.path.isfile(dest) and dc.sha256_file(dest) == good
        assert seen and seen[-1][0] == len(data), seen

        bad_dest = sb.path("out", "bad.zip")
        try:
            dc.download_zip(bad_dest, file_url(src), sha256="0" * 64, retries=1)
            raise AssertionError("bad sha should fail")
        except ValueError as e:
            assert "sha256 mismatch" in str(e), e
        assert not os.path.exists(bad_dest) and not os.path.exists(bad_dest + ".part")

        try:
            dc.download_zip(sb.path("out", "missing.zip"), file_url(sb.path("nope.zip")), retries=1)
            raise AssertionError("missing file should fail")
        except RuntimeError:
            pass

        assert dc.sha256_bytes(data) == good


def test_safe_extract():
    with sandbox() as sb:
        good_zip = sb.path("good.zip")
        make_zip(good_zip, make_exe("one"))
        dest = sb.path("extract1")
        files = dc.safe_extract(good_zip, dest)
        assert "Drift.exe" in files and "fonts/PlusJakartaSans-Regular.ttf" in files and "imgui.ini" in files, files
        assert os.path.isfile(os.path.join(dest, "Drift.exe"))
        assert os.path.isfile(os.path.join(dest, "fonts", "PlusJakartaSans-Regular.ttf"))

        with open(os.path.join(dest, "imgui.ini"), "w", encoding="utf-8") as f:
            f.write("KEEP ME\n")
        files2 = dc.safe_extract(good_zip, dest, overwrite_imgui=False)
        assert "imgui.ini" not in files2, files2
        assert open(os.path.join(dest, "imgui.ini"), encoding="utf-8").read() == "KEEP ME\n"
        dc.safe_extract(good_zip, dest, overwrite_imgui=True)
        assert "KEEP ME" not in open(os.path.join(dest, "imgui.ini"), encoding="utf-8").read()

        bad_cases = [
            ("../Drift.exe", b"x"),
            ("fonts/../../Drift.exe", b"x"),
            ("/Drift.exe", b"x"),
            ("..\\Drift.exe", b"x"),
            ("fonts\\..\\..\\Drift.exe", b"x"),
            ("other.exe", b"x"),
            ("fonts/extra.ttf", b"x"),
            ("C:/Drift.exe", b"x"),
        ]
        for idx, (name, data) in enumerate(bad_cases):
            zp = sb.path("bad%d.zip" % idx)
            with zipfile.ZipFile(zp, "w") as z:
                z.writestr("Drift.exe", make_exe("x"))
                zi = zipfile.ZipInfo(name.replace("\\", "/"))
                zi.filename = name
                z.writestr(zi, data)
            out = sb.path("badout%d" % idx)
            try:
                dc.safe_extract(zp, out)
                raise AssertionError("unsafe zip should fail: " + name)
            except ValueError:
                pass
            assert not os.path.exists(sb.path("Drift.exe")), "traversal wrote outside dest: " + name
            assert not os.path.exists(sb.path("evil.txt"))

        dup = sb.path("dup.zip")
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(dup, "w") as z:
                z.writestr("Drift.exe", make_exe("a"))
                z.writestr("Drift.exe", make_exe("b"))
        try:
            dc.safe_extract(dup, sb.path("dupout"))
            raise AssertionError("duplicate entry should fail")
        except ValueError:
            pass

        sym = sb.path("sym.zip")
        with zipfile.ZipFile(sym, "w") as z:
            zi = zipfile.ZipInfo("Drift.exe")
            zi.external_attr = (0o120777 << 16)
            z.writestr(zi, b"link")
        try:
            dc.safe_extract(sym, sb.path("symout"))
            raise AssertionError("symlink entry should fail")
        except ValueError:
            pass

        bad_dir = sb.path("baddir.zip")
        with zipfile.ZipFile(bad_dir, "w") as z:
            z.writestr("Drift.exe", make_exe("a"))
            z.writestr("evil/", b"")
        try:
            dc.safe_extract(bad_dir, sb.path("baddirout"))
            raise AssertionError("unexpected dir should fail")
        except ValueError:
            pass


def test_verify_and_apply():
    with sandbox() as sb:
        v = dc.verify_drift(sb.install)
        assert v["ok"] is False and v["exists"] is False and "missing" in v["reason"], v

        exe1 = make_exe("v1")
        exe2 = make_exe("v2")
        s1, s2 = sha(exe1), sha(exe2)
        with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
            f.write(exe1)
        v = dc.verify_drift(sb.install, accepted={s1: "1.3.68"})
        assert v["ok"] is True and v["version"] == "1.3.68" and v["sha256"] == s1, v
        v = dc.verify_drift(sb.install)
        assert v["ok"] is False and v["exists"] is True and "accepted" in v["reason"], v
        with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
            f.write(b"tampered")
        v = dc.verify_drift(sb.install, accepted={s1: "1.3.68"})
        assert v["ok"] is False and v["exists"] is True, v

        os.remove(os.path.join(sb.install, "Drift.exe"))
        with open(os.path.join(sb.install, "imgui.ini"), "w", encoding="utf-8") as f:
            f.write("USER INI\n")
        z1 = make_zip(sb.path("v1.zip"), exe1)
        res = dc.apply_release(z1, sb.install, expected_exe_sha=s1, accepted={s1: "1.3.68"})
        assert res["ok"] and res["sha256"] == s1 and res["version"] == "1.3.68", res
        assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe1
        assert open(os.path.join(sb.install, "imgui.ini"), encoding="utf-8").read() == "USER INI\n"
        assert os.path.isfile(os.path.join(sb.install, "fonts", "PlusJakartaSans-Regular.ttf"))

        z2 = make_zip(sb.path("v2.zip"), exe2)
        try:
            dc.apply_release(z2, sb.install, expected_exe_sha="0" * 64, accepted={s2: "1.3.69"})
            raise AssertionError("wrong expected sha should fail")
        except ValueError as e:
            assert "sha256 mismatch" in str(e), e
        assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe1

        res = dc.apply_release(z2, sb.install, expected_exe_sha=s2, accepted={s2: "1.3.69"})
        assert res["ok"] and res["version"] == "1.3.69"
        assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe2

        z3 = sb.path("noexe.zip")
        with zipfile.ZipFile(z3, "w") as z:
            z.writestr("fonts/PlusJakartaSans-Regular.ttf", b"F")
        try:
            dc.apply_release(z3, sb.install, expected_exe_sha=s2)
            raise AssertionError("zip without Drift.exe should fail")
        except ValueError as e:
            assert "no Drift.exe" in str(e), e
        assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe2

        p = sb.path("atomic.json")
        dc.write_json_atomic(p, {"a": 1})
        assert dc.read_json(p) == {"a": 1}
        assert dc.read_json(sb.path("nope.json"), {"d": 2}) == {"d": 2}

        calls = []

        class FakeP:
            pass

        def fake_popen(args, **kw):
            calls.append((args, kw))
            return FakeP()

        with Patched(dc.subprocess, Popen=fake_popen):
            dc.launch_drift(sb.install)
        assert calls and calls[0][0] == [os.path.join(sb.install, "Drift.exe")], calls
        assert calls[0][1].get("cwd") == sb.install and "creationflags" not in calls[0][1], calls

        try:
            dc.launch_drift(sb.path("NoDrift"))
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("launch_drift should fail when Drift.exe is missing")


def test_installer_sandbox():
    with sandbox() as sb:
        exe = make_exe("setup1")
        z = make_zip(sb.path("setup1.zip"), exe)
        rel = fake_release(z, exe, version="1.3.68")
        lines = []
        res = setup.install(base=sb.base, log=lines.append, system=False, zip_path=z, release=rel)
        assert res["ok"] is True, (res, lines)
        assert res["version"] == "1.3.68" and res["sha256"] == sha(exe), res
        assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe
        assert os.path.isfile(os.path.join(sb.config, "drift-install.json"))
        info = dc.read_json(os.path.join(sb.config, "drift-install.json"))
        assert info["version"] == "1.3.68" and info["sha256"] == sha(exe), info
        for name in ("drift_autopatch.py", "drift_core.py", "crack_ui.js"):
            assert os.path.isfile(os.path.join(sb.work, name)), name
        assert res["autopatch"]["system"] is False and res["autopatch"]["how"] == "skipped", res["autopatch"]

        lines2 = []
        res2 = setup.repair(base=sb.base, log=lines2.append, system=False, zip_path=z, release=rel)
        assert res2["ok"] is True, (res2, lines2)
        assert any("Repairing" in x for x in lines2), lines2

        lines3 = []
        res3 = setup.install(base=sb.path("badbase"), log=lines3.append, system=False, zip_path=sb.path("missing.zip"), release=rel)
        assert res3["ok"] is False and res3["error"], res3

        exe_old = make_exe("setup_old")
        with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
            f.write(exe_old)
        res4 = setup.install(base=sb.base, log=lambda m: None, system=False, zip_path=z, release=rel)
        assert res4["ok"] is True and open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe, res4

        tdir = sb.path("testrun")
        old_env = (os.environ.get("DRIFT_TEST_ZIP"), os.environ.get("DRIFT_TEST_EXE_SHA"), os.environ.get("DRIFT_TEST_ZIP_SHA"))
        os.environ["DRIFT_TEST_ZIP"] = z
        os.environ["DRIFT_TEST_EXE_SHA"] = sha(exe)
        os.environ["DRIFT_TEST_ZIP_SHA"] = dc.sha256_file(z)
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                rc = setup.run_test(tdir)
        finally:
            for k, v in zip(("DRIFT_TEST_ZIP", "DRIFT_TEST_EXE_SHA", "DRIFT_TEST_ZIP_SHA"), old_env):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        assert rc == 0, (rc, buf.getvalue())
        out = dc.read_json(os.path.join(tdir, "_test", "result.json"))
        assert out["ok"] is True and out["install"]["ok"] and out["repair"]["ok"], out
        assert open(os.path.join(tdir, "Drift", "Drift.exe"), "rb").read() == exe

        fake = FakeWinreg()
        with Patched(setup, _winreg_mod=lambda: fake):
            assert setup.run_key_set('"x.exe" --exe "y.exe"') is True
            assert setup.uninstall_reg_set(sb.base, sb.install) is True
            vals = fake.values
            assert any("Run" in p and n == "DriftAutoPatch" for (p, n) in vals), vals
            assert any("Uninstall\\DriftCrack" in p and n == "UninstallString" for (p, n) in vals), vals
            un = [v for (p, n), v in vals.items() if "Uninstall\\DriftCrack" in p and n == "UninstallString"][0]
            assert '--base "%s"' % sb.base in un and "--uninstall" in un, un


def test_process_once():
    with sandbox() as sb:
        exe1 = make_exe("p1")
        exe2 = make_exe("p2")
        z1 = make_zip(sb.path("p1.zip"), exe1)
        z2 = make_zip(sb.path("p2.zip"), exe2)
        rel1 = fake_release(z1, exe1, version="1.3.68")
        rel2 = fake_release(z2, exe2, version="1.3.69")
        calls = {"install": 0}
        real_install = ap._install_release

        def counting_install(rel, force_download=False):
            calls["install"] += 1
            return real_install(rel, force_download=force_download)

        state = {}
        pinned = {sha(exe1): "1.3.68"}
        with Patched(dc, ACCEPTED_DRIFT_SHAS=pinned, latest_release=lambda: rel1), Patched(ap, _proc_running=lambda n: False, _install_release=counting_install):
            state = ap.process_once(None, state)
            assert state["installed"] is True and state["version"] == "1.3.68", state
            assert calls["install"] == 1, calls
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe1
            assert os.path.isfile(os.path.join(sb.config, "drift-install.json"))

            state = ap.process_once(None, state)
            assert calls["install"] == 1, calls

            state["release_check"] = 0
            state = ap.process_once(None, state)
            assert calls["install"] == 1, calls

        state["release_check"] = 0
        with Patched(dc, ACCEPTED_DRIFT_SHAS=pinned, latest_release=lambda: rel2), Patched(ap, _proc_running=lambda n: True, _install_release=counting_install):
            state = ap.process_once(None, state)
            assert calls["install"] == 1, calls
            assert state["drift_pending"] and state["drift_pending"]["why"] == "stale", state
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe1

        state["release_check"] = 0
        with Patched(dc, ACCEPTED_DRIFT_SHAS=pinned, latest_release=lambda: rel2), Patched(ap, _proc_running=lambda n: False, _install_release=counting_install):
            state = ap.process_once(None, state)
            assert calls["install"] == 2, calls
            assert state["installed"] is True and state["version"] == "1.3.69", state
            assert not state.get("drift_pending"), state
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe2

            with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
                f.write(b"broken exe")
            state["release_check"] = 0
            state = ap.process_once(None, state)
            assert calls["install"] == 3, calls
            assert state["installed"] is True and state["version"] == "1.3.69", state
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe2

            os.remove(os.path.join(sb.install, "Drift.exe"))
            state["release_check"] = 0
            state = ap.process_once(None, state)
            assert calls["install"] == 4 and state["installed"] is True, (calls, state)


def test_self_update():
    with sandbox() as sb:
        remote = sb.path("remote")
        os.makedirs(remote, exist_ok=True)
        for name in ap.UPDATE_FILES:
            with open(os.path.join(sb.work, name), "w", encoding="utf-8") as f:
                f.write("v1 " + name)
            with open(os.path.join(remote, name), "w", encoding="utf-8") as f:
                f.write("v2 " + name)

        def write_manifest(version, files):
            p = sb.path("version.json")
            dc.write_json_atomic(p, {"version": version, "files": files})
            return file_url(p)

        files_v2 = {}
        for name in ap.UPDATE_FILES:
            rp = os.path.join(remote, name)
            files_v2[name] = {"sha256": dc.sha256_file(rp), "size": os.path.getsize(rp), "url": file_url(rp)}
        manifest_url = write_manifest("0.2.0", files_v2)
        state = {}
        with Patched(ap, UPDATE_MANIFEST=manifest_url):
            state = ap.self_update(state)
            assert state["update"]["ok"] is True, state
            assert state["update"]["files"] and len(state["update"]["files"]) == len(ap.UPDATE_FILES), state["update"]
            assert ap.load_version() == "0.2.0", ap.load_version()
            assert not state.get("pending_update"), state
            assert state.get("restart") is True, state
            for name in ap.UPDATE_FILES:
                assert open(os.path.join(sb.work, name), encoding="utf-8").read() == "v2 " + name

            # broken manifest: update_check is not set
            state["update_check"] = 0
            with Patched(ap, UPDATE_MANIFEST=file_url(sb.path("nope.json"))):
                state = ap.self_update(state)
            assert state["update"]["ok"] is False and state["update"]["error"].startswith("version.json"), state["update"]
            assert state.get("update_check") == 0, state

            # pending (bad sha in manifest): version is not saved; Update now re-reads the manifest
            for name in ap.UPDATE_FILES:
                with open(os.path.join(remote, name), "w", encoding="utf-8") as f:
                    f.write("v3 " + name)
            files_v3 = {}
            for name in ap.UPDATE_FILES:
                rp = os.path.join(remote, name)
                files_v3[name] = {"sha256": dc.sha256_file(rp), "size": os.path.getsize(rp), "url": file_url(rp)}
            files_v3_bad = {k: dict(v) for k, v in files_v3.items()}
            files_v3_bad["crack_ui.js"]["sha256"] = "0" * 64
            manifest_url = write_manifest("0.3.0", files_v3_bad)
            state.pop("restart", None)
            state["update_check"] = 0
            with Patched(ap, UPDATE_MANIFEST=manifest_url):
                state = ap.self_update(state, force=True)
                assert state["update"]["ok"] is False and "crack_ui.js" in state["update"]["error"], state["update"]
                assert ap.load_version() == "0.2.0", ap.load_version()
                pend = state.get("pending_update")
                assert pend and pend["pending"] == ["crack_ui.js"] and pend["version"] == "0.3.0", pend
                assert pend["tries"]["crack_ui.js"] == 1, pend
                assert pend["next_try"] - time.time() > 60, pend
                assert open(os.path.join(sb.work, "drift_core.py"), encoding="utf-8").read() == "v3 drift_core.py"
                assert open(os.path.join(sb.work, "crack_ui.js"), encoding="utf-8").read() == "v2 crack_ui.js"

                # fixed manifest + Update now (force) commits the whole update
                manifest_url = write_manifest("0.3.0", files_v3)
                state = ap.self_update(state, force=True)
                assert state["update"]["ok"] is True and ap.load_version() == "0.3.0", state
                assert not state.get("pending_update"), state
                assert open(os.path.join(sb.work, "crack_ui.js"), encoding="utf-8").read() == "v3 crack_ui.js"

            # pending (missing file): retry after next_try downloads it and commits
            for name in ap.UPDATE_FILES:
                with open(os.path.join(remote, name), "w", encoding="utf-8") as f:
                    f.write("v4 " + name)
            files_v4 = {}
            for name in ap.UPDATE_FILES:
                rp = os.path.join(remote, name)
                files_v4[name] = {"sha256": dc.sha256_file(rp), "size": os.path.getsize(rp), "url": file_url(rp)}
            late = os.path.join(remote, "crack_ui.js")
            late_bytes = open(late, "rb").read()
            os.remove(late)
            manifest_url = write_manifest("0.3.1", files_v4)
            state["update_check"] = 0
            with Patched(ap, UPDATE_MANIFEST=manifest_url):
                state = ap.self_update(state, force=True)
                assert state["update"]["ok"] is False and "crack_ui.js" in state["update"]["error"], state["update"]
                assert ap.load_version() == "0.3.0", ap.load_version()
                with open(late, "wb") as f:
                    f.write(late_bytes)
                state["pending_update"]["next_try"] = 0
                state = ap.self_update(state)
                assert state["update"]["ok"] is True and ap.load_version() == "0.3.1", state
                assert not state.get("pending_update"), state
                assert open(os.path.join(sb.work, "crack_ui.js"), encoding="utf-8").read() == "v4 crack_ui.js"

                # retry limit -> gives up and waits UPDATE_EVERY
                state["update_check"] = 0
                files_bad = {k: dict(v) for k, v in files_v4.items()}
                files_bad["drift_core.py"] = dict(files_v4["drift_core.py"], sha256="f" * 64)
                manifest_url = write_manifest("0.4.0", files_bad)
                state = ap.self_update(state, force=True)
                assert state["pending_update"]["tries"]["drift_core.py"] == 1, state["pending_update"]
                for _ in range(2):
                    state["pending_update"]["next_try"] = 0
                    state = ap.self_update(state)
                assert state["pending_update"]["tries"]["drift_core.py"] == 3, state["pending_update"]
                state["pending_update"]["next_try"] = 0
                state = ap.self_update(state)
                pend = state["pending_update"]
                assert "gave up" in pend["errors"]["drift_core.py"], pend
                assert pend["next_try"] - time.time() > 3000, pend
                assert ap.load_version() == "0.3.1", ap.load_version()

            # check_only sets latest and update_check
            state.pop("pending_update", None)
            state["update_check"] = 0
            manifest_url = write_manifest("0.3.1", files_v4)
            with Patched(ap, UPDATE_MANIFEST=manifest_url):
                state = ap.self_update(state, check_only=True)
                assert state["latest"] == "0.3.1" and state["update_check"] > 0, state

        # _replace_file keeps the old file when the swap fails
        dst = sb.path("swap.bin")
        with open(dst, "wb") as f:
            f.write(b"OLD")
        real_replace = os.replace

        def fail_replace(a, b):
            raise PermissionError("locked")

        with Patched(ap.os, replace=fail_replace):
            try:
                ap._replace_file(dst, b"NEW")
                raise AssertionError("replace should fail")
            except PermissionError:
                pass
        assert open(dst, "rb").read() == b"OLD", open(dst, "rb").read()
        assert not os.path.exists(dst + ".new") and not os.path.exists(dst + ".old")

        # _replace_file uses the rename trick when the file is locked once
        mode = {"n": 0}

        def replace_once(a, b):
            mode["n"] += 1
            if mode["n"] == 1:
                raise PermissionError("locked")
            return real_replace(a, b)

        with Patched(ap.os, replace=replace_once):
            ap._replace_file(dst, b"NEW")
        assert open(dst, "rb").read() == b"NEW"
        assert not os.path.exists(dst + ".old")


def test_agent_cases():
    with sandbox() as sb:
        exe1 = make_exe("a1")
        exe2 = make_exe("a2")
        z1 = make_zip(sb.path("a1.zip"), exe1)
        z2 = make_zip(sb.path("a2.zip"), exe2)
        rel1 = fake_release(z1, exe1, version="1.3.68")
        rel2 = fake_release(z2, exe2, version="1.3.69")
        task = {"info": {"exists": True, "enabled": True, "exe": "", "action": ""}, "reg_calls": 0, "reg_ok": True}

        def fake_task_info(force=False):
            return task["info"]

        def fake_register(exe_path=None):
            task["reg_calls"] += 1
            if task["reg_ok"]:
                task["info"] = {"exists": True, "enabled": True, "exe": "", "action": ""}
                return {"ok": True, "how": "task", "started": True}
            return {"ok": False, "how": "none", "started": False}

        def fake_self_update(state, check_only=False, force=False):
            state["update"] = {"ok": True, "error": "", "files": ["drift_core.py"], "ts": time.time()}
            state.pop("pending_update", None)
            return state

        state = {"release": rel1, "release_check": time.time()}
        pinned = {sha(exe1): "1.3.68", sha(exe2): "1.3.69"}
        with Patched(dc, ACCEPTED_DRIFT_SHAS=pinned),              Patched(ap, _proc_running=lambda n: False, _agent_running=lambda n: False, _agent_task_info=fake_task_info,
                     run_key_get=lambda: "", register_task=fake_register, self_update=fake_self_update):
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "fixed" and rep["case"] == "drift_missing", rep
            assert rep["fixed"][0]["id"] == "drift_missing" and rep["fixed"][0]["fix"] == "install_drift", rep["fixed"]
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe1
            mem = dc.read_json(ap.AGENT_MEMORY_FILE)
            assert mem["cases"]["drift_missing"]["fixes"]["install_drift"]["ok"] == 1, mem

            state["release"] = rel2
            state["release_check"] = time.time()
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "fixed" and rep["case"] == "drift_stale", rep
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe2
            assert dc.read_json(ap.AGENT_FILE)["fixed"][0]["fix"] == "update_drift", rep

            with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
                f.write(b"corrupt")
            ap._AGENT_CACHE["exe_key"] = None
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "fixed" and rep["case"] == "drift_hash_bad", rep
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe2

            task["info"] = {"exists": False, "enabled": False, "exe": "", "action": ""}
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "fixed" and rep["case"] == "watcher_task_missing", rep
            assert task["reg_calls"] == 1, task
            mem = dc.read_json(ap.AGENT_MEMORY_FILE)
            assert mem["cases"]["watcher_task_missing"]["fixes"]["task_fix"]["ctx"]["missing"]["ok"] == 1, mem

            # a task with no repetition (ONLOGON only) is broken too and re-registered
            mem = ap._agent_mem_load()
            mem["cases"]["watcher_task_missing"]["cooldown_until"] = 0
            ap._agent_mem_save(mem)
            task["info"] = {"exists": True, "enabled": True, "exe": "", "action": "", "repeat_missing": True}
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "fixed" and rep["case"] == "watcher_task_missing", rep
            assert task["reg_calls"] == 2, task
            mem = dc.read_json(ap.AGENT_MEMORY_FILE)
            assert mem["cases"]["watcher_task_missing"]["fixes"]["task_fix"]["ctx"]["no_repeat"]["ok"] == 1, mem

            mei = os.path.join(sb.temp, "_MEI99999")
            os.makedirs(mei, exist_ok=True)
            with open(os.path.join(mei, "x.txt"), "w") as f:
                f.write("x")
            old = time.time() - 7200
            os.utime(mei, (old, old))
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "fixed" and rep["case"] == "mei_leftovers", rep
            assert not os.path.isdir(mei)

            state["update"] = {"ok": False, "error": "drift_core.py (sha mismatch)", "files": ["drift_core.py"], "ts": time.time()}
            state["update_check"] = 0
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "fixed" and rep["case"] == "update_failed", rep
            assert state["update"]["ok"] is True

            # learning: a fix that fails twice is dropped and the case needs manual help
            task["info"] = {"exists": False, "enabled": False, "exe": "", "action": ""}
            task["reg_ok"] = False
            mem = ap._agent_mem_load()
            mem["cases"].pop("watcher_task_missing", None)
            ap._agent_mem_save(mem)
            state = ap.agent_tick(state, force=True)
            mem = ap._agent_mem_load()
            assert mem["cases"]["watcher_task_missing"]["fixes"]["task_fix"]["fail"] == 1, mem
            assert mem["cases"]["watcher_task_missing"]["fixes"]["task_fix"]["streak"] == 1, mem
            mem["cases"]["watcher_task_missing"]["cooldown_until"] = 0
            ap._agent_mem_save(mem)
            state = ap.agent_tick(state, force=True)
            mem = ap._agent_mem_load()
            c = mem["cases"]["watcher_task_missing"]
            assert c["fixes"]["task_fix"]["fail"] == 2 and c["fixes"]["task_fix"]["streak"] == 2, c
            assert c.get("manual") is True and c.get("skip_until", 0) > time.time() + 3000, c
            assert ap._agent_pick(mem, "watcher_task_missing", ["task_fix"], "missing") == []
            state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            assert rep["status"] == "manual" and "needs a manual fix" in rep["summary"], rep
            ap._reset_agent_memory()
            mem = ap._agent_mem_load()
            assert ap._agent_pick(mem, "watcher_task_missing", ["task_fix"], "missing") == ["task_fix"]
            assert mem["cases"]["watcher_task_missing"]["fixes"]["task_fix"]["fail"] == 2, mem

            # pending Drift update while Drift is open is reported, not forced
            task["info"] = {"exists": True, "enabled": True, "exe": "", "action": ""}
            task["reg_ok"] = True
            rel3 = fake_release(make_zip(sb.path("a3.zip"), make_exe("a3")), make_exe("a3"), version="1.3.70")
            state["release"] = rel3
            state["release_check"] = time.time()
            state["drift_pending"] = {"version": "1.3.70", "why": "stale", "ts": time.time()}
            with Patched(ap, _agent_running=lambda n: True):
                state = ap.agent_tick(state, force=True)
            rep = dc.read_json(ap.AGENT_FILE)
            ids = [c["id"] for c in rep["cases"]]
            assert "drift_stale" in ids and "drift_pending" in ids, rep["cases"]
            assert open(os.path.join(sb.install, "Drift.exe"), "rb").read() == exe2


def test_repair_and_requests():
    with sandbox() as sb:
        exe1 = make_exe("r1")
        z1 = make_zip(sb.path("r1.zip"), exe1)
        rel1 = fake_release(z1, exe1, version="1.3.68")
        fake = FakeWinreg()
        calls = {"schtasks": [], "run_key": [], "uninst_set": 0, "uninst_del": 0, "register": 0, "update": [], "agent": [], "defender": 0}

        def fake_schtasks(args):
            calls["schtasks"].append(list(args))
            return FakeProc(0)

        def fake_make_shortcut(lnk_path, target, workdir, icon, desc="Open Drift"):
            os.makedirs(os.path.dirname(lnk_path), exist_ok=True)
            with open(lnk_path, "w", encoding="utf-8") as f:
                f.write(target)
            return True

        def fake_register(exe_path=None):
            calls["register"] += 1
            return {"ok": True, "how": "task", "started": True}

        def fake_self_update(state, check_only=False, force=False):
            calls["update"].append({"check_only": check_only, "force": force})
            state["update"] = {"ok": True, "error": "", "files": [], "ts": time.time()}
            state["latest"] = ap.load_version()
            return state

        def fake_agent_tick(state, force=False):
            calls["agent"].append(bool(force))
            state["agent"] = {"status": "ok", "summary": "all good", "ts": time.time()}
            dc.write_json_atomic(ap.AGENT_FILE, {"ts": time.time(), "version": ap.CRACK_VERSION, "status": "ok", "summary": "all good", "cases": [], "fixed": [], "history": [], "checks": 20, "fixes": 0, "learned": {}, "memory": {}})
            return state

        def fake_defender(folder, log=None, run=None):
            calls["defender"] += 1
            return {"ok": True, "skipped": "already_excluded"}

        desk = sb.path("Desktop", "Drift.lnk")
        start = sb.path("Start", "Drift.lnk")
        state = {}
        with Patched(ap, _proc_running=lambda n: False, _agent_running=lambda n: False,
                     _schtasks=fake_schtasks, _winreg_mod=lambda: fake, register_task=fake_register,
                     _make_shortcut=fake_make_shortcut, shortcut_paths=lambda: (desk, start),
                     _agent_task_info=lambda force=False: {"exists": True, "enabled": True, "exe": "", "action": ""},
                     hosts_remove_keygate=lambda: True, _stop_watchers=lambda base=None: ([], []),
                     self_update=fake_self_update, agent_tick=fake_agent_tick), \
             Patched(dc, latest_release=lambda: rel1, ensure_defender_exclusion=fake_defender):
            state = ap.repair_all(None, state)
            rep = dc.read_json(ap.REPAIR_FILE)
            names = [s["name"] for s in rep["steps"]]
            assert rep["state"] == "done" and rep["ok"] is True, rep
            assert names == ["release", "install", "verify", "cleanup_old", "shortcuts", "watcher_task", "uninstall_info", "agent", "defender"], names
            assert os.path.isfile(desk) and os.path.isfile(start), (desk, start)
            assert calls["register"] >= 1 and calls["defender"] == 1, calls
            assert state["installed"] is True

            # repair_requested
            ap._update_settings(**{"crack.repair_requested": 1})
            exited = ap.handle_requests(None, state)
            assert exited is False
            assert ap._settings().get("crack.repair_requested") == 0
            assert dc.read_json(ap.REPAIR_FILE)["ok"] is True

            # diagnose_requested
            ap._write_heartbeat(os.path.join(sb.install, "Drift.exe"), state)
            ap._update_settings(**{"crack.diagnose_requested": 1})
            exited = ap.handle_requests(None, state)
            assert exited is False
            diag = dc.read_json(ap.DIAGNOSE_FILE)
            assert diag["ok"] is True and diag["lines"] and diag["summary"] == "all good", diag
            labels = [x["label"] for x in diag["lines"]]
            for want in ("Crack", "Drift", "Release", "Watcher", "Task", "Agent", "Update", "Repair"):
                assert want in labels, labels
            assert ap._settings().get("crack.diagnose_requested") == 0

            # start_watcher_requested
            n0 = calls["register"]
            ap._update_settings(**{"crack.start_watcher_requested": 1})
            ap.handle_requests(None, state)
            assert calls["register"] == n0 + 1 and ap._settings().get("crack.start_watcher_requested") == 0

            # update_check_requested
            ap._update_settings(**{"crack.update_check_requested": 1})
            ap.handle_requests(None, state)
            assert calls["update"] and calls["update"][-1]["check_only"] is True, calls["update"]
            assert ap._settings().get("crack.update_check_requested") == 0

            # agent_run_requested
            ap._update_settings(**{"crack.agent_run_requested": 1})
            ap.handle_requests(None, state)
            assert calls["agent"] and calls["agent"][-1] is True, calls["agent"]
            assert ap._settings().get("crack.agent_run_requested") == 0

            # Run key helpers with fake winreg
            val = '"C:\\x\\DriftAutoPatch.exe" --exe "C:\\x\\Drift.exe"'
            assert ap.run_key_set(val) is True and ap.run_key_get() == val
            assert ap.uninstall_reg_set(sb.base, sb.install) is True
            assert "--uninstall" in ap.uninstall_reg_get() and "drift_autopatch.py" in ap.uninstall_reg_get()
            assert '--base "%s"' % sb.base in ap.uninstall_reg_get(), ap.uninstall_reg_get()
            assert ap.uninstall_reg_delete() is True and ap.uninstall_reg_get() == ""

            # uninstall keep files: removes task, Run key, shortcuts and uninstall key
            assert ap.run_key_set(val) is True
            assert ap.uninstall_reg_set(sb.base, sb.install) is True
            ap._update_settings(**{"crack.uninstall_requested": 1, "crack.keep_files": 1})
            exited = ap.handle_requests(None, state)
            assert exited is True
            assert ap.run_key_get() == "", ap.run_key_get()
            assert ap.uninstall_reg_get() == ""
            assert any("/Delete" in a for a in calls["schtasks"]), calls["schtasks"]
            assert not os.path.exists(desk) and not os.path.exists(start)
            assert os.path.isdir(sb.install) and os.path.isfile(os.path.join(sb.install, "Drift.exe"))
            assert ap._settings().get("crack.uninstall_requested") == 0

            # uninstall everything: removes files too
            ap._update_settings(**{"crack.uninstall_requested": 1, "crack.keep_files": 0})
            exited = ap.handle_requests(None, state)
            assert exited is True
            assert not os.path.exists(sb.install) and not os.path.exists(sb.work) and not os.path.exists(sb.config), os.listdir(sb.base) if os.path.isdir(sb.base) else "gone"


def test_panel_api():
    with sandbox() as sb:
        exe1 = make_exe("ui1")
        z1 = make_zip(sb.path("ui1.zip"), exe1)
        rel1 = fake_release(z1, exe1, version="1.3.68")
        shutil.copyfile(os.path.join(ROOT, "crack_ui.js"), os.path.join(sb.work, "crack_ui.js"))
        fake = FakeWinreg()
        token = "testtoken1234567890abcdef"
        state = {}
        desk = sb.path("Desktop", "Drift.lnk")
        start = sb.path("Start", "Drift.lnk")

        def fake_make_shortcut(lnk_path, target, workdir, icon, desc="Open Drift"):
            os.makedirs(os.path.dirname(lnk_path), exist_ok=True)
            with open(lnk_path, "w", encoding="utf-8") as f:
                f.write(target)
            return True

        with Patched(ap, _proc_running=lambda n: False, _agent_running=lambda n: False, _winreg_mod=lambda: fake,
                     _schtasks=lambda args: FakeProc(0), _make_shortcut=fake_make_shortcut,
                     shortcut_paths=lambda: (desk, start),
                     uninstall_reg_set=lambda base=None, install_dir=None: True,
                     uninstall_reg_delete=lambda: True, uninstall_reg_get=lambda: '"x" --uninstall',
                     hosts_remove_keygate=lambda: True, _stop_watchers=lambda base=None: ([], []),
                     _agent_task_info=lambda force=False: {"exists": True, "enabled": True, "exe": "", "action": ""},
                     register_task=lambda exe_path=None: {"ok": True, "how": "task", "started": True}), \
             Patched(dc, latest_release=lambda: rel1, ensure_defender_exclusion=lambda folder, log=None, run=None: {"ok": True, "skipped": "already_excluded"}):
            state = ap.process_once(None, state, force=True)
            ap._write_heartbeat(os.path.join(sb.install, "Drift.exe"), state)
            fake_make_shortcut(desk, os.path.join(sb.install, "Drift.exe"), sb.install, os.path.join(sb.install, "Drift.exe"))
            fake_make_shortcut(start, os.path.join(sb.install, "Drift.exe"), sb.install, os.path.join(sb.install, "Drift.exe"))
            srv, tok = ap.start_panel_server(port=0, token=token)
            port = srv.server_address[1]
            base_url = "http://127.0.0.1:%d" % port
            try:
                code, _h, body = http_req(base_url + "/status")
                assert code == 401, code
                code, _h, body = http_req(base_url + "/status", headers={"X-Drift-Token": token})
                assert code == 200, code
                st = json.loads(body)
                assert st["version"] == "0.1.7", st
                assert st["drift"]["installed"] is True and st["drift"]["version"] == "1.3.68", st["drift"]
                assert st["release"]["version"] == "1.3.68" and st["release"]["source"] == "api", st["release"]
                assert st["watcher"]["running"] is True and st["watcher"]["heartbeat_age"] < 30, st["watcher"]
                assert st["task"]["exists"] is True, st["task"]
                for k in ("agent", "update", "repair", "diagnose", "settings", "log", "running", "heartbeat"):
                    assert k in st, k
                assert st["update"]["newer"] is False, st["update"]

                code, _h, body = http_req(base_url + "/")
                assert code == 403, code
                code, hdrs, body = http_req(base_url + "/?token=" + token)
                assert code == 200 and b"crack_ui.js" in body, code
                cookie = hdrs.get("Set-Cookie", "").split(";")[0]
                assert cookie == "drift_token=" + token, hdrs.get("Set-Cookie")
                code, _h, body = http_req(base_url + "/", headers={"Cookie": cookie})
                assert code == 200 and b"crack_ui.js" in body, code
                code, _h, body = http_req(base_url + "/crack_ui.js", headers={"Cookie": cookie})
                assert code == 200 and b"Drift Crack" in body and b"/status" in body, code
                code, _h, body = http_req(base_url + "/crack_ui.js")
                assert code == 403, code

                code, _h, body = http_req(base_url + "/status", headers={"Host": "evil.example", "X-Drift-Token": token})
                assert code == 403, code
                code, hdrs, body = http_req(base_url + "/favicon.ico")
                assert code == 200 and b"<svg" in body and "image/svg+xml" in hdrs.get("Content-Type", ""), (code, hdrs)

                # POST action needs the custom header, token and same-origin
                code, _h, body = http_req(base_url + "/action?name=diagnose", method="POST", data=b"")
                assert code == 403, code
                code, _h, body = http_req(base_url + "/action?name=diagnose", method="POST", data=b"",
                                          headers={"X-Requested-With": "DriftCrack"})
                assert code == 401, code
                code, _h, body = http_req(base_url + "/action?name=diagnose", method="POST", data=b"",
                                          headers={"X-Requested-With": "DriftCrack", "X-Drift-Token": token, "Origin": "http://evil.example"})
                assert code == 403, code

                code, _h, body = http_req(base_url + "/action?name=diagnose", method="POST", data=b"",
                                          headers={"X-Requested-With": "DriftCrack", "X-Drift-Token": token, "Origin": base_url})
                assert code == 200, (code, body)
                res = json.loads(body)
                assert res["ok"] is True and res["action"] == "diagnose" and res["status"]["version"] == "0.1.7", res
                assert ap._settings().get("crack.diagnose_requested") == 1
                assert ap.handle_requests(None, state) is False
                code, _h, body = http_req(base_url + "/status", headers={"X-Drift-Token": token})
                st = json.loads(body)
                assert st["diagnose"]["lines"] and st["diagnose"]["summary"] == "all good", st["diagnose"]

                # JSON body action
                code, _h, body = http_req(base_url + "/action", method="POST", data=json.dumps({"name": "agent"}).encode(),
                                          headers={"X-Requested-With": "DriftCrack", "X-Drift-Token": token, "Content-Type": "application/json"})
                assert code == 200, (code, body)
                assert ap._settings().get("crack.agent_run_requested") == 1
                assert ap.handle_requests(None, state) is False
                code, _h, body = http_req(base_url + "/status", headers={"X-Drift-Token": token})
                st = json.loads(body)
                assert st["agent"] and st["agent"].get("status") == "ok", st["agent"]

                code, _h, body = http_req(base_url + "/action?name=repair", method="POST", data=b"",
                                          headers={"X-Requested-With": "DriftCrack", "X-Drift-Token": token})
                assert code == 200 and json.loads(body)["ok"] is True
                assert ap.handle_requests(None, state) is False
                code, _h, body = http_req(base_url + "/status", headers={"X-Drift-Token": token})
                st = json.loads(body)
                assert st["repair"]["ok"] is True and st["repair"]["state"] == "done", st["repair"]

                code, _h, body = http_req(base_url + "/action?name=update_check", method="POST", data=b"",
                                          headers={"X-Requested-With": "DriftCrack", "X-Drift-Token": token})
                assert code == 200
                assert ap._settings().get("crack.update_check_requested") == 1

                code, _h, body = http_req(base_url + "/action?name=bogus", method="POST", data=b"",
                                          headers={"X-Requested-With": "DriftCrack", "X-Drift-Token": token})
                assert code == 400 and json.loads(body)["ok"] is False, (code, body)

                code, _h, body = http_req(base_url + "/action?name=uninstall_keep", method="POST", data=b"",
                                          headers={"X-Requested-With": "DriftCrack", "X-Drift-Token": token})
                assert code == 200
                stg = ap._settings()
                assert stg.get("crack.uninstall_requested") == 1 and stg.get("crack.keep_files") == 1, stg
                assert ap.handle_requests(None, state) is True
                assert os.path.isdir(sb.install)
            finally:
                srv.shutdown()
                srv.server_close()


def test_mei_in_use():
    with sandbox() as sb:
        normal = os.path.join(sb.temp, "_MEI11111")
        os.makedirs(normal, exist_ok=True)
        with open(os.path.join(normal, "x.txt"), "w") as f:
            f.write("x")
        assert ap._mei_in_use(normal) is False
        assert not os.path.exists(normal + ".locktest") and os.path.isdir(normal)

        locked = os.path.join(sb.temp, "_MEI22222")
        os.makedirs(locked, exist_ok=True)
        src = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ucrtbase.dll")
        if os.path.isfile(src) and hasattr(ctypes, "WinDLL"):
            dll = os.path.join(locked, "testdll.dll")
            shutil.copyfile(src, dll)
            h = ctypes.WinDLL(dll)
            try:
                assert ap._mei_in_use(locked) is True
                assert not os.path.exists(locked + ".locktest")
                old = time.time() - 7200
                os.utime(locked, (old, old))
                assert locked not in ap._agent_mei()
                res = ap._agent_fix_mei({"mei": [locked, normal]})
                assert res["ok"] is True and "1 in use (skipped)" in res["detail"], res
                assert os.path.isdir(locked) and not os.path.isdir(normal), res
            finally:
                k32 = ctypes.windll.kernel32
                k32.FreeLibrary.argtypes = [ctypes.c_void_p]
                k32.FreeLibrary(ctypes.c_void_p(h._handle))
            assert ap._mei_in_use(locked) is False

        left = os.path.join(sb.temp, "_MEI33333")
        os.makedirs(left, exist_ok=True)
        with Patched(ap.shutil, rmtree=lambda p, ignore_errors=False: None):
            res = ap._agent_fix_mei({"mei": [left]})
        assert res["ok"] is False and "still there" in res["detail"], res


def test_task_register_and_repeat():
    with sandbox() as sb:
        calls = []

        def fake_cmd(exe_path=None):
            return {"frozen": True, "command": r"C:\x\DriftAutoPatch.exe",
                    "arguments": '--exe "C:\\x\\Drift.exe"',
                    "run_value": '"C:\\x\\DriftAutoPatch.exe" --exe "C:\\x\\Drift.exe"',
                    "start": [r"C:\x\DriftAutoPatch.exe", "--exe", r"C:\x\Drift.exe"]}

        def make_schtasks(results):
            def fake(args):
                calls.append(list(args))
                return results.pop(0) if results else FakeProc(0)
            return fake

        common = dict(_autopatch_command=fake_cmd, start_watcher_process=lambda exe_path=None, wait=True: True,
                      run_key_set=lambda v: False)

        # XML succeeds on the first try: no fallback
        calls.clear()
        with Patched(ap, _schtasks=make_schtasks([FakeProc(0)]), **common):
            res = ap.register_task(sb.path("Drift.exe"))
        assert res["ok"] is True and res["how"] == "task", res
        assert len(calls) == 1 and "/XML" in calls[0], calls

        # XML fails once (timeout -> None), the retry succeeds
        calls.clear()
        with Patched(ap, _schtasks=make_schtasks([None, FakeProc(0)]), **common):
            res = ap.register_task(sb.path("Drift.exe"))
        assert res["ok"] is True and res["how"] == "task", res
        assert len(calls) == 2 and all("/XML" in c for c in calls), calls

        # XML fails twice: fallback keeps the 2-minute repeat, never ONLOGON only
        calls.clear()
        with Patched(ap, _schtasks=make_schtasks([FakeProc(1), None, FakeProc(0)]), **common):
            res = ap.register_task(sb.path("Drift.exe"))
        assert res["ok"] is True and res["how"] == "task", res
        assert len(calls) == 3 and "/XML" in calls[0] and "/XML" in calls[1], calls
        fb = calls[2]
        assert fb[fb.index("/SC") + 1] == "MINUTE" and fb[fb.index("/MO") + 1] == "2", fb
        assert "ONLOGON" not in [x.upper() for x in fb], fb
        fb2 = ap._task_fallback_args({"command": "x.exe", "arguments": "--a"})
        assert fb2[fb2.index("/SC") + 1] == "MINUTE" and fb2[fb2.index("/MO") + 1] == "2", fb2
        xml = ap._task_xml(ap.AGENT_TASK, "x.exe", "--a", "PC\\user")
        assert "<Interval>PT2M</Interval>" in xml and "<LogonTrigger>" in xml, xml

        # both task paths fail: HKCU Run key is the last fallback
        calls.clear()
        rk = []
        with Patched(ap, _schtasks=make_schtasks([None, None, FakeProc(1)]), _autopatch_command=fake_cmd,
                     start_watcher_process=lambda exe_path=None, wait=True: True,
                     run_key_set=lambda v: rk.append(v) or True):
            res = ap.register_task(sb.path("Drift.exe"))
        assert res["ok"] is True and res["how"] == "run_key" and rk, res
        assert len(calls) == 3, calls

        # CSV parse: Repeat: Every = N/A (At logon time) is bad; 2-minute repeat is good
        bad_csv = ('"HostName","TaskName","Status","Scheduled Task State","Task To Run","Schedule Type","Repeat: Every"\n'
                   '"PC","\\\\DriftAutoPatch","Ready","Enabled","","At logon time","N/A"\n')
        good_csv = ('"HostName","TaskName","Status","Scheduled Task State","Task To Run","Schedule Type","Repeat: Every"\n'
                    '"PC","\\\\DriftAutoPatch","Ready","Enabled","","One Time Only, Minute","0 Hour(s), 2 Minute(s)"\n')
        mode = {"csv": bad_csv}

        def fake_run(args, **kw):
            return FakeProc(0, stdout=mode["csv"])

        with Patched(ap.subprocess, run=fake_run):
            bad = ap._agent_task_info(force=True)
        assert bad["repeat_missing"] is True and bad["schedule_type"] == "At logon time" and bad["repeat_every"] == "N/A", bad
        assert ap._agent_task_state(bad) == (True, "no_repeat"), ap._agent_task_state(bad)

        mode["csv"] = good_csv
        with Patched(ap.subprocess, run=fake_run):
            good = ap._agent_task_info(force=True)
        assert good["repeat_missing"] is False and "2 Minute" in good["repeat_every"], good
        assert ap._agent_task_state(good) == (False, "ok"), ap._agent_task_state(good)

        # diagnose Task row marks a task with no repeat as bad
        state = {"release": {"version": "1.3.68", "source": "api"}}
        with Patched(ap, _agent_task_info=lambda force=False: bad, run_key_get=lambda: "", uninstall_reg_get=lambda: "",
                     shortcut_paths=lambda: (sb.path("d.lnk"), sb.path("s.lnk"))):
            out = ap.diagnose(None, state)
        task_lines = [x for x in out["lines"] if x["label"] == "Task"]
        assert task_lines and task_lines[0]["ok"] is False and "repeat" in task_lines[0]["value"].lower(), task_lines

        # installer fallback keeps MINUTE / MO 2 too
        calls.clear()
        with open(os.path.join(sb.work, "DriftAutoPatch.exe"), "wb") as f:
            f.write(b"MZ fake")
        with Patched(setup, _schtasks=make_schtasks([None, None, FakeProc(0)]), run_key_set=lambda v: False):
            res = setup.setup_autopatch(sb.base, sb.install, log=lambda m: None, system=True, start=False)
        assert res["ok"] is True and res["how"] == "task", res
        assert len(calls) == 3 and "/XML" in calls[0] and "/XML" in calls[1], calls
        fbi = calls[2]
        assert fbi[fbi.index("/SC") + 1] == "MINUTE" and fbi[fbi.index("/MO") + 1] == "2", fbi

        src = open(os.path.join(ROOT, "drift_autopatch.py"), encoding="utf-8").read()
        assert "ONLOGON" not in src, "drift_autopatch.py still has an ONLOGON-only fallback"
        isrc = open(os.path.join(INSTALLER_DIR, "DriftSetup.py"), encoding="utf-8").read()
        assert "ONLOGON" not in isrc, "DriftSetup.py still has an ONLOGON-only fallback"


def test_task_check_parse_and_transient():
    with sandbox() as sb:
        real = ('C:\\Users\\Administrator\\AppData\\Local\\DriftExternal\\AutoPatch\\DriftAutoPatch.exe" '
                '--exe "C:\\Users\\Administrator\\AppData\\Local\\DriftExternal\\Drift\\Drift.exe""')
        assert ap._agent_task_exe(real) == r"C:\Users\Administrator\AppData\Local\DriftExternal\AutoPatch\DriftAutoPatch.exe"
        assert ap._agent_task_exe('"C:\\A B\\x.exe" --flag') == r"C:\A B\x.exe"
        assert ap._agent_task_exe("C:\\A B\\x.exe --flag") == r"C:\A B\x.exe"
        assert ap._agent_task_exe("wscript.exe //nologo x.vbs") == "wscript.exe"
        assert ap._agent_task_exe("") == ""

        csv_text = ('"HostName","TaskName","Next Run Time","Status","Scheduled Task State","Task To Run","Schedule Type","Repeat: Every"\n'
                    '"DESKTOP-KAGKOOO","\\\\DriftAutoPatch","N/A","Ready","Enabled","' + real.replace('"', '""') + '","At logon time","N/A"\n')

        # timeout twice -> unknown, query retried once
        calls = {"n": 0}

        def timeout_run(args, **kw):
            calls["n"] += 1
            raise subprocess.TimeoutExpired(args, 30)

        ap._AGENT_CACHE.update({"task": 0.0, "task_info": None})
        with Patched(ap.subprocess, run=timeout_run):
            info = ap._agent_task_info(force=True)
        assert info is None and calls["n"] == 2, (info, calls)
        assert ap._agent_task_state(info) == (False, "unknown"), ap._agent_task_state(info)

        # timeout once, then success -> parsed; Task To Run keeps the real exe path
        calls["n"] = 0

        def timeout_once(args, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise subprocess.TimeoutExpired(args, 30)
            return FakeProc(0, stdout=csv_text)

        with Patched(ap.subprocess, run=timeout_once):
            info = ap._agent_task_info(force=True)
        assert calls["n"] == 2 and info["exists"] is True, (calls, info)
        assert info["exe"] == r"C:\Users\Administrator\AppData\Local\DriftExternal\AutoPatch\DriftAutoPatch.exe", info
        assert info["repeat_missing"] is True, info

        # real "task not found" from schtasks -> missing
        def not_found_run(args, **kw):
            return FakeProc(1, stderr="ERROR: The system cannot find the file specified.\n")

        with Patched(ap.subprocess, run=not_found_run), Patched(ap, run_key_get=lambda: ""):
            info = ap._agent_task_info(force=True)
            assert info is not None and info["exists"] is False, info
            assert ap._agent_task_state(info) == (True, "missing"), ap._agent_task_state(info)
        with Patched(ap, run_key_get=lambda: r"C:\X\DriftAutoPatch.exe --exe y.exe"):
            assert ap._agent_task_state(info) == (False, "run_key"), ap._agent_task_state(info)

        # other schtasks error -> unknown, not missing
        def denied_run(args, **kw):
            return FakeProc(1, stderr="ERROR: Access is denied.\n")

        with Patched(ap.subprocess, run=denied_run):
            info = ap._agent_task_info(force=True)
        assert info is None and ap._agent_task_state(info) == (False, "unknown"), info

        # agent does not fire watcher_task_missing when the query is unknown
        exe1 = make_exe("t1")
        z1 = make_zip(sb.path("t1.zip"), exe1)
        rel1 = fake_release(z1, exe1, version="1.3.68")
        pinned = {sha(exe1): "1.3.68"}
        with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
            f.write(exe1)
        state = {"release": rel1, "release_check": time.time()}
        reg = {"n": 0}

        def fake_register(exe_path=None):
            reg["n"] += 1
            return {"ok": True, "how": "task", "started": True}

        with Patched(dc, ACCEPTED_DRIFT_SHAS=pinned), \
             Patched(ap, _proc_running=lambda n: False, _agent_running=lambda n: False,
                     _agent_task_info=lambda force=False: None, run_key_get=lambda: "", register_task=fake_register):
            state = ap.agent_tick(state, force=True)
        rep = dc.read_json(ap.AGENT_FILE)
        ids = [c["id"] for c in rep["cases"]]
        assert "watcher_task_missing" not in ids and reg["n"] == 0, (rep, reg)


def test_ui_and_repo_files():
    js = open(os.path.join(ROOT, "crack_ui.js"), encoding="utf-8").read()
    for needle in ("Drift Crack", "/status", "/action?name=", "X-Requested-With", "Diagnose", "Run agent now",
                   "Check for update", "Repair everything", "Start watcher", "Uninstall", "uninstall_keep",
                   "[hidden]{display:none !important}"):
        assert needle in js, needle
    node = shutil.which("node")
    if node:
        r = subprocess.run([node, "--check", os.path.join(ROOT, "crack_ui.js")], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr

    vj = dc.read_json(os.path.join(ROOT, "version.json"))
    assert vj and vj.get("version") == "0.1.7", vj
    assert ap.CRACK_VERSION == "0.1.7" and dc.CRACK_VERSION == "0.1.7", (ap.CRACK_VERSION, dc.CRACK_VERSION)
    assert 'var VERSION = "0.1.7";' in js, "crack_ui.js version"
    files = vj.get("files", {})
    for name in ("DriftSetup.exe", "DriftAutoPatch.exe", "drift_core.py", "drift_autopatch.py", "crack_ui.js"):
        assert name in files and files[name].get("sha256") and files[name].get("url"), name
    hj = dc.read_json(os.path.join(ROOT, "hashes.json"))
    assert hj and hj.get("drift", {}).get("exe_sha256") == dc.EXPECTED_EXE_SHA256, hj
    assert hj.get("drift", {}).get("zip_sha256") == dc.EXPECTED_ZIP_SHA256, hj
    assert os.path.isfile(os.path.join(ROOT, "README.md"))
    assert os.path.isfile(os.path.join(ROOT, "notes_v0.1.4.md"))
    assert os.path.isfile(os.path.join(ROOT, ".gitignore"))
    src = open(os.path.join(INSTALLER_DIR, "DriftSetup.py"), encoding="utf-8").read()
    for flag in ("--silent", "--repair", "--dir", "--test"):
        assert flag in src, flag
    assert "Setup 0.1.7" in src, "DriftSetup.py version"


def test_misc_helpers():
    with sandbox() as sb:
        # version helpers
        assert ap._ver_tuple("0.1.2") == (0, 1, 2) and ap._ver_tuple("bad") == (0,)
        assert ap.load_version() == ap.CRACK_VERSION
        ap.save_version("0.9.0")
        assert ap.load_version() == "0.9.0"
        assert ap._fmt_age(5) == "5s" and ap._fmt_age(125) == "2m" and ap._fmt_age(7300) == "2h"
        assert ap._agent_task_exe('"C:\\A B\\x.exe" --flag') == "C:\\A B\\x.exe"
        assert ap._agent_task_exe("wscript.exe //nologo x.vbs") == "wscript.exe"
        # defender exclusion logic with a fake runner
        calls = []

        def run_true(cmd):
            calls.append(cmd)
            if "RealTimeProtectionEnabled" in cmd:
                return FakeProc(stdout="True")
            if "ExclusionPath" in cmd:
                return FakeProc(stdout="C:\\Other\n")
            return FakeProc(stdout="")

        res = dc.ensure_defender_exclusion(sb.base, run=run_true)
        assert res.get("ok") and res.get("added") is True and any("Add-MpPreference" in c for c in calls), (res, calls)

        def run_covered(cmd):
            if "RealTimeProtectionEnabled" in cmd:
                return FakeProc(stdout="True")
            return FakeProc(stdout=os.path.dirname(sb.base) + "\n")

        res = dc.ensure_defender_exclusion(sb.base, run=run_covered)
        assert res.get("skipped") == "already_excluded", res

        def run_off(cmd):
            return FakeProc(stdout="False")

        res = dc.ensure_defender_exclusion(sb.base, run=run_off)
        assert res.get("skipped") == "defender_off", res

        # panel_status tolerates missing files and a stale heartbeat
        ap._write_json(ap.WATCH_FILE, {"version": ap.CRACK_VERSION, "ts": time.time() - 120, "pid": 1})
        with Patched(ap, _proc_running=lambda n: False, _agent_task_info=lambda force=False: {"exists": False, "enabled": False, "exe": "", "action": ""}, run_key_get=lambda: ""):
            st = ap.panel_status({})
            assert st["watcher"]["running"] is False and st["heartbeat"]["fresh"] is False, st["watcher"]
            assert st["drift"]["installed"] is False, st["drift"]
            assert st["task"]["exists"] is False and st["agent"] == {}, st
            assert isinstance(st["log"], list) and isinstance(st["settings"], dict)


class FakeKernel32:
    def __init__(self, fail_protect=False, fail_write=False, old_prot=0x02, module_base=0x140000000):
        self.calls = []
        self.fail_protect = fail_protect
        self.fail_write = fail_write
        self.old_prot = old_prot
        self.module_base = module_base
        self.last = 0
        self.handle = 0x1234
        self.alloc_base = 0x7FF0000

    def OpenProcess(self, access, inherit, pid):
        self.calls.append(("open", int(access), bool(inherit), int(pid)))
        return self.handle if int(pid) == 1234 else 0

    def CloseHandle(self, handle):
        self.calls.append(("close", handle))
        return 1

    def GetLastError(self):
        return self.last

    def VirtualAllocEx(self, handle, addr, size, alloc_type, protect):
        self.calls.append(("alloc", handle, int(size), int(alloc_type), int(protect)))
        return self.alloc_base

    def VirtualProtectEx(self, handle, addr, size, newprot, oldp):
        a = int(addr.value) if hasattr(addr, "value") else int(addr)
        self.calls.append(("protect", a, int(size), int(newprot)))
        if self.fail_protect:
            self.last = 5
            return 0
        if int(newprot) == kg.PAGE_READWRITE and hasattr(oldp, "_obj"):
            oldp._obj.value = self.old_prot
        return 1

    def WriteProcessMemory(self, handle, addr, data, size, gotp):
        a = int(addr.value) if hasattr(addr, "value") else int(addr)
        self.calls.append(("write", a, bytes(data), int(size)))
        if self.fail_write:
            gotp._obj.value = 0
            self.last = 299
            return 0
        gotp._obj.value = int(size)
        return 1

    def ReadProcessMemory(self, handle, addr, buf, size, gotp):
        a = int(addr.value) if hasattr(addr, "value") else int(addr)
        self.calls.append(("read", a, int(size)))
        data = b"\x01\x02\x03\x04"[:int(size)]
        ctypes.memmove(buf, data, len(data))
        gotp._obj.value = len(data)
        return 1

    def FlushInstructionCache(self, handle, addr, size):
        a = int(addr.value) if hasattr(addr, "value") else int(addr)
        self.calls.append(("flush", a, int(size)))
        return 1

    def K32EnumProcessModules(self, handle, mods, size, needed):
        self.calls.append(("enum", handle, int(size)))
        if hasattr(needed, "_obj"):
            needed._obj.value = 8
        try:
            mods[0] = 0x77
        except Exception:
            pass
        return 1

    def K32GetModuleInformation(self, handle, mod, info, size):
        self.calls.append(("modinfo", handle, mod, int(size)))
        if hasattr(info, "_obj"):
            info._obj.lpBaseOfDll = self.module_base
        return 1


class FakeMemory:
    def __init__(self, min_rva, max_end, base=0x140000000, pid=1234, fail_open=False, fail_base=False,
                 fail_addr=None, corrupt_addr=None):
        self.base_addr = base
        self.pid = pid
        self.fail_open = fail_open
        self.fail_base = fail_base
        self.fail_addr = fail_addr
        self.corrupt_addr = corrupt_addr
        self.min_rva = min_rva
        self.data = bytearray(b"\xAA" * (max_end - min_rva))
        self.opened = []
        self.writes = []
        self.closed = 0

    def _off(self, addr, size):
        off = int(addr) - self.base_addr - self.min_rva
        if off < 0 or off + int(size) > len(self.data):
            return None
        return off

    def open_process(self, pid, access=kg.PROCESS_ACCESS):
        self.opened.append(int(pid))
        if self.fail_open or int(pid) != self.pid:
            return None
        return 0x55

    def close(self, handle):
        self.closed += 1

    def last_error(self):
        return 5

    def base(self, handle):
        return None if self.fail_base else self.base_addr

    def read(self, handle, addr, size):
        off = self._off(addr, size)
        if off is None:
            return None
        return bytes(self.data[off:off + int(size)])

    def write(self, handle, addr, data):
        data = bytes(data)
        self.writes.append((int(addr), data))
        if self.fail_addr is not None and int(addr) == int(self.fail_addr):
            return False, "boom"
        off = self._off(addr, len(data))
        if off is None:
            return False, "bad addr"
        if self.corrupt_addr is not None and int(addr) == int(self.corrupt_addr):
            self.data[off:off + len(data)] = b"\x00" * len(data)
        else:
            self.data[off:off + len(data)] = data
        return True, "ok"


class _FakeRun:
    def __init__(self, stdout="", rc=0):
        self.stdout = stdout
        self.returncode = rc


def kg_request(nonce="26f7d2be4c1e7c14d0e2cd8137fb9c07"):
    return {
        "client_type": "drift",
        "key": "DRIFT-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG",
        "hwid": "6204c0ebe353a1da467344be98e8c8e87fbb36f74f6555604c5911a6db439cf7",
        "nonce": nonce,
        "pc_username": "Administrator",
        "release_channel": "main",
        "release_id": "26a48fb39990cc51de45e4f1dcd994e0",
        "release_version": "1.3.68",
        "signature": "854fd84c30a5f0250311931ddb7689b4c90a8d2bd9010d1831a9d33df345bc6f",
        "text_sha256": "9fc2582f2a8784a6884e1236e7cdb07035546d8cfa399a1ee3476e8d03257647",
        "timestamp": 1798663694,
        "file_sha256": "7e16069f9d3d4a23fcf099fb6c41791d1a9b476f166e84fb312c19896d5c46df",
    }


def kg_manifest_fixture():
    orig = kg.make_keypair()
    payload = {
        "channel": "main",
        "file_sha256": "b" * 64,
        "kind": "release_manifest",
        "release_id": "a" * 32,
        "text_sha256": "c" * 64,
        "version": "1.3.68",
    }
    manifest = {
        "release_id": payload["release_id"],
        "version": payload["version"],
        "channel": payload["channel"],
        "file_sha256": payload["file_sha256"],
        "text_sha256": payload["text_sha256"],
        "download_url": "https://gitlab.com/rackjhon81/drift/-/raw/main/archives/Drift.zip?inline=false",
    }
    manifest["release_signature"] = kg.sign_token(payload, orig["priv"])
    raw = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    return raw, payload, orig


def _offsets_msgs(resp, req, session_token):
    nonce = resp["nonce"]
    sess_hex = hashlib.sha256(session_token.encode("ascii")).hexdigest()
    msg1 = ("drift-offsets-response-v2|" + req["release_id"] + "|" + req["hwid"] + "|" + resp["alg"]
            + "|" + nonce + "|" + sess_hex).encode("ascii")
    msg2 = ("drift-offsets-response-v3|" + req["release_id"] + "|" + req["hwid"] + "|" + resp["alg"]
            + "|" + nonce + "|" + req["nonce"] + "|" + req["text_sha256"] + "|" + req["file_sha256"]
            + "|" + str(resp["iat"]) + "|" + str(resp["exp"]) + "|" + sess_hex).encode("ascii")
    return msg1, msg2


def _verify_offsets_reply(resp, der_b, req, session_token, plaintext=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    msg1, msg2 = _offsets_msgs(resp, req, session_token)
    assert kg.rsa_verify_sha256(der_b, hashlib.sha256(msg1).digest(), kg.b64d(resp["signature"])) is True
    assert kg.rsa_verify_sha256(der_b, hashlib.sha256(msg2).digest(), kg.b64d(resp["signature_v3"])) is True
    key = hashlib.sha256(
        b"drift-offsets-v2|" + resp["signature"].encode("ascii") + b"|" + session_token.encode("ascii")
        + b"|" + resp["nonce"].encode("ascii")
    ).digest()
    assert key == kg.offsets_key(resp["signature"], session_token, resp["nonce"])
    raw = kg.b64d(resp["payload"])
    assert len(raw) > 12 + 16
    aad = (req["release_id"] + "|" + req["hwid"] + "|" + resp["nonce"]).encode("ascii")
    plain = AESGCM(key).decrypt(raw[:12], raw[12:], aad)
    assert plain == (kg.default_offsets_plaintext() if plaintext is None else bytes(plaintext))
    obj = json.loads(plain.decode("utf-8"))
    assert len(obj) == 317 and set(obj) == set(kg.OFFSETS_NAMES)
    assert all(isinstance(v, int) and not isinstance(v, bool) for v in obj.values())
    return obj


def test_keygate_lease():
    with sandbox() as sb:
        keys = kg.ensure_keys(tempfile.mkdtemp(prefix="drift-kg-"))
        raw, payload, orig = kg_manifest_fixture()
        req = kg_request("0123456789abcdef0123456789abcdef")
        session = "0123456789abcdef" * 4
        now = 1800000000
        resp = kg.lease_reply(req, keys["privB"], session, now=now)
        assert resp["success"] is True and resp["error"] is False
        assert resp["lease"] == resp["lease_token"] == resp["token"]
        assert len(resp["renew_nonce"]) == 64 and all(c in "0123456789abcdef" for c in resp["renew_nonce"])
        assert len(resp["lease_id"]) == 32
        assert resp["iat"] == now and resp["exp"] == now + kg.LEASE_TTL
        ok, raw_tok = kg.verify_token(resp["lease"], keys["derB"], keys["pinB"])
        assert ok is True
        pl = json.loads(raw_tok)
        assert pl["kind"] == kg.LEASE_KIND and pl["v"] == kg.LEASE_V
        assert pl["lease_id"] == resp["lease_id"] and pl["hwid"] == req["hwid"]
        assert pl["session_sha256"] == hashlib.sha256(session.encode()).hexdigest()
        assert pl["release_id"] == req["release_id"] and pl["release_channel"] == req["release_channel"]
        assert pl["text_sha256"] == req["text_sha256"] and pl["file_sha256"] == req["file_sha256"]
        assert pl["request_nonce"] == req["nonce"] and pl["exp"] == now + kg.LEASE_TTL and pl["iat"] == now
        assert kg.verify_token(resp["lease"], keys["derA"], keys["pinA"])[0] is False
        resp2 = kg.lease_reply(req, keys["privB"], session, now=now, lease_id="ab" * 16,
                               renew_nonce="cd" * 32, ttl=120)
        assert resp2["lease_id"] == "ab" * 16 and resp2["renew_nonce"] == "cd" * 32 and resp2["exp"] == now + 120

        clock = [now]
        svc_nob = kg.KeyGateService(keys["privA"], raw, clock=lambda: clock[0])
        status, data, info = svc_nob.dispatch("POST", kg.LEASE_PATH, json.dumps(req).encode())
        assert status == 500 and info["error"] == "no keyB"
        svc = kg.KeyGateService(keys["privA"], raw, priv_b=keys["privB"], clock=lambda: clock[0])
        status, data, info = svc.dispatch("POST", kg.VALIDATE_PATH, json.dumps(req).encode())
        assert status == 200
        v = json.loads(data)
        status, data, info = svc.dispatch("POST", kg.LEASE_PATH, json.dumps(req).encode())
        assert status == 200 and info["kind"] == "session_lease"
        l1 = json.loads(data)
        ok, raw_tok = kg.verify_token(l1["lease"], keys["derB"], keys["pinB"])
        assert ok is True
        pl1 = json.loads(raw_tok)
        assert pl1["session_sha256"] == hashlib.sha256(v["session_token"].encode()).hexdigest()
        assert len(l1["renew_nonce"]) == 64 and all(c in "0123456789abcdef" for c in l1["renew_nonce"])
        assert info["lease_id"] == l1["lease_id"] and info["session_sha256"] == pl1["session_sha256"]
        assert info["exp"] == now + kg.LEASE_TTL and info["iat"] == now and info["kind"] == "session_lease"
        clock[0] += 10
        status, data, info = svc.dispatch("POST", kg.LEASE_RENEW_PATH, json.dumps(req).encode())
        assert status == 200
        l2 = json.loads(data)
        assert l2["lease_id"] == l1["lease_id"] and l2["renew_nonce"] == l1["renew_nonce"]
        assert l2["lease"] != l1["lease"] and l2["iat"] == now + 10 and l2["exp"] == now + 10 + kg.LEASE_TTL
        ok, raw_tok2 = kg.verify_token(l2["lease"], keys["derB"], keys["pinB"])
        assert ok is True and json.loads(raw_tok2)["lease_id"] == l1["lease_id"]
        status, data, info = svc.dispatch("POST", kg.LEASE_PATH, b"not json")
        assert status == 400 and json.loads(data)["error"] == "bad json"
        status, data, info = svc.dispatch("GET", kg.LEASE_PATH)
        assert status == 404


def test_keygate_offsets():
    with sandbox() as sb:
        keys = kg.ensure_keys(tempfile.mkdtemp(prefix="drift-kg-"))
        raw, payload, orig = kg_manifest_fixture()
        req = kg_request("26f7d2be4c1e7c14d0e2cd8137fb9c07")
        session = "0123456789abcdef" * 4
        now = 1800000000
        resp = kg.offsets_reply(req, keys["privB"], session, now=now, nonce="ab" * 16,
                                nonce12=bytes(range(12)))
        assert resp["success"] is True and resp["release_id"] == req["release_id"]
        assert resp["alg"] == "AES-256-GCM" and resp["protocol"] == 3
        assert resp["nonce"] == "ab" * 16 and resp["request_nonce"] == req["nonce"]
        assert resp["iat"] == now and resp["exp"] == now + kg.OFFSETS_TTL
        assert resp["text_sha256"] == req["text_sha256"] and resp["file_sha256"] == req["file_sha256"]
        assert kg.b64d(resp["payload"])[:12] == bytes(range(12))
        obj = _verify_offsets_reply(resp, keys["derB"], req, session)
        assert obj == kg.REAL_OFFSETS and sum(1 for v in obj.values() if v) > 200
        assert kg.OFFSETS_BUILD == "version-dad5a61e875c45b3"
        assert kg.REAL_OFFSETS["Health"] == 0x184 and kg.REAL_OFFSETS["ViewportSize"] == 0x2c4

        # custom plaintext values survive the round trip
        custom = json.dumps({n: i + 1 for i, n in enumerate(kg.OFFSETS_NAMES)}, separators=(",", ":")).encode()
        resp_c = kg.offsets_reply(req, keys["privB"], session, plaintext=custom, now=now)
        obj_c = _verify_offsets_reply(resp_c, keys["derB"], req, session, plaintext=custom)
        assert obj_c[kg.OFFSETS_NAMES[0]] == 1 and obj_c[kg.OFFSETS_NAMES[-1]] == 317
        assert resp_c["nonce"] != resp["nonce"] and len(resp_c["nonce"]) == 32

        # wrong signature key and wrong aad both fail
        wrong_ok = True
        try:
            _verify_offsets_reply(resp, keys["derA"], req, session)
            wrong_ok = False
        except AssertionError:
            pass
        assert wrong_ok
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        bad_aad = (req["release_id"] + "|" + req["hwid"] + "|" + resp["nonce"] + "x").encode("ascii")
        rawp = kg.b64d(resp["payload"])
        aad_ok = True
        try:
            AESGCM(kg.offsets_key(resp["signature"], session, resp["nonce"])).decrypt(rawp[:12], rawp[12:], bad_aad)
            aad_ok = False
        except Exception:
            pass
        assert aad_ok
        assert kg.offsets_key(resp["signature"], session, resp["nonce"]) != kg.offsets_key(
            resp["signature"], "f" * 64, resp["nonce"])
        assert kg.offsets_aad("r", "h", "n") == b"r|h|n"
        mixed = json.loads(kg.default_offsets_plaintext({"AbsolutePosition": 5}).decode())
        assert mixed["AbsolutePosition"] == 5 and mixed["Camera"] == kg.REAL_OFFSETS["Camera"] and len(mixed) == 317
        assert len(set(kg.REAL_OFFSETS) - set(kg.OFFSETS_NAMES)) == 0

        # service route: needs priv_b, uses last session token, logs info
        svc_nob = kg.KeyGateService(keys["privA"], raw, clock=lambda: now)
        status, data, info = svc_nob.dispatch("POST", kg.OFFSETS_PATH, json.dumps(req).encode())
        assert status == 500 and info["error"] == "no keyB"
        svc = kg.KeyGateService(keys["privA"], raw, priv_b=keys["privB"], clock=lambda: now)
        status, data, info = svc.dispatch("POST", kg.OFFSETS_PATH, json.dumps(req).encode())
        assert status == 200 and info["kind"] == "offsets"
        first = json.loads(data)
        assert info["release_id"] == req["release_id"] and info["protocol"] == 3
        assert info["iat"] == now and info["exp"] == now + kg.OFFSETS_TTL
        assert info["signature_len"] == len(first["signature"])
        assert info["signature_v3_len"] == len(first["signature_v3"])
        assert info["payload_len"] == len(kg.b64d(first["payload"]))
        _verify_offsets_reply(first, keys["derB"], req, svc.last_session_token)
        status, data, info = svc.dispatch("POST", kg.OFFSETS_PATH, b"nope")
        assert status == 400 and json.loads(data)["error"] == "bad json"
        status, data, info = svc.dispatch("GET", kg.OFFSETS_PATH)
        assert status == 404
        # custom plaintext through the service (callable + bytes)
        svc_c = kg.KeyGateService(keys["privA"], raw, priv_b=keys["privB"], clock=lambda: now,
                                  offsets_plaintext=lambda: custom)
        status, data, info = svc_c.dispatch("POST", kg.OFFSETS_PATH, json.dumps(req).encode())
        assert status == 200
        _verify_offsets_reply(json.loads(data), keys["derB"], req, svc_c.last_session_token, plaintext=custom)
        # validate then offsets: session token from validate is the one used for the key
        svc_v = kg.KeyGateService(keys["privA"], raw, priv_b=keys["privB"], clock=lambda: now)
        status, data, info = svc_v.dispatch("POST", kg.VALIDATE_PATH, json.dumps(req).encode())
        assert status == 200
        vresp = json.loads(data)
        status, data, info = svc_v.dispatch("POST", kg.OFFSETS_PATH, json.dumps(req).encode())
        assert status == 200
        _verify_offsets_reply(json.loads(data), keys["derB"], req, vresp["session_token"])
        # ProofServer wiring passes priv_b and offsets_plaintext
        srv = kg.ProofServer(priv=keys["privA"], manifest_bytes=raw, host="127.0.0.1", port=0,
                             priv_b=keys["privB"], offsets_plaintext=custom)
        srv.start()
        try:
            code, _h, body = http_req("http://127.0.0.1:%d%s" % (srv.port, kg.VALIDATE_PATH), method="POST",
                                      headers={"Content-Type": "application/json"},
                                      data=json.dumps(req).encode())
            assert code == 200
            sess = json.loads(body)["session_token"]
            code, _h, body = http_req("http://127.0.0.1:%d%s" % (srv.port, kg.OFFSETS_PATH), method="POST",
                                      headers={"Content-Type": "application/json"},
                                      data=json.dumps(req).encode())
            assert code == 200
            _verify_offsets_reply(json.loads(body), keys["derB"], req, sess, plaintext=custom)
        finally:
            srv.stop()
        # names list sanity: unique, no whitespace, stable size
        assert len(kg.OFFSETS_NAMES) == 317 and len(set(kg.OFFSETS_NAMES)) == 317
        assert all(n and not any(c.isspace() for c in n) for n in kg.OFFSETS_NAMES)
        assert "AbsolutePosition" in kg.OFFSETS_NAMES


def test_keygate_proof_server():
    with sandbox() as sb:
        # spec table matches DRIFT_KEY_PLAN.md / PROOF_VERIFY.md
        assert kg.KEY_SPECS["keyA"] == {"va": 0x140A34E70, "rva": 0xA34E70, "file_off": 0xA33C70, "size": 294,
                                        "init": 0x4D, "addc": 0x5D, "subc": 0x41}
        assert kg.KEY_SPECS["ctxA"] == {"va": 0x140A34FA0, "rva": 0xA34FA0, "file_off": 0xA33DA0, "size": 64,
                                        "init": 0xD7, "addc": 7, "subc": 0x1B}
        assert kg.KEY_SPECS["keyB"] == {"va": 0x140A34FE0, "rva": 0xA34FE0, "file_off": 0xA33DE0, "size": 294,
                                        "init": 2, "addc": -0x5E, "subc": 0x65}
        assert kg.KEY_SPECS["ctxB"] == {"va": 0x140A35110, "rva": 0xA35110, "file_off": 0xA33F10, "size": 64,
                                        "init": 0x78, "addc": -8, "subc": 0x3F}

        # encode/decode round-trip for all 4 specs
        for name, sp in kg.KEY_SPECS.items():
            data = bytes((i * 37 + 11) & 0xFF for i in range(sp["size"]))
            enc = kg.encode_blob(data, sp["init"], sp["addc"], sp["subc"])
            assert enc != data and len(enc) == sp["size"], name
            assert kg.decode_blob(enc, sp["init"], sp["addc"], sp["subc"]) == data, name

        keydir = sb.path("keygate")
        keys = kg.ensure_keys(keydir)
        for name in ("keyA", "keyB"):
            suffix = name[-1]
            assert len(keys["der" + suffix]) == 294
            assert len(keys["pin" + suffix]) == 64
            assert keys["pin" + suffix] == hashlib.sha256(keys["der" + suffix]).hexdigest()
            n, e = kg.parse_spki(keys["der" + suffix])
            assert n.bit_length() == 2048 and e == 65537
            for ext in (".pem", ".der", "_pin.txt"):
                assert os.path.isfile(os.path.join(keydir, name + ext)), name + ext
        keys2 = kg.ensure_keys(keydir)
        assert keys2["pinA"] == keys["pinA"] and keys2["pinB"] == keys["pinB"]
        assert keys2["derA"] == keys["derA"] and keys2["derB"] == keys["derB"]

        blobs = kg.make_blobs(keys["derA"], keys["pinA"], keys["derB"], keys["pinB"])
        assert [b["name"] for b in blobs] == ["keyA", "ctxA", "keyB", "ctxB", "keyC", "ctxC"]
        for b in blobs:
            sp = kg.KEY_SPECS[b["name"]]
            assert b["size"] == sp["size"] and b["va"] == sp["va"] and b["rva"] == sp["rva"]
            assert len(b["encoded"]) == sp["size"] and len(b["plain"]) == sp["size"]
            assert kg.decode_blob(b["encoded"], sp["init"], sp["addc"], sp["subc"]) == b["plain"]
            assert b["plain_sha256"] == hashlib.sha256(b["plain"]).hexdigest()
        assert kg.decode_key_blob("ctxA", blobs[1]["encoded"]).decode("ascii") == keys["pinA"]
        assert kg.decode_key_blob("keyC", blobs[4]["encoded"]) == keys["derB"]
        assert kg.decode_key_blob("ctxC", blobs[5]["encoded"]).decode("ascii") == keys["pinB"]
        blob_file = sb.path("patch_blobs.json")
        kg.save_blobs(blob_file, blobs)
        loaded = kg.load_blobs(blob_file)
        assert len(loaded) == 6
        for a, b in zip(blobs, loaded):
            assert a["name"] == b["name"] and a["encoded"] == b["encoded"] and a["plain"] == b["plain"]
        try:
            kg.make_blobs(keys["derA"], "0" * 64, keys["derB"], keys["pinB"])
            raise AssertionError("bad pin should fail")
        except ValueError:
            pass
        try:
            kg.encode_key_blob("keyA", b"short")
            raise AssertionError("bad size should fail")
        except ValueError:
            pass

        # sign/verify token: standard padded base64, pin check, tamper check
        payload = {"kind": "activation_proof", "selftest": True}
        tok = kg.sign_token(payload, keys["privA"])
        p_b64, s_b64 = tok.split(".")
        raw = base64.b64decode(p_b64, validate=True)
        sig = base64.b64decode(s_b64, validate=True)
        assert len(sig) == 256 and json.loads(raw) == payload
        assert all(c.isalnum() or c in "+/=" for c in p_b64 + s_b64)
        tok_pad = kg.sign_token({"x": 1}, keys["privA"])
        pp, sp = tok_pad.split(".")
        assert pp.endswith("==") and sp.endswith("==")
        assert kg.decode_token(pp.rstrip("=") + "." + sp) == (None, None)
        assert kg.decode_token(pp + "." + sp.rstrip("=")) == (None, None)
        ok, raw2 = kg.verify_token(tok, keys["derA"], keys["pinA"])
        assert ok is True and raw2 == raw
        assert kg.verify_token(tok, keys["derB"], keys["pinB"])[0] is False
        assert kg.verify_token(tok, keys["derA"], "0" * 64)[0] is False
        bad = tok[:-1] + ("A" if tok[-1] != "A" else "B")
        assert kg.verify_token(bad, keys["derA"], keys["pinA"])[0] is False
        assert kg.decode_token("a-b.a_b") == (None, None)
        assert kg.verify_token("a-b.a_b", keys["derA"], keys["pinA"])[0] is False

        # /validate reply is dynamic and carries every proofA field
        req = kg_request()
        session = "0123456789abcdef" * 4
        now = 1798663694
        resp = kg.validate_reply(req, keys["privA"], now=now, session_token=session)
        assert resp["valid"] is True and resp["error"] is False
        assert resp["key_id"] == kg.KEY_ID and resp["expires_at"] == kg.EXPIRES_AT
        assert resp["session_token"] == session
        want_mac = hmac.new(session.encode("ascii"), kg.ASSET_MAC.encode(), hashlib.sha256).hexdigest()
        assert resp["asset_mac"] == want_mac
        ok, raw = kg.verify_token(resp["activation_token"], keys["derA"], keys["pinA"])
        assert ok is True
        pl = json.loads(raw)
        assert pl["kind"] == "activation_proof" and len(pl["kind"]) == 16
        assert pl["hwid"] == req["hwid"] and pl["request_nonce"] == req["nonce"]
        assert pl["key_id"] == resp["key_id"] and pl["license_expires_at"] == resp["expires_at"]
        assert pl["release_id"] == req["release_id"] and pl["release_channel"] == req["release_channel"]
        assert pl["text_sha256"] == req["text_sha256"] and pl["file_sha256"] == req["file_sha256"]
        assert pl["asset_sha256"] == kg.ASSET_MAC
        assert pl["session_token_sha256"] == hashlib.sha256(session.encode()).hexdigest()
        assert pl["exp"] == now + 3600 and pl["iat"] == now
        assert pl["exp"] != 0 and pl["iat"] != 0

        req2 = kg_request("ffeeddccbbaa99887766554433221100")
        resp2 = kg.validate_reply(req2, keys["privA"], now=now + 1)
        assert resp2["session_token"] != resp["session_token"]
        assert len(resp2["session_token"]) == 64 and all(c in "0123456789abcdef" for c in resp2["session_token"])
        assert resp2["activation_token"] != resp["activation_token"]
        ok, raw2 = kg.verify_token(resp2["activation_token"], keys["derA"], keys["pinA"])
        assert ok is True and json.loads(raw2)["request_nonce"] == req2["nonce"]
        resp3 = kg.validate_reply(req2, keys["privA"])
        pl3 = json.loads(kg.verify_token(resp3["activation_token"], keys["derA"], keys["pinA"])[1])
        real_now = int(time.time())
        assert real_now < pl3["exp"] + 300 and pl3["iat"] <= real_now + 300
        assert kg.redeem_reply() == {"success": True, "error": False}
        assert kg.activate_reply() == {"activated": True}
        assert kg.missing_fields(req) == []
        assert set(kg.missing_fields({"hwid": "x"})) == set(kg.REQUIRED_FIELDS) - {"hwid"}

        # manifest: Strategy 1 serves bytes unchanged; Strategy 2 re-signs same payload
        raw_manifest, payload_claims, orig = kg_manifest_fixture()
        ok, pl_bytes = kg.verify_manifest_signature(raw_manifest, orig["der"])
        assert ok is True
        assert pl_bytes == json.dumps(payload_claims, separators=(",", ":"), sort_keys=True).encode()
        assert kg.prepare_manifest(raw_manifest, keys["privA"], resign=False) == raw_manifest
        try:
            kg.prepare_manifest(raw_manifest, None, resign=True)
            raise AssertionError("resign needs priv")
        except ValueError:
            pass
        resigned = kg.resign_manifest(raw_manifest, keys["privA"])
        assert kg.verify_manifest_signature(resigned, keys["derA"])[0] is True
        assert kg.verify_manifest_signature(resigned, orig["der"])[0] is False
        assert kg.manifest_payload(json.loads(resigned)) == pl_bytes
        old_obj = json.loads(raw_manifest)
        new_obj = json.loads(resigned)
        for k in ("release_id", "version", "channel", "file_sha256", "text_sha256", "download_url"):
            assert new_obj[k] == old_obj[k], k
        rp, rs = new_obj["release_signature"].split(".")
        assert base64.b64decode(rp, validate=True) == pl_bytes
        assert len(base64.b64decode(rs, validate=True)) == 256
        mpath = sb.path("manifest.json")
        kg.save_manifest(mpath, raw_manifest)
        assert kg.load_manifest(mpath) == raw_manifest

        # service dispatch: endpoints + dynamic replies + hook + records/log
        calls = []

        def hook(r):
            calls.append(r.get("nonce"))
            return {"ok": True}

        log_file = sb.path("proof_requests.log")
        svc = kg.KeyGateService(keys["privA"], raw_manifest, validate_hook=hook, log_path=log_file,
                                clock=lambda: 1800000000)
        status, data, info = svc.dispatch("GET", kg.MANIFEST_PATH, b"", {"User-Agent": "DriftClient/1.0"})
        assert status == 200 and data == raw_manifest and info["kind"] == "manifest"
        status, data, info = svc.dispatch("GET", kg.MANIFEST_PATH + "?x=1", b"")
        assert status == 200 and data == raw_manifest
        status, data, info = svc.dispatch("POST", kg.VALIDATE_PATH, json.dumps(req).encode(),
                                          {"User-Agent": "DriftClient/1.0", "Content-Type": "application/json"})
        assert status == 200
        r1 = json.loads(data)
        assert r1["valid"] is True and r1["error"] is False
        ok, raw = kg.verify_token(r1["activation_token"], keys["derA"], keys["pinA"])
        assert ok is True and json.loads(raw)["request_nonce"] == req["nonce"]
        assert calls == [req["nonce"]] and info["nonce_echo"] == req["nonce"]
        assert info["exp"] == 1800000000 + 3600 and info["iat"] == 1800000000
        status, data, info = svc.dispatch("POST", kg.VALIDATE_PATH, json.dumps(req2).encode())
        assert status == 200
        r2 = json.loads(data)
        assert r2["session_token"] != r1["session_token"] and calls == [req["nonce"], req2["nonce"]]
        status, data, info = svc.dispatch("POST", kg.VALIDATE_PATH, b'{"hwid":"x"}')
        assert status == 400 and "nonce" in json.loads(data)["missing"]
        status, data, info = svc.dispatch("POST", kg.VALIDATE_PATH, b"not json")
        assert status == 400 and json.loads(data)["error"] == "bad json"
        status, data, info = svc.dispatch("POST", kg.REDEEM_PATH, b"{}")
        assert status == 200 and json.loads(data) == {"success": True, "error": False}
        status, data, info = svc.dispatch("GET", kg.ACTIVATE_PATH + "?hwid=abc", b"",
                                          {"X-Activation-Proof": "tok"})
        assert status == 200 and json.loads(data) == {"activated": True}
        assert info["hwid_q"] == "abc" and info["x_activation_proof_len"] == 3
        status, data, info = svc.dispatch("GET", "/nope")
        assert status == 404 and json.loads(data)["error"] == "not found"
        recs = svc.snapshot()
        lines = open(log_file, encoding="utf-8").read().splitlines()
        assert len(lines) == len(recs) and all(isinstance(json.loads(x), dict) for x in lines)
        assert any(r.get("nonce_echo") == req["nonce"] for r in recs)

        def bad_hook(r):
            raise RuntimeError("hook boom")

        svc_bad = kg.KeyGateService(keys["privA"], raw_manifest, validate_hook=bad_hook, clock=lambda: 1800000000)
        status, data, info = svc_bad.dispatch("POST", kg.VALIDATE_PATH, json.dumps(req).encode())
        assert status == 200 and "hook_error" in info and json.loads(data)["valid"] is True

        # plain HTTP server on loopback
        srv = kg.ProofServer(service=svc, host="127.0.0.1", port=0)
        srv.start()
        try:
            base = "http://127.0.0.1:%d" % srv.port
            code, hdrs, body = http_req(base + kg.MANIFEST_PATH)
            assert code == 200 and body == raw_manifest, code
            code, _h, body = http_req(base + kg.VALIDATE_PATH, method="POST",
                                      headers={"Content-Type": "application/json"},
                                      data=json.dumps(kg_request("1234")).encode())
            assert code == 200
            r3 = json.loads(body)
            assert kg.verify_token(r3["activation_token"], keys["derA"], keys["pinA"])[0] is True
            code, _h, body = http_req(base + kg.ACTIVATE_PATH + "?hwid=x")
            assert code == 200 and json.loads(body)["activated"] is True
            code, _h, body = http_req(base + "/missing")
            assert code == 404
        finally:
            srv.stop()

        # TLS server with generated self-signed cert
        cert, ckey = kg.ensure_self_signed_cert(sb.path("tls.crt"), sb.path("tls.key"), host=kg.KEY_HOST)
        assert os.path.isfile(cert) and os.path.isfile(ckey)
        assert kg.ensure_self_signed_cert(cert, ckey) == (cert, ckey)
        srv_tls = kg.ProofServer(priv=keys["privA"], manifest_bytes=raw_manifest, host="127.0.0.1", port=0,
                                 cert=cert, cert_key=ckey)
        srv_tls.start()
        try:
            ctx = ssl._create_unverified_context()
            with urllib.request.urlopen("https://127.0.0.1:%d%s" % (srv_tls.port, kg.MANIFEST_PATH),
                                        context=ctx, timeout=10) as r:
                assert r.status == 200 and r.read() == raw_manifest
        finally:
            srv_tls.stop()


def test_keygate_blob_patch():
    keys = kg.ensure_keys(tempfile.mkdtemp(prefix="drift-kg-"))
    try:
        blobs = kg.make_blobs(keys["derA"], keys["pinA"], keys["derB"], keys["pinB"])
        min_rva = min(b["rva"] for b in blobs)
        max_end = max(b["rva"] + b["size"] for b in blobs)
        base = 0x140000000

        fake = FakeMemory(min_rva, max_end, base=base)
        res = kg.patch_process(1234, blobs, api=fake)
        assert res["ok"] is True and res["detail"] == "all 6 blobs patched", res
        assert res["base"] == base and len(res["blobs"]) == 6
        assert fake.opened == [1234] and fake.closed == 1 and len(fake.writes) == 6
        for item, b in zip(res["blobs"], blobs):
            assert item["name"] == b["name"] and item["write"] == "ok"
            assert item["changed"] is True and item["decode_match"] is True
            assert item["va"] == base + b["rva"]
            got = fake.read(0x55, base + b["rva"], b["size"])
            sp = kg.KEY_SPECS[b["name"]]
            assert kg.decode_blob(got, sp["init"], sp["addc"], sp["subc"]) == b["plain"]

        # idempotent second patch
        res2 = kg.patch_process(1234, blobs, api=fake)
        assert res2["ok"] is True and all(x["changed"] is False and x["decode_match"] for x in res2["blobs"])

        # failure paths
        fake_open = FakeMemory(min_rva, max_end, base=base, fail_open=True)
        res = kg.patch_process(1234, blobs, api=fake_open)
        assert res["ok"] is False and "OpenProcess err 5" in res["detail"] and fake_open.closed == 0
        fake_base = FakeMemory(min_rva, max_end, base=base, fail_base=True)
        res = kg.patch_process(1234, blobs, api=fake_base)
        assert res["ok"] is False and "module base" in res["detail"] and fake_base.closed == 1
        fake_fail = FakeMemory(min_rva, max_end, base=base, fail_addr=base + blobs[2]["rva"])
        res = kg.patch_process(1234, blobs, api=fake_fail)
        assert res["ok"] is False and res["detail"] == "patch failed"
        assert res["blobs"][2]["write"] == "boom" and fake_fail.closed == 1
        fake_bad = FakeMemory(min_rva, max_end, base=base, corrupt_addr=base + blobs[0]["rva"])
        res = kg.patch_process(1234, blobs, api=fake_bad)
        assert res["ok"] is False and res["blobs"][0]["decode_match"] is False and fake_bad.closed == 1

        # Win32Memory uses VirtualProtectEx -> WriteProcessMemory -> restore -> flush
        fk = FakeKernel32()
        mem = kg.Win32Memory(k32=fk)
        handle = mem.open_process(1234)
        assert handle == fk.handle
        assert mem.base(handle) == 0x140000000
        ok, msg = mem.write(handle, 0x140A34E70, b"abcd")
        assert ok is True and msg == "ok", (ok, msg)
        names = [c[0] for c in fk.calls]
        assert names.count("protect") == 2 and names.count("write") == 1 and names.count("flush") == 1
        i_new = fk.calls.index(("protect", 0x140A34E70, 4, kg.PAGE_READWRITE))
        i_write = fk.calls.index(("write", 0x140A34E70, b"abcd", 4))
        i_restore = fk.calls.index(("protect", 0x140A34E70, 4, 0x02))
        i_flush = fk.calls.index(("flush", 0x140A34E70, 4))
        assert i_new < i_write < i_restore < i_flush, fk.calls
        assert mem.read(handle, 0x140000000, 4) == b"\x01\x02\x03\x04"
        mem.close(handle)
        assert any(c[0] == "close" for c in fk.calls)

        fk_alloc = FakeKernel32()
        mem_alloc = kg.Win32Memory(k32=fk_alloc)
        assert mem_alloc.alloc(fk_alloc.handle, 0x100) == 0x7FF0000
        assert ("alloc", fk_alloc.handle, 0x100, kg.MEM_COMMIT_RESERVE, kg.PAGE_READWRITE) in fk_alloc.calls

        fk_p = FakeKernel32(fail_protect=True)
        ok, msg = kg.Win32Memory(k32=fk_p).write(1, 0x1000, b"ab")
        assert ok is False and msg == "VirtualProtectEx err 5", msg
        assert not any(c[0] == "write" for c in fk_p.calls)

        fk_w = FakeKernel32(fail_write=True)
        ok, msg = kg.Win32Memory(k32=fk_w).write(1, 0x1000, b"ab")
        assert ok is False and msg.startswith("WriteProcessMemory") and "wrote=0 err=299" in msg, msg
        assert [c[0] for c in fk_w.calls].count("protect") == 2
        assert any(c[0] == "flush" for c in fk_w.calls)

        # tasklist pid parser
        out = '"Drift.exe","4732","Console","1","120,000 K"\r\n'
        assert kg.find_process_pids("Drift.exe", run=lambda cmd: _FakeRun(out)) == [4732]
        assert kg.find_process_pids("Drift.exe", run=lambda cmd: _FakeRun('"Other.exe","1","Console"\n')) == []
        assert kg.find_process_pids("Drift.exe", run=lambda cmd: _FakeRun("")) == []

        def boom_run(cmd):
            raise OSError("no tasklist")

        assert kg.find_process_pids("Drift.exe", run=boom_run) == []
    finally:
        shutil.rmtree(keys["dir"], ignore_errors=True)


def test_keygate_pinlist_and_autostart():
    with sandbox() as sb:
        cert, ckey = kg.ensure_self_signed_cert(sb.path("pin.crt"), sb.path("pin.key"), host=kg.KEY_HOST)
        pin = kg.cert_spki_pin(cert)
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        with open(cert, "rb") as f:
            cert_obj = x509.load_pem_x509_certificate(f.read())
        spki = cert_obj.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert pin == hashlib.sha256(spki).hexdigest() and len(pin) == 64 and pin == pin.lower()
        stop_ev = threading.Event()
        stop_ev.set()
        ap._keygate_pinlist_loop(cert, stop_ev)

        class FakePinMemory:
            def __init__(self, old_pin="08b3a6335fce5ef4" * 4):
                self.base_addr = 0x140000000
                self.mem = {}
                self.old_addr = self.base_addr + 0xB187F0
                self.array_addr = self.base_addr + kg.PIN_ARRAY_RVA
                self.alloc_addr = 0x7FF0000
                self.allocated = []
                self.opened = []
                self.closed = 0
                self.writes = []
                self._put(self.old_addr, old_pin.encode("ascii") + b"\0")
                ptrs = [self.old_addr] * kg.PIN_SLOTS
                self._put(self.array_addr, struct.pack("<%dQ" % kg.PIN_SLOTS, *ptrs))

            def _put(self, addr, data):
                for i, b in enumerate(bytes(data)):
                    self.mem[int(addr) + i] = b

            def _get(self, addr, size):
                return bytes(self.mem.get(int(addr) + i, 0) for i in range(int(size)))

            def open_process(self, pid, access=kg.PROCESS_ACCESS):
                self.opened.append(int(pid))
                return 0x55

            def close(self, handle):
                self.closed += 1

            def last_error(self):
                return 5

            def base(self, handle):
                return self.base_addr

            def read(self, handle, addr, size):
                return self._get(addr, size)

            def write(self, handle, addr, data):
                data = bytes(data)
                self.writes.append((int(addr), data))
                self._put(addr, data)
                return True, "ok"

            def alloc(self, handle, size=0x100, protect=kg.PAGE_READWRITE):
                self.allocated.append((int(size), int(protect)))
                return self.alloc_addr

        mem = FakePinMemory()
        res = kg.patch_pinlist(1234, pin, api=mem)
        assert res["ok"] is True and res["detail"] == "ok" and res["slot"] == 9, res
        assert res["old"].startswith("08b3a633") and res["new"] == pin and res["ptr"] == mem.alloc_addr
        assert mem.opened == [1234] and mem.closed == 1
        assert mem.allocated == [(0x100, kg.PAGE_READWRITE)]
        ptr = struct.unpack("<Q", mem.read(0, mem.array_addr + 9 * 8, 8))[0]
        assert ptr == mem.alloc_addr
        assert mem.read(0, ptr, 65).split(b"\0")[0].decode("ascii") == pin
        mem.alloc_addr = 0x7FF1000
        res2 = kg.patch_pinlist(1234, pin.encode("ascii"), api=mem)
        assert res2["ok"] is True and res2["old"] == pin and res2["ptr"] == 0x7FF1000, res2

        before = len(mem.opened)
        assert kg.patch_pinlist(1234, "ABC", api=mem)["ok"] is False
        assert kg.patch_pinlist(1234, pin.upper(), api=mem)["ok"] is False
        assert kg.patch_pinlist(1234, "0" * 64, slot=10, api=mem)["ok"] is False
        assert kg.patch_pinlist(1234, "0" * 64, slot=-1, api=mem)["ok"] is False
        assert len(mem.opened) == before

        class BadSlotMemory(FakePinMemory):
            def write(self, handle, addr, data):
                if int(addr) == self.array_addr + 9 * 8:
                    self.writes.append((int(addr), bytes(data)))
                    return True, "ok"
                return super().write(handle, addr, data)

        bad = BadSlotMemory()
        res = kg.patch_pinlist(1234, pin, api=bad)
        assert res["ok"] is False and res["detail"] == "slot pointer mismatch", res

        class ClosedMemory(FakePinMemory):
            def open_process(self, pid, access=kg.PROCESS_ACCESS):
                self.opened.append(int(pid))
                return None

        res = kg.patch_pinlist(1234, pin, api=ClosedMemory())
        assert res["ok"] is False and "OpenProcess" in res["detail"], res

        assert kg.find_process_pids("definitely_not_running_drift_xyz.exe") == []
        with Patched(kg, _pids_toolhelp=lambda name: None), \
             Patched(kg.subprocess, run=lambda *a, **k: _FakeRun('"Drift.exe","4732","Console","1","1 K"\r\n')):
            assert kg.find_process_pids("Drift.exe") == [4732]

        hosts_calls = []
        with Patched(ap, hosts_ensure_keygate=lambda: hosts_calls.append(1) or True,
                     _keygate=lambda: None, _KEYGATE_SRV=None, _KEYGATE_PROC=None):
            res = ap.keygate_autostart()
        assert res["ok"] is False and "missing" in res["error"] and hosts_calls == [], res

        hosts_calls.clear()
        with Patched(ap, hosts_ensure_keygate=lambda: hosts_calls.append(1) or True,
                     _keygate=lambda: kg, _keygate_port_open=lambda timeout=0.3: True,
                     _KEYGATE_SRV=None, _KEYGATE_PROC=None):
            res = ap.keygate_autostart()
        assert res["ok"] is True and res["already"] is True and hosts_calls == [1], res

        class FakePopen:
            def __init__(self, cmd, **kw):
                self.cmd = cmd
                self.kw = kw
                self.pid = 4242
                self.killed = False

            def poll(self):
                return None

            def kill(self):
                self.killed = True

            def wait(self, timeout=None):
                return 0

        spawned = []
        hosts_calls.clear()
        ports = iter([False, True])
        with Patched(ap, hosts_ensure_keygate=lambda: hosts_calls.append(1) or True,
                     _keygate=lambda: kg, _keygate_port_open=lambda timeout=0.3: next(ports),
                     _KEYGATE_SRV=None, _KEYGATE_PROC=None, log=lambda m: None):
            with Patched(ap.subprocess, Popen=lambda cmd, **kw: spawned.append(FakePopen(cmd, **kw)) or spawned[-1]), \
                 Patched(ap.time, sleep=lambda s: None):
                res = ap.keygate_autostart()
        assert res["ok"] is True and res["pid"] == 4242 and hosts_calls == [1], res
        assert len(spawned) == 1
        cmd = spawned[0].cmd
        assert "--keygate-serve" in cmd and "--base" in cmd and sb.base in cmd, cmd
        assert spawned[0].kw.get("env") is None

        cmd_f, cwd_f, env_f = ap._keygate_spawn_spec(frozen=True)
        assert "--keygate-serve" in cmd_f and "--base" in cmd_f and sb.base in cmd_f, cmd_f
        assert cwd_f == os.path.dirname(ap.sys.executable)
        assert env_f is not None and env_f.get("PYINSTALLER_RESET_ENVIRONMENT") == "1"
        assert not any(k.startswith("_PYI_") or k.startswith("_MEI") for k in env_f)

        killed = []

        class LiveProc:
            pid = 55

            def poll(self):
                return None

            def kill(self):
                killed.append("kill")

            def wait(self, timeout=None):
                killed.append(("wait", timeout))
                return 0

        with Patched(ap, _KEYGATE_SRV=None, _KEYGATE_PROC=LiveProc(),
                     _keygate_port_open=lambda timeout=0.3: True):
            st = ap.keygate_status()
        assert st["running"] is True and st["host"] == "127.0.0.2" and st["pid"] == 55, st

        respawned = []
        ports = iter([False, False])
        with Patched(ap, _KEYGATE_SRV=None, _KEYGATE_PROC=LiveProc(),
                     _keygate_port_open=lambda timeout=0.3: next(ports),
                     keygate_autostart=lambda: respawned.append(1) or {"ok": True},
                     log=lambda m: None):
            ap.keygate_watch()
        assert killed and killed[0] == "kill" and respawned == [1], (killed, respawned)


def test_keygate_loader_integration():
    with sandbox() as sb:
        raw, payload_claims, orig = kg_manifest_fixture()
        prep = ap.keygate_prepare(manifest_bytes=raw)
        assert prep["ok"] is True, prep
        assert ap.KEYGATE_DIR == os.path.join(sb.config, "keygate")
        assert os.path.isdir(ap.KEYGATE_DIR)
        for name in ("keyA.pem", "keyA.der", "keyA_pin.txt", "keyB.pem", "keyB.der", "keyB_pin.txt",
                     "patch_blobs.json", "active-release.json", "server.crt", "server.key"):
            assert os.path.isfile(os.path.join(ap.KEYGATE_DIR, name)), name
        assert len(prep["blob_list"]) == 6 and prep["blobs"] == 6
        keys = kg.load_keys(ap.KEYGATE_DIR)
        assert prep["pins"]["keyA"] == keys["pinA"] and prep["pins"]["keyB"] == keys["pinB"]
        assert len(kg.load_blobs(ap.KEYGATE_BLOBS)) == 6
        assert kg.load_manifest(ap.KEYGATE_MANIFEST) == raw
        prep2 = ap.keygate_prepare(manifest_bytes=raw)
        assert prep2["ok"] is True and prep2["pins"] == prep["pins"]

        kgm = ap._keygate()
        assert kgm is not None and hasattr(kgm, "validate_reply") and hasattr(kgm, "patch_process")
        fake_calls = []

        def fake_patch(pid, blobs, api=None, base=None):
            fake_calls.append((pid, len(blobs)))
            return {"ok": True, "pid": pid, "base": 0x140000000, "detail": "fake patched", "blobs": []}

        with Patched(kgm, find_process_pids=lambda name: [77], patch_process=fake_patch):
            res = ap.keygate_patch(blobs=prep["blob_list"])
            assert res["ok"] is True and res["pid"] == 77 and fake_calls == [(77, 6)], res
        with Patched(kgm, find_process_pids=lambda name: []):
            res = ap.keygate_patch(blobs=prep["blob_list"])
            assert res["ok"] is False and "not running" in res["error"], res

        fake_calls.clear()
        with Patched(kgm, find_process_pids=lambda name: [123], patch_process=fake_patch):
            srv, info = ap.keygate_start_server(manifest_bytes=raw, host="127.0.0.1", port=0,
                                                auto_patch=True, use_tls=False)
            assert srv is not None and info["ok"] is True, info
            assert "keys" not in info and "blob_list" not in info and "manifest_bytes" not in info
            try:
                base_url = "http://127.0.0.1:%d" % info["port"]
                code, _h, body = http_req(base_url + kg.MANIFEST_PATH)
                assert code == 200 and body == raw, code
                req = kg_request("abcd1234")
                code, _h, body = http_req(base_url + kg.VALIDATE_PATH, method="POST",
                                          headers={"Content-Type": "application/json"},
                                          data=json.dumps(req).encode())
                assert code == 200
                resp = json.loads(body)
                ok, raw_tok = kg.verify_token(resp["activation_token"], keys["derA"], keys["pinA"])
                assert ok is True and json.loads(raw_tok)["request_nonce"] == "abcd1234"
                assert fake_calls == [(123, 6)], fake_calls
                req2 = kg_request("ef567890")
                code, _h, body = http_req(base_url + kg.VALIDATE_PATH, method="POST",
                                          headers={"Content-Type": "application/json"},
                                          data=json.dumps(req2).encode())
                assert code == 200
                resp2 = json.loads(body)
                assert resp2["session_token"] != resp["session_token"]
                assert fake_calls == [(123, 6)], fake_calls
                # offsets route works through the started server and uses the latest session token
                code, _h, body = http_req(base_url + kg.OFFSETS_PATH, method="POST",
                                          headers={"Content-Type": "application/json"},
                                          data=json.dumps(req2).encode())
                assert code == 200, code
                off = json.loads(body)
                assert off["success"] is True and off["release_id"] == req2["release_id"]
                assert off["alg"] == kg.OFFSETS_ALG and off["protocol"] == kg.OFFSETS_PROTOCOL
                assert off["request_nonce"] == req2["nonce"]
                _verify_offsets_reply(off, keys["derB"], req2, resp2["session_token"])
            finally:
                srv.stop()

        srv_r, info_r = ap.keygate_start_server(manifest_bytes=raw, resign=True, host="127.0.0.1", port=0,
                                                auto_patch=False, use_tls=False)
        assert srv_r is not None and info_r["resign"] is True, info_r
        try:
            assert srv_r.service.resigned is True
            ok_r, pl_r = kg.verify_manifest_signature(srv_r.service.manifest_bytes, keys["derA"])
            assert ok_r is True and pl_r == kg.manifest_payload(json.loads(raw))
            assert kg.verify_manifest_signature(srv_r.service.manifest_bytes, orig["der"])[0] is False
            code, _h, body = http_req("http://127.0.0.1:%d%s" % (info_r["port"], kg.MANIFEST_PATH))
            assert code == 200 and body == srv_r.service.manifest_bytes
        finally:
            srv_r.stop()
        assert srv_r.stop_event.is_set()

        # docs + packaging references
        readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
        assert "drift_keygate.py" in readme and "Key gate" in readme
        notes = open(os.path.join(ROOT, "notes_v0.1.6.md"), encoding="utf-8").read()
        assert "drift_keygate.py" in notes
        assert os.path.isfile(os.path.join(ROOT, "KEYGATE.md"))
        build_src = open(os.path.join(ROOT, "build.py"), encoding="utf-8").read()
        assert "drift_keygate.py" in build_src
        setup_src = open(os.path.join(INSTALLER_DIR, "DriftSetup.py"), encoding="utf-8").read()
        assert "drift_keygate.py" in setup_src
        assert "drift_keygate.py" in ap.UPDATE_FILES
        vj = dc.read_json(os.path.join(ROOT, "version.json"))
        entry = vj.get("files", {}).get("drift_keygate.py")
        assert entry and entry.get("sha256") and entry.get("url"), entry


def test_uninstall_out_of_process():
    with sandbox() as sb:
        custom = sb.base
        work_exe = os.path.join(sb.work, "DriftAutoPatch.exe")
        with open(work_exe, "wb") as f:
            f.write(b"MZ fake")
        with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
            f.write(make_exe("u1"))
        with open(os.path.join(sb.config, "drift-settings.json"), "w", encoding="utf-8") as f:
            json.dump({"crack.uninstall_requested": 0}, f)
        other_base = sb.path("OtherBase")
        me = os.getpid()
        ppid = os.getppid()
        procs = [
            (me, "DriftAutoPatch.exe", '"%s" --uninstall' % work_exe),
            (ppid, "DriftAutoPatch.exe", '"%s" --uninstall' % work_exe),
            (4101, "DriftAutoPatch.exe", '"%s" --base "%s" --exe "%s"' % (work_exe, custom, os.path.join(sb.install, "Drift.exe"))),
            (4102, "DriftAutoPatch.exe", '"%s" --base "%s" --keygate-serve' % (work_exe, custom)),
            (4103, "pythonw.exe", '"C:\\Py\\pythonw.exe" "%s" --base "%s" --exe "%s"' % (os.path.join(sb.work, "drift_autopatch.py"), custom, os.path.join(sb.install, "Drift.exe"))),
            (4104, "DriftAutoPatch.exe", '"C:\\Other\\AutoPatch\\DriftAutoPatch.exe" --base "%s" --exe "%s"' % (other_base, os.path.join(other_base, "Drift", "Drift.exe"))),
            (4105, "RocketLeague.exe", "RocketLeague.exe"),
        ]
        alive = {p[0]: p for p in procs}
        killed = []
        events = []

        def fake_cmdlines():
            return list(alive.values())

        def fake_kill(pid):
            events.append(("kill", pid))
            if pid in (4101, 4102, 4103):
                alive.pop(pid, None)
                killed.append(pid)
                return True
            return False

        def fake_schtasks(args):
            events.append(("schtasks", list(args)))
            return FakeProc(0)

        def fake_hosts():
            events.append("hosts_remove")
            return True

        def fake_self_delete(remove_work=True):
            events.append(("self_delete", remove_work))
            return True

        fake = FakeWinreg()
        common = dict(_process_cmdlines=fake_cmdlines, _kill_pid=fake_kill, _schtasks=fake_schtasks,
                      _winreg_mod=lambda: fake, hosts_remove_keygate=fake_hosts,
                      remove_shortcuts=lambda: 0, uninstall_reg_delete=lambda: True, run_key_delete=lambda: True,
                      _proc_running=lambda n: False, _schedule_self_delete=fake_self_delete,
                      log=lambda m: None)
        with Patched(ap, **common), Patched(ap.time, sleep=lambda s: None):
            assert ap.uninstall(keep_files=False) is True
        assert sorted(killed) == [4101, 4102, 4103], killed
        assert ("self_delete", True) in events, events
        assert "hosts_remove" in events, events
        assert any(isinstance(e, tuple) and e[0] == "schtasks" and "/Delete" in e[1] for e in events), events
        assert not os.path.exists(sb.install) and not os.path.exists(sb.work) and not os.path.exists(sb.config)

        for d in (sb.work, sb.config, sb.install):
            os.makedirs(d, exist_ok=True)
        with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
            f.write(make_exe("u2"))
        alive.clear()
        alive.update({p[0]: p for p in procs})
        killed.clear()
        events.clear()
        with Patched(ap, **common), Patched(ap.time, sleep=lambda s: None):
            assert ap.uninstall(keep_files=True) is True
        assert os.path.isfile(os.path.join(sb.install, "Drift.exe"))
        assert ap._settings().get("crack.uninstall_requested") == 0
        assert ("self_delete", False) in events, events
        assert "hosts_remove" in events, events

        called = {}
        old_argv = ap.sys.argv
        try:
            ap.sys.argv = ["DriftAutoPatch.exe", "--base", custom, "--uninstall", "--keep"]
            with Patched(ap, uninstall=lambda keep_files=False, state=None: called.update({"keep": keep_files, "base": ap.BASE_DIR}) or True):
                ap.main()
        finally:
            ap.sys.argv = old_argv
        assert called.get("keep") is True and os.path.normcase(called.get("base", "")) == os.path.normcase(custom), called
        ap.set_base_dir(sb.base)


def test_watcher_honors_uninstall_requested():
    with sandbox() as sb:
        exe = make_exe("hu1")
        z = make_zip(sb.path("hu1.zip"), exe)
        rel = fake_release(z, exe, version="1.3.68")
        ap._update_settings(**{"crack.uninstall_requested": 1})
        installs = []
        with Patched(ap, _install_release=lambda *a, **k: installs.append(1), _proc_running=lambda n: False,
                     _agent_running=lambda n: False, _agent_task_info=lambda force=False: None,
                     _schtasks=lambda args: installs.append("sched") or FakeProc(0),
                     start_watcher_process=lambda *a, **k: installs.append("start") or True,
                     _keygate=lambda: None,
                     hosts_ensure_keygate=lambda: installs.append("hosts") or True,
                     _KEYGATE_SRV=None, _KEYGATE_PROC=None, log=lambda m: None), \
             Patched(dc, ACCEPTED_DRIFT_SHAS={sha(exe): "1.3.68"}, latest_release=lambda: rel):
            state = {"release": rel, "release_check": time.time()}
            state = ap.process_once(None, state, force=True)
            assert not os.path.exists(os.path.join(sb.install, "Drift.exe"))
            state = ap.agent_tick(state, force=True)
            assert not os.path.exists(os.path.join(sb.install, "Drift.exe"))
            res = ap.register_task(None)
            assert res.get("ok") is False and res.get("how") == "uninstalling", res
            res = ap.keygate_autostart()
            assert res.get("ok") is False and res.get("error") == "uninstalling", res
            ap.keygate_watch()
        assert installs == [], installs
        called = []
        old_argv = ap.sys.argv
        try:
            ap.sys.argv = ["DriftAutoPatch.exe", "--exe", os.path.join(sb.install, "Drift.exe")]
            with Patched(ap, start_panel_server=lambda *a, **k: called.append("panel"), process_once=lambda *a, **k: called.append("once"),
                         log=lambda m: None):
                ap.main()
        finally:
            ap.sys.argv = old_argv
        assert called == [], called


def test_hosts_file_safe():
    with sandbox() as sb:
        hosts = sb.path("hosts")
        with Patched(ap, HOSTS_FILE=hosts, log=lambda m: None):
            raw = b"# caf\xe9 comment\r\n127.0.0.1 localhost\r\n"
            with open(hosts, "wb") as f:
                f.write(raw)
            with Patched(ap, SYSTEM_DISABLED=True):
                assert ap.hosts_ensure_keygate() is True
                assert ap.hosts_remove_keygate() is True
            assert open(hosts, "rb").read() == raw
            assert ap.hosts_ensure_keygate() is True
            data = open(hosts, "rb").read()
            assert b"# caf\xe9 comment" in data, data
            lines = data.decode("utf-8", "surrogateescape").splitlines()
            assert lines[-1] == ap.KEYGATE_HOSTS_LINE, lines
            assert data.count(b"DRIFT-CRACK-KEYGATE") == 1
            assert ap.hosts_ensure_keygate() is True
            assert open(hosts, "rb").read() == data
            other = "127.0.0.2 key.kfcclient.com # DRIFT-KEYTEST"
            with open(hosts, "wb") as f:
                f.write((other + "\r\n127.0.0.1 localhost\r\n").encode())
            assert ap.hosts_ensure_keygate() is True
            lines = open(hosts, encoding="utf-8").read().splitlines()
            assert other in lines and ap.KEYGATE_HOSTS_LINE in lines, lines
            assert ap.hosts_remove_keygate() is True
            lines = open(hosts, encoding="utf-8").read().splitlines()
            assert other in lines and ap.KEYGATE_HOSTS_LINE not in lines, lines
            assert ap.hosts_remove_keygate() is True
            assert not os.path.exists(hosts + ".drift.tmp")
            with open(hosts, "wb") as f:
                f.write(b"127.0.0.1 localhost\r\n")

            def bad_replace(a, b):
                raise OSError("replace failed")

            with Patched(ap.os, replace=bad_replace):
                assert ap.hosts_ensure_keygate() is False
            assert open(hosts, "rb").read() == b"127.0.0.1 localhost\r\n"
            assert not os.path.exists(hosts + ".drift.tmp")


def test_custom_dir_base_everywhere():
    with sandbox() as sb:
        custom = sb.path("Custom Base")
        work = os.path.join(custom, "AutoPatch")
        install = os.path.join(custom, "Drift")
        os.makedirs(work, exist_ok=True)
        os.makedirs(install, exist_ok=True)
        frozen = os.path.join(work, "DriftAutoPatch.exe")
        with open(frozen, "wb") as f:
            f.write(b"MZ fake")
        exe = os.path.join(install, "Drift.exe")
        cmd = ap._autopatch_command(exe, base=custom)
        assert cmd and cmd["frozen"] is True, cmd
        assert '--base "%s"' % custom in cmd["arguments"] and '--exe "%s"' % exe in cmd["arguments"], cmd
        assert '--base "%s"' % custom in cmd["run_value"], cmd
        assert cmd["start"][:3] == [frozen, "--base", custom], cmd["start"]
        assert ap._agent_task_exe(cmd["run_value"]) == frozen
        fb = ap._task_fallback_args(cmd)
        assert any('--base "%s"' % custom in x for x in fb), fb
        uninst = ap._uninstall_cmd(custom)
        assert uninst.startswith('"%s"' % frozen) and '--base "%s"' % custom in uninst and "--uninstall" in uninst, uninst
        os.remove(frozen)
        with open(os.path.join(work, "drift_autopatch.py"), "w", encoding="utf-8") as f:
            f.write("# fake\n")
        with Patched(ap, find_pythonw=lambda: sys.executable):
            cmd_s = ap._autopatch_command(exe, base=custom)
        assert cmd_s and cmd_s["frozen"] is False, cmd_s
        assert cmd_s["start"][2:5] == ["--base", custom, "--exe"], cmd_s["start"]
        uninst_s = ap._uninstall_cmd(custom)
        assert "drift_autopatch.py" in uninst_s and '--base "%s"' % custom in uninst_s, uninst_s
        popens = []

        class FakeP:
            pass

        with Patched(ap.subprocess, Popen=lambda cmd, **kw: popens.append((cmd, kw)) or FakeP()):
            ap.restart_watcher(exe)
        assert popens and "--base" in popens[0][0] and ap.BASE_DIR in popens[0][0], popens
        with open(frozen, "wb") as f:
            f.write(b"MZ fake")
        fake = FakeWinreg()
        with Patched(setup, _winreg_mod=lambda: fake):
            assert setup.uninstall_reg_set(custom, install) is True
        un = fake.values[(setup.UNINSTALL_KEY, "UninstallString")]
        assert un.startswith('"%s"' % frozen) and '--base "%s"' % custom in un and "--uninstall" in un, un

        def fake_schtasks(args):
            return FakeProc(0)

        rk = []
        with Patched(setup, _schtasks=fake_schtasks, run_key_set=lambda v: rk.append(v) or True):
            res = setup.setup_autopatch(custom, install, log=lambda m: None, system=True, start=False)
        assert res["ok"] is True and res["how"] == "task", res
        xml = open(os.path.join(work, "drift-autopatch-task.xml"), encoding="utf-16").read()
        assert "--base" in xml and custom.replace("&", "&amp;") in xml and "--exe" in xml, xml
        assert any('--base "%s"' % custom in v and "--exe" in v for v in rk), rk
        rk.clear()
        ap.set_base_dir(custom)
        try:
            with Patched(ap, _schtasks=fake_schtasks, run_key_set=lambda v: rk.append(v) or True,
                         start_watcher_process=lambda *a, **k: True):
                res_rt = ap.register_task(exe)
        finally:
            ap.set_base_dir(sb.base)
        assert res_rt["ok"] is True and res_rt["how"] == "task", res_rt
        assert any('--base "%s"' % custom in v for v in rk), rk
        os.remove(frozen)
        with Patched(setup, find_pythonw=lambda: sys.executable, _schtasks=fake_schtasks, run_key_set=lambda v: False):
            res2 = setup.setup_autopatch(custom, install, log=lambda m: None, system=True, start=False)
        assert res2["ok"] is True, res2
        vbs = open(os.path.join(work, "drift-autopatch.vbs"), encoding="utf-8").read()
        assert "--base" in vbs and custom in vbs, vbs


def test_pinlist_repatch_until_stable():
    pin = "ab" * 32
    real = "08b3a6335fce5ef4" * 4

    class FakeKG:
        def __init__(self, results):
            self.results = list(results)
            self.calls = []

        def patch_pinlist(self, pid, p):
            self.calls.append((pid, p))
            return self.results.pop(0) if self.results else {"ok": True, "old": p, "detail": "ok"}

    done = {}
    logs = []
    kg1 = FakeKG([
        {"ok": True, "old": None, "detail": "ok"},
        {"ok": True, "old": real, "detail": "ok"},
        {"ok": True, "old": pin, "detail": "ok"},
    ])
    assert ap._pinlist_step(done, 77, pin, kg1, 100.0, logs.append) is False
    assert kg1.calls == []
    assert ap._pinlist_step(done, 77, pin, kg1, 100.6, logs.append) is False
    assert len(kg1.calls) == 1 and any("ok=True old=None" in x for x in logs), (kg1.calls, logs)
    assert ap._pinlist_step(done, 77, pin, kg1, 101.2, logs.append) is False
    assert len(kg1.calls) == 2 and any("re-patched" in x for x in logs), (kg1.calls, logs)
    assert ap._pinlist_step(done, 77, pin, kg1, 101.8, logs.append) is False
    assert len(kg1.calls) == 3 and done[77]["stable"] == 101.8, done[77]
    assert ap._pinlist_step(done, 77, pin, kg1, 115.0, logs.append) is False
    assert len(kg1.calls) == 4, kg1.calls
    assert ap._pinlist_step(done, 77, pin, kg1, 117.0, logs.append) is True
    assert done[77]["ok"] is True, done[77]

    done2 = {}
    kg2 = FakeKG([{"ok": False, "detail": "OpenProcess err 5"}] * 130)
    now = 0.0
    for _ in range(200):
        ap._pinlist_step(done2, 88, pin, kg2, now, lambda m: None)
        now += 0.6
    assert len(kg2.calls) == ap.PINLIST_MAX_TRIES, len(kg2.calls)
    assert done2[88]["ok"] is False, done2[88]


def test_self_delete():
    with sandbox() as sb:
        fake_exe = os.path.join(sb.work, "DriftAutoPatch.exe")
        with open(fake_exe, "wb") as f:
            f.write(b"MZ fake")
        popens = []

        class FakeP:
            pass

        def fake_popen(cmd, **kw):
            popens.append((cmd, kw))
            return FakeP()

        with Patched(ap, _frozen_exe=lambda: fake_exe), Patched(ap.subprocess, Popen=fake_popen):
            assert ap._schedule_self_delete(remove_work=True) is True
        cmd, kw = popens[-1]
        assert cmd[0].lower().startswith("powershell") and "-WindowStyle" in cmd and "Hidden" in cmd, cmd
        assert kw.get("creationflags") == ap.NO_WINDOW, kw
        ps = cmd[-1]
        assert sb.work.replace("'", "''") in ps and sb.base.replace("'", "''") in ps, ps
        assert "Start-Sleep" in ps
        popens.clear()
        with Patched(ap, _frozen_exe=lambda: fake_exe), Patched(ap.subprocess, Popen=fake_popen):
            assert ap._schedule_self_delete(remove_work=False) is True
        ps2 = popens[-1][0][-1]
        assert fake_exe.replace("'", "''") in ps2 and "Get-ChildItem" not in ps2, ps2
        popens.clear()
        with Patched(ap, _frozen_exe=lambda: ""), Patched(ap.subprocess, Popen=fake_popen):
            assert ap._schedule_self_delete() is False
        assert popens == []
        with Patched(ap, _frozen_exe=lambda: sb.path("Other", "DriftAutoPatch.exe")), Patched(ap.subprocess, Popen=fake_popen):
            assert ap._schedule_self_delete() is False
        assert popens == []
        reboots = []

        def bad_popen(cmd, **kw):
            raise OSError("no powershell")

        with Patched(ap, _frozen_exe=lambda: fake_exe, _movefile_reboot=lambda p: reboots.append(p) or True), \
             Patched(ap.subprocess, Popen=bad_popen):
            assert ap._schedule_self_delete(remove_work=True) is False
        assert reboots == [fake_exe], reboots
        popens.clear()
        with Patched(ap, _frozen_exe=lambda: fake_exe, SYSTEM_DISABLED=True), Patched(ap.subprocess, Popen=fake_popen):
            assert ap._schedule_self_delete() is False
        assert popens == []


def test_test_dir_guard():
    with sandbox() as sb:
        empty = sb.path("empty_test_dir")
        os.makedirs(empty)
        assert setup._safe_test_dir(empty) == os.path.abspath(empty)
        nonempty = sb.path("important_folder")
        os.makedirs(nonempty)
        keep_file = os.path.join(nonempty, "notes.txt")
        with open(keep_file, "w", encoding="utf-8") as f:
            f.write("keep me")
        try:
            setup._safe_test_dir(nonempty)
            raise AssertionError("non-empty folder must be refused")
        except SystemExit as e:
            assert "refusing" in str(e), e
        try:
            setup.run_test(nonempty)
            raise AssertionError("run_test must refuse a non-empty folder")
        except SystemExit:
            pass
        assert open(keep_file, encoding="utf-8").read() == "keep me"
        try:
            setup._safe_test_dir(setup.DEFAULT_BASE)
            raise AssertionError("default base must be refused")
        except SystemExit:
            pass
        marked = sb.path("marked_test_dir")
        os.makedirs(os.path.join(marked, "_test"))
        with open(os.path.join(marked, "_test", "result.json"), "w", encoding="utf-8") as f:
            f.write("{}")
        assert setup._safe_test_dir(marked) == os.path.abspath(marked)
        marked2 = sb.path("marked_test_dir2")
        os.makedirs(marked2)
        with open(os.path.join(marked2, ".drift-test"), "w", encoding="utf-8") as f:
            f.write("1")
        assert setup._safe_test_dir(marked2) == os.path.abspath(marked2)
        exe = make_exe("flag1")
        z = make_zip(sb.path("flag1.zip"), exe)
        rel = fake_release(z, exe, version="1.3.68")
        dc.write_json_atomic(os.path.join(sb.config, "drift-settings.json"), {"crack.uninstall_requested": 1, "crack.auto_update": True})
        res = setup.install(base=sb.base, log=lambda m: None, system=False, zip_path=z, release=rel)
        assert res["ok"] is True, res
        stg = dc.read_json(os.path.join(sb.config, "drift-settings.json"))
        assert stg.get("crack.uninstall_requested") == 0 and stg.get("crack.auto_update") is True, stg


def test_uninstall_drift_running():
    with sandbox() as sb:
        with open(os.path.join(sb.install, "Drift.exe"), "wb") as f:
            f.write(make_exe("run1"))
        os.makedirs(os.path.join(sb.base, "Cache"), exist_ok=True)
        with open(os.path.join(sb.work, "x.txt"), "w", encoding="utf-8") as f:
            f.write("x")
        sched = []
        with Patched(ap, _proc_running=lambda n: n.lower() == "drift.exe", _stop_watchers=lambda base=None: ([], []),
                     _schtasks=lambda args: sched.append(list(args)) or FakeProc(0), run_key_delete=lambda: True,
                     hosts_remove_keygate=lambda: True, remove_shortcuts=lambda: 0, uninstall_reg_delete=lambda: True,
                     _schedule_self_delete=lambda remove_work=True: True, log=lambda m: None):
            assert ap.uninstall(keep_files=False) is True
        assert os.path.isfile(os.path.join(sb.install, "Drift.exe"))
        assert not os.path.exists(sb.work) and not os.path.exists(sb.config), os.listdir(sb.base)
        assert any("/Delete" in a for a in sched), sched


def test_ensure_key_placeholder():
    with sandbox() as sb:
        key_path = os.path.join(sb.base, "key.txt")
        placeholder = dc.PLACEHOLDER_KEY.encode("utf-8")
        assert len(placeholder) == 40 and placeholder.startswith(b"DRIFT-"), placeholder
        # missing file -> written as plain text, no newline
        res = dc.ensure_key_placeholder(sb.base)
        assert res["ok"] is True and res["written"] is True and res["path"] == key_path, res
        raw = open(key_path, "rb").read()
        assert raw == placeholder and not raw.endswith(b"\n"), raw
        # valid key stays
        res = dc.ensure_key_placeholder(sb.base)
        assert res["ok"] is True and res["written"] is False and res["kept"] is True, res
        assert open(key_path, "rb").read() == placeholder
        # short file -> replaced
        with open(key_path, "wb") as f:
            f.write(b"DRIFT-AAAA")
        res = dc.ensure_key_placeholder(sb.base)
        assert res["ok"] is True and res["written"] is True, res
        assert open(key_path, "rb").read() == placeholder
        # empty, whitespace and broken files -> replaced
        for bad in (b"", b"   \n", b"DRIFT-AAAA-BBBB\n"):
            with open(key_path, "wb") as f:
                f.write(bad)
            assert dc.ensure_key_placeholder(sb.base)["written"] is True, bad
            assert open(key_path, "rb").read() == placeholder
        # longer valid user key -> untouched
        user_key = "DRIFT-1111-2222-3333-4444-5555-6666-7777"
        with open(key_path, "wb") as f:
            f.write(user_key.encode("utf-8"))
        res = dc.ensure_key_placeholder(sb.base)
        assert res["ok"] is True and res["written"] is False and res["kept"] is True, res
        assert open(key_path, "rb").read() == user_key.encode("utf-8")
        # DDP1 key saved by Drift -> untouched
        blob = b"DDP1" + b"\x01" * 32
        with open(key_path, "wb") as f:
            f.write(blob)
        res = dc.ensure_key_placeholder(sb.base)
        assert res["ok"] is True and res["written"] is False and res["kept"] is True, res
        assert open(key_path, "rb").read() == blob
        # autopatch wrapper writes it
        os.remove(key_path)
        res = ap.ensure_key_placeholder(sb.base, logfn=lambda m: None)
        assert res["ok"] is True and res["written"] is True and open(key_path, "rb").read() == placeholder, res
        # keygate_autostart writes it
        os.remove(key_path)
        with Patched(ap, hosts_ensure_keygate=lambda: True, _keygate=lambda: None, _KEYGATE_SRV=None,
                     _KEYGATE_PROC=None, log=lambda m: None):
            r = ap.keygate_autostart()
        assert r["ok"] is False and open(key_path, "rb").read() == placeholder, r
        # watcher startup writes it (--once path)
        os.remove(key_path)
        called = []
        old_argv = ap.sys.argv
        try:
            ap.sys.argv = ["DriftAutoPatch.exe", "--exe", os.path.join(sb.install, "Drift.exe"), "--once"]
            with Patched(ap, process_once=lambda *a, **k: called.append("once") or {},
                         self_update=lambda state, **k: state, agent_tick=lambda state, **k: state,
                         _write_heartbeat=lambda *a, **k: None, log=lambda m: None):
                ap.main()
        finally:
            ap.sys.argv = old_argv
        assert called == ["once"] and open(key_path, "rb").read() == placeholder, called
        # installer install and repair paths write it
        exe = make_exe("kp1")
        z = make_zip(sb.path("kp1.zip"), exe)
        rel = fake_release(z, exe, version="1.3.68")
        os.remove(key_path)
        res = setup.install(base=sb.base, log=lambda m: None, system=False, zip_path=z, release=rel)
        assert res["ok"] is True and open(key_path, "rb").read() == placeholder, res
        with open(key_path, "wb") as f:
            f.write(b"short")
        res = setup.repair(base=sb.base, log=lambda m: None, system=False, zip_path=z, release=rel)
        assert res["ok"] is True and open(key_path, "rb").read() == placeholder, res
        # valid longer key survives install
        with open(key_path, "wb") as f:
            f.write(user_key.encode("utf-8"))
        res = setup.repair(base=sb.base, log=lambda m: None, system=False, zip_path=z, release=rel)
        assert res["ok"] is True and open(key_path, "rb").read() == user_key.encode("utf-8"), res


def test_keygate_proc_cache():
    kg._PROC_CACHE.update({"ts": 0.0, "procs": None})
    try:
        def boom(*a, **k):
            raise AssertionError("tasklist must not run")

        with Patched(kg.subprocess, run=boom):
            names = kg.list_process_names()
            assert isinstance(names, set) and names, names
            pids = kg.find_process_pids("Drift.exe")
            assert isinstance(pids, list), pids
            first = kg._PROC_CACHE["procs"]
            assert first and kg._PROC_CACHE["ts"] > 0
            kg.find_process_pids("Drift.exe")
            assert kg._PROC_CACHE["procs"] is first
            kg._PROC_CACHE["ts"] = float(kg._PROC_CACHE["ts"]) - 5.0
            kg.list_process_names()
            assert kg._PROC_CACHE["procs"] is not first
    finally:
        kg._PROC_CACHE.update({"ts": 0.0, "procs": None})


def test_core_verify_cache():
    with sandbox() as sb:
        exe = make_exe("v170")
        exe_p = os.path.join(sb.install, "Drift.exe")
        with open(exe_p, "wb") as f:
            f.write(exe)
        acc = {sha(exe): "1.3.68"}
        dc._SHA_FILE_CACHE.clear()
        calls = []
        real = dc.sha256_file

        def counting(path):
            calls.append(path)
            return real(path)

        with Patched(dc, sha256_file=counting):
            r1 = dc.verify_drift(sb.install, accepted=acc)
            r2 = dc.verify_drift(sb.install, accepted=acc)
        assert r1["ok"] and r2["ok"] and len(calls) == 1, (r1, r2, calls)
        exe2 = make_exe("v170b")
        with open(exe_p, "wb") as f:
            f.write(exe2)
        t = time.time() + 2
        os.utime(exe_p, (t, t))
        with Patched(dc, sha256_file=counting):
            r3 = dc.verify_drift(sb.install, accepted={sha(exe2): "1.3.68"})
        assert r3["ok"] and len(calls) == 2, (r3, calls)
        dc._SHA_FILE_CACHE.clear()


TESTS = [
    test_latest_release_parse,
    test_download_zip,
    test_safe_extract,
    test_verify_and_apply,
    test_installer_sandbox,
    test_process_once,
    test_self_update,
    test_agent_cases,
    test_repair_and_requests,
    test_panel_api,
    test_mei_in_use,
    test_task_register_and_repeat,
    test_task_check_parse_and_transient,
    test_ui_and_repo_files,
    test_misc_helpers,
    test_keygate_proof_server,
    test_keygate_lease,
    test_keygate_offsets,
    test_keygate_proc_cache,
    test_core_verify_cache,
    test_keygate_blob_patch,
    test_keygate_pinlist_and_autostart,
    test_keygate_loader_integration,
    test_uninstall_out_of_process,
    test_watcher_honors_uninstall_requested,
    test_hosts_file_safe,
    test_custom_dir_base_everywhere,
    test_pinlist_repatch_until_stable,
    test_self_delete,
    test_test_dir_guard,
    test_uninstall_drift_running,
    test_ensure_key_placeholder,
]


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    failed = 0
    for fn in TESTS:
        if only and only not in fn.__name__:
            continue
        t0 = time.time()
        try:
            fn()
            print("PASS %s (%.2fs)" % (fn.__name__, time.time() - t0))
        except Exception as e:
            failed += 1
            import traceback
            print("FAIL %s: %s" % (fn.__name__, e))
            traceback.print_exc()
    if failed:
        print("DRIFT REPO FAILED (%d)" % failed)
        return 1
    print("DRIFT REPO OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
