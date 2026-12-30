#!/usr/bin/env python3
"""Drift Crack sandbox tests. Runs offline in temp folders and prints DRIFT REPO OK."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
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

        try:
            dc.launch_drift(sb.install)
            raise AssertionError("launch_drift should not run in tests")
        except Exception:
            pass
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
                assert st["version"] == "0.1.0", st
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
                assert res["ok"] is True and res["action"] == "diagnose" and res["status"]["version"] == "0.1.0", res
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
    assert vj and vj.get("version") == "0.1.0", vj
    files = vj.get("files", {})
    for name in ("DriftSetup.exe", "DriftAutoPatch.exe", "drift_core.py", "drift_autopatch.py", "crack_ui.js"):
        assert name in files and files[name].get("sha256") and files[name].get("url"), name
    hj = dc.read_json(os.path.join(ROOT, "hashes.json"))
    assert hj and hj.get("drift", {}).get("exe_sha256") == dc.EXPECTED_EXE_SHA256, hj
    assert hj.get("drift", {}).get("zip_sha256") == dc.EXPECTED_ZIP_SHA256, hj
    assert os.path.isfile(os.path.join(ROOT, "README.md"))
    assert os.path.isfile(os.path.join(ROOT, "notes_v0.1.0.md"))
    assert os.path.isfile(os.path.join(ROOT, ".gitignore"))
    src = open(os.path.join(INSTALLER_DIR, "DriftSetup.py"), encoding="utf-8").read()
    for flag in ("--silent", "--repair", "--dir", "--test"):
        assert flag in src, flag


def test_misc_helpers():
    with sandbox() as sb:
        # version helpers
        assert ap._ver_tuple("0.1.0") == (0, 1, 0) and ap._ver_tuple("bad") == (0,)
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
    test_ui_and_repo_files,
    test_misc_helpers,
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
