#!/usr/bin/env python3
"""Drift Crack core: release info, download, safe extract, verify and launch.

Drift.exe is never patched. The official ZIP is used as it is and checked
against the release sha256.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
import zipfile

CRACK_VERSION = "0.1.7"
DRIFT_VERSION = "1.3.68"
RELEASE_ID = "26a48fb39990cc51de45e4f1dcd994e0"

DRIFTEXT_URL = "https://kfcclient.com/api/endpoint/driftext.json"
DRIFTEXT_URL_ALT = "https://www.kfcclient.com/api/endpoint/driftext.json"
ACTIVE_RELEASE_URL = "https://key.kfcclient.com/api/v1/auth/active-release"
OFFICIAL_ZIP_URL = "https://gitlab.com/rackjhon81/drift/-/raw/main/archives/Drift.zip?inline=false"
MIRROR_DRIFTEXT_URL = "https://raw.githubusercontent.com/ezurinho/drift-crack/main/driftext.json"
MIRROR_ZIP_URL = "https://github.com/ezurinho/drift-crack/releases/latest/download/Drift-1.3.68.zip"

EXPECTED_ZIP_SHA256 = "ef6e37a98498977058b4c29300215aeebfff0bff30352461c446600b7ed9b845"
EXPECTED_EXE_SHA256 = "7e16069f9d3d4a23fcf099fb6c41791d1a9b476f166e84fb312c19896d5c46df"
ACCEPTED_DRIFT_SHAS = {EXPECTED_EXE_SHA256: DRIFT_VERSION}

ALLOWED_FILES = (
    "Drift.exe",
    "Drift.release.json",
    "imgui.ini",
    "fonts/fa-solid-900.ttf",
    "fonts/OFL-PlusJakartaSans.txt",
    "fonts/PlusJakartaSans-Bold.ttf",
    "fonts/PlusJakartaSans-Regular.ttf",
    "fonts/PlusJakartaSans-SemiBold.ttf",
)
ALLOWED_DIRS = ("fonts/",)
MAX_ZIP_ENTRIES = 64
MAX_ZIP_BYTES = 128 * 1024 * 1024
MAX_EXTRACT_BYTES = 512 * 1024 * 1024
NO_WINDOW = 0x08000000
USER_AGENT = "DriftCrack/0.1"


def default_base_dir():
    return os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "DriftExternal")


def default_install_dir():
    return os.path.join(default_base_dir(), "Drift")


DEFAULT_BASE_DIR = default_base_dir()
DEFAULT_INSTALL_DIR = default_install_dir()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_SHA_FILE_CACHE = {}


def sha256_file_cached(path):
    """sha256 of a file, cached by (size, mtime). Avoids re-hashing the big exe every check."""
    try:
        st = os.stat(path)
    except OSError:
        return sha256_file(path)
    key = (os.path.abspath(path), st.st_size, st.st_mtime_ns)
    hit = _SHA_FILE_CACHE.get(key)
    if hit is not None:
        return hit
    got = sha256_file(path)
    if len(_SHA_FILE_CACHE) > 32:
        _SHA_FILE_CACHE.clear()
    _SHA_FILE_CACHE[key] = got
    return got


def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return default


def write_json_atomic(path, data):
    folder = os.path.dirname(os.path.abspath(path))
    if folder:
        os.makedirs(folder, exist_ok=True)
    tmp = path + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


PLACEHOLDER_KEY = "DRIFT-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG"
KEY_MIN_LENGTH = 20


def key_file_path(base=None):
    return os.path.join(os.path.abspath(base or DEFAULT_BASE_DIR), "key.txt")


def key_text_valid(data):
    if not isinstance(data, (bytes, bytearray)):
        return False
    data = bytes(data)
    if data[:4] == b"DDP1":
        return len(data) > 4
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return False
    if len(text) < KEY_MIN_LENGTH:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    return len(text.split()) == 1


def ensure_key_placeholder(base=None, log=None):
    """Write the placeholder key.txt when it is missing or too short. Never replaces a valid longer key."""
    path = key_file_path(base)
    try:
        if os.path.isfile(path):
            with open(path, "rb") as f:
                data = f.read()
            if key_text_valid(data):
                return {"ok": True, "path": path, "written": False, "kept": True, "reason": "valid"}
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        raw = PLACEHOLDER_KEY.encode("utf-8")
        tmp = path + ".new"
        try:
            with open(tmp, "wb") as f:
                f.write(raw)
            os.replace(tmp, path)
        except Exception:
            try:
                if os.path.isfile(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            with open(path, "wb") as f:
                f.write(raw)
        if log:
            log("placeholder key.txt written: " + path)
        return {"ok": True, "path": path, "written": True, "kept": False, "reason": "written", "size": len(raw)}
    except Exception as e:
        if log:
            log("placeholder key.txt failed: %s" % e)
        return {"ok": False, "path": path, "written": False, "kept": False, "error": str(e)[:200]}


def _is_hex(value, length):
    value = str(value or "")
    if len(value) != length:
        return False
    return all(c in "0123456789abcdef" for c in value)


def _is_http_url(url):
    return isinstance(url, str) and (url.startswith("https://") or url.startswith("http://"))


def fetch_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def parse_driftext(data):
    if not isinstance(data, dict):
        raise ValueError("driftext.json is not an object")
    version = str(data.get("Version") or "").strip()
    if not version:
        raise ValueError("driftext.json has no Version")
    return {
        "version": version,
        "status": str(data.get("Status") or "").strip(),
        "supported_client": str(data.get("SupportedClientVers") or "").strip(),
        "download_url": str(data.get("DownloadUrl") or "").strip(),
    }


def parse_active_release(data):
    if not isinstance(data, dict):
        raise ValueError("active-release is not an object")
    release_id = str(data.get("release_id") or "").strip()
    version = str(data.get("version") or "").strip()
    channel = str(data.get("channel") or "").strip()
    file_sha256 = str(data.get("file_sha256") or "").strip()
    download_url = str(data.get("download_url") or "").strip()
    if channel != "main":
        raise ValueError("active-release channel is not main")
    if not _is_hex(release_id, 32):
        raise ValueError("active-release release_id is not valid")
    if not _is_hex(file_sha256, 64):
        raise ValueError("active-release file_sha256 is not valid")
    if not version or len(version) > 32:
        raise ValueError("active-release version is not valid")
    if download_url and not _is_http_url(download_url):
        raise ValueError("active-release download_url is not valid")
    return {
        "release_id": release_id,
        "version": version,
        "channel": channel,
        "file_sha256": file_sha256,
        "download_url": download_url,
    }


def latest_release(fetch=None, use_mirror=True):
    """Read driftext.json + active-release. Falls back to the official GitLab ZIP
    and the pinned 1.3.68 hashes when both APIs fail."""
    fetch = fetch or fetch_json
    errors = []

    def try_fetch(label, urls):
        for url in urls:
            if not url:
                continue
            try:
                return url, fetch(url)
            except Exception as e:
                errors.append("%s %s: %s" % (label, url, str(e)[:120]))
        return "", None

    drift_urls = [DRIFTEXT_URL, DRIFTEXT_URL_ALT]
    if use_mirror:
        drift_urls.append(MIRROR_DRIFTEXT_URL)
    drift_raw_url, drift_raw = try_fetch("driftext", drift_urls)
    driftext = None
    if drift_raw is not None:
        try:
            driftext = parse_driftext(drift_raw)
            driftext["url"] = drift_raw_url
        except Exception as e:
            errors.append("driftext parse: %s" % str(e)[:120])

    active_url, active_raw = try_fetch("active", [ACTIVE_RELEASE_URL])
    active = None
    if active_raw is not None:
        try:
            active = parse_active_release(active_raw)
            active["url"] = active_url
        except Exception as e:
            errors.append("active parse: %s" % str(e)[:120])

    source = "fallback"
    version = DRIFT_VERSION
    release_id = RELEASE_ID
    file_sha256 = EXPECTED_EXE_SHA256
    zip_url = OFFICIAL_ZIP_URL

    if active is not None:
        source = "api"
        version = active["version"]
        release_id = active["release_id"]
        file_sha256 = active["file_sha256"]
        zip_url = active["download_url"] or OFFICIAL_ZIP_URL
    else:
        version = DRIFT_VERSION
        release_id = RELEASE_ID
        file_sha256 = EXPECTED_EXE_SHA256
        zip_url = OFFICIAL_ZIP_URL
        source = "driftext" if (driftext is not None and driftext["version"] == DRIFT_VERSION) else "fallback"

    zip_sha256 = ""
    if file_sha256 == EXPECTED_EXE_SHA256 and zip_url == OFFICIAL_ZIP_URL:
        zip_sha256 = EXPECTED_ZIP_SHA256

    return {
        "ok": source != "fallback",
        "source": source,
        "version": version,
        "release_id": release_id,
        "file_sha256": file_sha256,
        "zip_url": zip_url,
        "zip_sha256": zip_sha256,
        "status": driftext["status"] if driftext else "",
        "driftext": driftext,
        "active": active,
        "errors": errors,
        "ts": time.time(),
    }


def accepted_hashes(release=None):
    acc = dict(ACCEPTED_DRIFT_SHAS)
    if isinstance(release, dict):
        sha = str(release.get("file_sha256") or "").lower()
        ver = str(release.get("version") or "")
        if _is_hex(sha, 64) and ver and release.get("source") in ("api", "driftext"):
            acc[sha] = ver
    return acc


def download_zip(dest, url, sha256=None, progress=None, retries=3, timeout=60, chunk=65536):
    """Download url to dest with progress and retries. Checks sha256 when given."""
    dest = os.path.abspath(dest)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    want = str(sha256 or "").lower()
    last = None
    for attempt in range(1, max(1, int(retries)) + 1):
        tmp = dest + ".part"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                total = int(r.headers.get("Content-Length") or 0)
                if total > MAX_ZIP_BYTES:
                    raise ValueError("file is too large")
                done = 0
                h = hashlib.sha256()
                with open(tmp, "wb") as f:
                    while True:
                        buf = r.read(chunk)
                        if not buf:
                            break
                        done += len(buf)
                        if done > MAX_ZIP_BYTES:
                            raise ValueError("file is too large")
                        h.update(buf)
                        f.write(buf)
                        if progress is not None:
                            try:
                                progress(done, total)
                            except Exception:
                                pass
            got = h.hexdigest()
            if want and got != want:
                raise ValueError("sha256 mismatch (got %s)" % got[:16])
            os.replace(tmp, dest)
            return {"ok": True, "path": dest, "sha256": got, "size": done, "attempts": attempt}
        except Exception as e:
            last = e
            try:
                os.remove(tmp)
            except Exception:
                pass
            if attempt < retries:
                time.sleep(min(attempt, 2))
    if isinstance(last, ValueError):
        raise last
    raise RuntimeError("download failed: %s" % last)


def _unsafe_part(part):
    if part in ("", ".", ".."):
        return True
    if part != part.rstrip(" ."):
        return True
    stem = part.split(".")[0].upper()
    if stem in ("CON", "PRN", "AUX", "NUL"):
        return True
    if len(stem) == 4 and stem[:3] in ("COM", "LPT") and stem[3] in "123456789":
        return True
    return False


def safe_extract(zip_path, dest, overwrite_imgui=False, allowed=None):
    """Extract only allowlisted Drift files. Rejects traversal, absolute paths,
    backslashes, symlinks, duplicates and unexpected files."""
    allowed = tuple(allowed or ALLOWED_FILES)
    dest_abs = os.path.abspath(dest)
    os.makedirs(dest_abs, exist_ok=True)
    plan = []
    total = 0
    seen = set()
    with zipfile.ZipFile(zip_path) as z:
        infos = z.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise ValueError("too many package entries")
        for info in infos:
            name = info.filename
            if "\\" in name or name.startswith("/") or ":" in name:
                raise ValueError("unsafe package entry: %r" % name)
            is_dir = name.endswith("/")
            core = name[:-1] if is_dir else name
            parts = core.split("/")
            if any(_unsafe_part(p) for p in parts):
                raise ValueError("unsafe package entry: %r" % name)
            mode = (info.external_attr >> 16) & 0xF000
            if mode == 0xA000:
                raise ValueError("symlink entry: %r" % name)
            key = core.lower()
            if key in seen:
                raise ValueError("duplicate package entry: %r" % name)
            seen.add(key)
            if is_dir:
                if name not in ALLOWED_DIRS:
                    raise ValueError("unexpected package directory: %r" % name)
                continue
            if name not in allowed:
                raise ValueError("unexpected package file: %r" % name)
            if name == "Drift.exe":
                limit = 128 * 1024 * 1024
            elif name in ("Drift.release.json", "imgui.ini"):
                limit = 1024 * 1024
            else:
                limit = 16 * 1024 * 1024
            if info.file_size > limit or total + info.file_size > MAX_EXTRACT_BYTES:
                raise ValueError("package is too large")
            total += info.file_size
            plan.append((info, name))
        extracted = []
        for info, name in plan:
            if name == "imgui.ini" and not overwrite_imgui and os.path.exists(os.path.join(dest_abs, "imgui.ini")):
                continue
            target = os.path.abspath(os.path.join(dest_abs, *name.split("/")))
            if not (target == dest_abs or target.startswith(dest_abs + os.sep)):
                raise ValueError("path escape: %r" % name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            extracted.append(name)
    return extracted


def verify_drift(install_dir, accepted=None):
    """Check Drift.exe exists and its sha256 is one of the accepted hashes."""
    exe = os.path.join(install_dir, "Drift.exe")
    acc = dict(ACCEPTED_DRIFT_SHAS)
    if accepted:
        acc.update({str(k).lower(): str(v) for k, v in accepted.items()})
    if not os.path.isfile(exe):
        return {"ok": False, "exists": False, "sha256": "", "version": "", "size": 0, "reason": "Drift.exe is missing"}
    try:
        got = sha256_file_cached(exe)
        size = os.path.getsize(exe)
    except Exception as e:
        return {"ok": False, "exists": True, "sha256": "", "version": "", "size": 0, "reason": "cannot read Drift.exe: %s" % str(e)[:120]}
    ver = acc.get(got.lower(), "")
    if ver:
        return {"ok": True, "exists": True, "sha256": got, "version": ver, "size": size, "reason": ""}
    return {"ok": False, "exists": True, "sha256": got, "version": "", "size": size, "reason": "Drift.exe sha256 is not an accepted hash"}


def apply_release(zip_path, install_dir, expected_exe_sha=None, accepted=None, overwrite_imgui=False):
    """Extract the ZIP into a staging folder, verify Drift.exe, copy into install_dir
    with backup and rollback. Keeps the installed imgui.ini unless overwrite_imgui."""
    install_abs = os.path.abspath(install_dir)
    parent = os.path.dirname(install_abs)
    os.makedirs(parent, exist_ok=True)
    stage = tempfile.mkdtemp(prefix="drift-stage-", dir=parent)
    backup = tempfile.mkdtemp(prefix="drift-backup-", dir=parent)
    written = []
    try:
        files = safe_extract(zip_path, stage, overwrite_imgui=True)
        if "Drift.exe" not in files:
            raise ValueError("package has no Drift.exe")
        got = sha256_file(os.path.join(stage, "Drift.exe"))
        acc = accepted_hashes()
        if accepted:
            acc.update({str(k).lower(): str(v) for k, v in accepted.items()})
        want = str(expected_exe_sha or "").lower()
        if want:
            if got != want:
                raise ValueError("Drift.exe sha256 mismatch (got %s)" % got[:16])
        else:
            if got not in acc:
                raise ValueError("Drift.exe sha256 is not an accepted hash")
        ver = acc.get(got, "")
        os.makedirs(install_abs, exist_ok=True)
        for name in files:
            if name == "imgui.ini" and not overwrite_imgui and os.path.exists(os.path.join(install_abs, "imgui.ini")):
                continue
            dst = os.path.join(install_abs, *name.split("/"))
            if os.path.exists(dst):
                bkp = os.path.join(backup, *name.split("/"))
                os.makedirs(os.path.dirname(bkp), exist_ok=True)
                shutil.copy2(dst, bkp)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            tmp = dst + ".new"
            shutil.copy2(os.path.join(stage, *name.split("/")), tmp)
            try:
                os.replace(tmp, dst)
            except Exception:
                try:
                    os.remove(tmp)
                except Exception:
                    pass
                raise
            written.append(name)
        after = sha256_file(os.path.join(install_abs, "Drift.exe"))
        if after != got:
            raise ValueError("installed Drift.exe failed verification")
        return {"ok": True, "files": written, "sha256": got, "version": ver}
    except Exception:
        for name in reversed(written):
            dst = os.path.join(install_abs, *name.split("/"))
            bkp = os.path.join(backup, *name.split("/"))
            try:
                if os.path.exists(bkp):
                    shutil.copy2(bkp, dst)
                elif os.path.exists(dst):
                    os.remove(dst)
            except Exception:
                pass
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        shutil.rmtree(backup, ignore_errors=True)


def launch_drift(install_dir):
    """Start Drift.exe normally. Only call this when the user asks to open Drift."""
    exe = os.path.join(install_dir, "Drift.exe")
    if not os.path.isfile(exe):
        raise FileNotFoundError("Drift.exe is not installed: " + exe)
    return subprocess.Popen([exe], cwd=install_dir, close_fds=True)


def _powershell(cmd, timeout=30):
    return subprocess.run(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", cmd],
        capture_output=True, text=True, creationflags=NO_WINDOW, timeout=timeout,
    )


def ensure_defender_exclusion(folder, log=None, run=None):
    """Add the folder to Defender exclusions only if Defender is on and the folder is missing."""
    run = run or _powershell

    def say(msg):
        if log:
            try:
                log(msg)
            except Exception:
                pass

    try:
        r = run("(Get-MpComputerStatus).RealTimeProtectionEnabled")
        if "true" not in (getattr(r, "stdout", "") or "").lower():
            return {"ok": True, "skipped": "defender_off"}
        r = run("(Get-MpPreference).ExclusionPath")
        target = os.path.normcase(os.path.abspath(folder)).rstrip("\\")
        paths = [os.path.normcase(x.strip()).rstrip("\\") for x in (getattr(r, "stdout", "") or "").splitlines() if x.strip()]
        covered = any(target == p or target.startswith(p + "\\") or p.startswith(target + "\\") for p in paths)
        if covered:
            return {"ok": True, "skipped": "already_excluded"}
        safe = os.path.abspath(folder).replace("'", "''")
        run("Add-MpPreference -ExclusionPath '%s' -ErrorAction SilentlyContinue" % safe)
        say("Defender exclusion added for %s" % folder)
        return {"ok": True, "added": True}
    except Exception as e:
        return {"ok": False, "error": str(e)[:120]}
