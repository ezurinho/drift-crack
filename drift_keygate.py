#!/usr/bin/env python3
"""Drift key-gate bypass helpers: proof replies + in-memory key blob patch.

The client verifies server-signed activation tokens with RSA keyA + pin ctxA
(and lease tokens with keyB + pin ctxB). This module:
- builds and encodes our RSA-2048 keys into the 4 .rdata blobs (keyA/ctxA/keyB/ctxB)
- patches the 4 blobs in a running Drift.exe (VirtualProtectEx + WriteProcessMemory)
- serves dynamic /validate, /redeem, /activate and active-release replies.

No Drift.exe file is modified and no .text / VM bytecode is touched.
See DRIFT_KEY_PLAN.md and PROOF_VERIFY.md for the addresses and wire format.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import ctypes
    import ctypes.wintypes as wt
except Exception:
    ctypes = None
    wt = None

ASSET_MAC = "33032dc2bcd975069e84f94154c2ac330ad24eebf62cbe5b80c3cf4f8c22134e"
KEY_HOST = "key.kfcclient.com"
KEY_ID = "local-drift-key"
EXPIRES_AT = "2099-01-01T00:00:00Z"
TOKEN_TTL = 3600
DEFAULT_HOST = "127.0.0.2"
DEFAULT_PORT = 443
ACTIVE_RELEASE_URL = "https://key.kfcclient.com/api/v1/auth/active-release"
MANIFEST_PATH = "/api/v1/auth/active-release"
VALIDATE_PATH = "/api/v1/keys/validate"
REDEEM_PATH = "/api/v1/keys/redeem"
ACTIVATE_PATH = "/api/v1/keys/activate"
LEASE_PATH = "/api/v1/keys/lease/issue"
LEASE_RENEW_PATH = "/api/v1/keys/lease/renew"
LEASE_KIND = "session_lease"
LEASE_V = 1
LEASE_TTL = 3600
OFFSETS_PATH = "/api/v1/keys/offsets"
OFFSETS_TTL = 600
OFFSETS_PROTOCOL = 3
OFFSETS_ALG = "AES-256-GCM"
OFFSETS_V2_PREFIX = "drift-offsets-response-v2|"
OFFSETS_V3_PREFIX = "drift-offsets-response-v3|"
OFFSETS_KEY_PREFIX = b"drift-offsets-v2|"

REQUIRED_FIELDS = ("hwid", "nonce", "release_id", "release_channel", "text_sha256", "file_sha256")
REQUEST_FIELDS = (
    "client_type", "key", "hwid", "nonce", "release_id", "release_channel",
    "release_version", "file_sha256", "text_sha256", "timestamp", "pc_username", "signature",
)

DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")

KEY_SPECS = {
    "keyA": {"va": 0x140A34E70, "rva": 0xA34E70, "file_off": 0xA33C70, "size": 294, "init": 0x4D, "addc": 0x5D, "subc": 0x41},
    "ctxA": {"va": 0x140A34FA0, "rva": 0xA34FA0, "file_off": 0xA33DA0, "size": 64, "init": 0xD7, "addc": 7, "subc": 0x1B},
    "keyB": {"va": 0x140A34FE0, "rva": 0xA34FE0, "file_off": 0xA33DE0, "size": 294, "init": 2, "addc": -0x5E, "subc": 0x65},
    "ctxB": {"va": 0x140A35110, "rva": 0xA35110, "file_off": 0xA33F10, "size": 64, "init": 0x78, "addc": -8, "subc": 0x3F},
    "keyC": {"va": 0x140A35150, "rva": 0xA35150, "file_off": 0xA33F50, "size": 294, "init": 0x37, "addc": 0x67, "subc": 0x6B},
    "ctxC": {"va": 0x140A35280, "rva": 0xA35280, "file_off": 0xA34080, "size": 64, "init": 0x2D, "addc": 0x3D, "subc": 0x31},
}
BLOB_ORDER = ("keyA", "ctxA", "keyB", "ctxB", "keyC", "ctxC")

PAGE_READWRITE = 0x04
MEM_COMMIT_RESERVE = 0x3000
PROCESS_ACCESS = 0x0438


def _crypto():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    return hashes, serialization, padding, rsa


def _write_bytes(path, data):
    folder = os.path.dirname(os.path.abspath(path))
    if folder:
        os.makedirs(folder, exist_ok=True)
    tmp = "%s.%d.%d.new" % (path, os.getpid(), threading.get_ident())
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def _json_bytes(obj):
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _json_safe(value):
    try:
        text = json.dumps(value)
    except Exception:
        return False
    return len(text) <= 2000


def _header(headers, name):
    if headers is None:
        return ""
    try:
        value = headers.get(name)
        if value is not None:
            return value
    except Exception:
        pass
    low = name.lower()
    try:
        for key in headers.keys():
            if str(key).lower() == low:
                return headers.get(key) or ""
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# Blob encode/decode (verified round-trip against Drift.exe 1.3.68)
# ---------------------------------------------------------------------------
def encode_blob(out, init, addc, subc):
    src = bytearray(len(out))
    prev = init
    for i, b in enumerate(out):
        src[i] = ((b ^ ((prev + 0x3B * i + addc) & 0xFF)) + 7 * i + subc) & 0xFF
        prev = b
    return bytes(src)


def decode_blob(src, init, addc, subc):
    out = bytearray(len(src))
    prev = init
    for i, s in enumerate(src):
        b = ((s - 7 * i - subc) & 0xFF) ^ ((prev + 0x3B * i + addc) & 0xFF)
        out[i] = b
        prev = b
    return bytes(out)


def encode_key_blob(name, plain):
    sp = KEY_SPECS[name]
    if len(plain) != sp["size"]:
        raise ValueError("%s must be %d bytes" % (name, sp["size"]))
    return encode_blob(plain, sp["init"], sp["addc"], sp["subc"])


def decode_key_blob(name, src):
    sp = KEY_SPECS[name]
    if len(src) != sp["size"]:
        raise ValueError("%s must be %d bytes" % (name, sp["size"]))
    return decode_blob(src, sp["init"], sp["addc"], sp["subc"])


# ---------------------------------------------------------------------------
# RSA helpers (pure Python verify, cryptography only for keygen/sign/cert)
# ---------------------------------------------------------------------------
def parse_spki(der):
    def tlv(b, off):
        tag = b[off]
        off += 1
        length = b[off]
        off += 1
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(b[off:off + n], "big")
            off += n
        return tag, b[off:off + length], off + length

    tag, outer, _ = tlv(der, 0)
    if tag != 0x30:
        raise ValueError("SPKI is not a sequence")
    tag, _alg, off = tlv(outer, 0)
    tag, bitstr, off = tlv(outer, off)
    if tag != 0x03 or not bitstr or bitstr[0] != 0:
        raise ValueError("SPKI key is not a bit string")
    tag, keyseq, _ = tlv(bitstr, 1)
    if tag != 0x30:
        raise ValueError("SPKI RSA key is not a sequence")
    tag, nb, off2 = tlv(keyseq, 0)
    if tag != 0x02:
        raise ValueError("SPKI modulus is not an integer")
    n = int.from_bytes(nb, "big")
    tag, eb, _ = tlv(keyseq, off2)
    if tag != 0x02:
        raise ValueError("SPKI exponent is not an integer")
    e = int.from_bytes(eb, "big")
    return n, e


def rsa_verify_sha256(der, digest, sig):
    if len(digest) != 32:
        return False
    try:
        n, e = parse_spki(der)
    except Exception:
        return False
    k = (n.bit_length() + 7) // 8
    if len(sig) != k or k < 3:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = DIGESTINFO_SHA256 + digest
    return em == b"\x00\x01" + b"\xff" * (k - 3 - len(t)) + b"\x00" + t


def key_pin(der):
    return hashlib.sha256(der).hexdigest()


def b64d(s):
    if isinstance(s, bytes):
        s = s.decode("ascii")
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s)


def b64d_strict(s):
    if isinstance(s, str):
        s = s.encode("ascii")
    return base64.b64decode(s, validate=True)


def split_token(token):
    if not isinstance(token, str) or "." not in token:
        return None, None
    payload_b64, sig_b64 = token.split(".", 1)
    if not payload_b64 or not sig_b64 or "." in sig_b64:
        return None, None
    return payload_b64, sig_b64


def decode_token(token):
    payload_b64, sig_b64 = split_token(token)
    if payload_b64 is None:
        return None, None
    try:
        return b64d_strict(payload_b64), b64d_strict(sig_b64)
    except Exception:
        return None, None


def sign_token(payload, priv):
    hashes, _serialization, padding, _rsa = _crypto()
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = priv.sign(raw, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(raw).decode("ascii") + "." + base64.b64encode(sig).decode("ascii")


def verify_token(token, der, pin=None):
    raw, sig = decode_token(token)
    if raw is None:
        return False, None
    if pin is not None:
        if isinstance(pin, bytes):
            pin = pin.decode("ascii", "replace")
        if key_pin(der) != str(pin).lower():
            return False, None
    if not rsa_verify_sha256(der, hashlib.sha256(raw).digest(), sig):
        return False, None
    return True, raw


def _token_payload(token):
    raw, _sig = decode_token(token)
    if raw is None:
        return {}
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return {}
    return obj if isinstance(obj, dict) else {}


# ---------------------------------------------------------------------------
# Key files + 4 patch blobs
# ---------------------------------------------------------------------------
def key_info_from_pem(pem_bytes):
    _hashes, serialization, _padding, _rsa = _crypto()
    priv = serialization.load_pem_private_key(pem_bytes, password=None)
    der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if len(der) != 294:
        raise ValueError("unexpected SPKI length %d" % len(der))
    n, e = parse_spki(der)
    if n.bit_length() != 2048 or e != 65537:
        raise ValueError("key is not RSA-2048 e=65537")
    return {"priv": priv, "pem": pem_bytes, "der": der, "pin": key_pin(der)}


def make_keypair():
    _hashes, serialization, _padding, rsa = _crypto()
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if len(der) != 294:
        raise ValueError("unexpected SPKI length %d" % len(der))
    n, e = parse_spki(der)
    if n.bit_length() != 2048 or e != 65537:
        raise ValueError("key is not RSA-2048 e=65537")
    pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {"priv": priv, "pem": pem, "der": der, "pin": key_pin(der)}


def _key_file_paths(key_dir, name):
    return (
        os.path.join(key_dir, name + ".pem"),
        os.path.join(key_dir, name + ".der"),
        os.path.join(key_dir, name + "_pin.txt"),
    )


def ensure_keys(key_dir):
    key_dir = os.path.abspath(key_dir)
    os.makedirs(key_dir, exist_ok=True)
    out = {"dir": key_dir}
    for name in ("keyA", "keyB"):
        pem_path, der_path, pin_path = _key_file_paths(key_dir, name)
        info = None
        if os.path.isfile(pem_path):
            try:
                with open(pem_path, "rb") as f:
                    info = key_info_from_pem(f.read())
            except Exception:
                info = None
        if info is None:
            info = make_keypair()
            _write_bytes(pem_path, info["pem"])
        try:
            with open(der_path, "rb") as f:
                der_ok = f.read() == info["der"]
        except Exception:
            der_ok = False
        if not der_ok:
            _write_bytes(der_path, info["der"])
        try:
            with open(pin_path, "r", encoding="ascii", errors="replace") as f:
                pin_ok = f.read().strip() == info["pin"]
        except Exception:
            pin_ok = False
        if not pin_ok:
            _write_bytes(pin_path, (info["pin"] + "\n").encode("ascii"))
        out["priv" + name[-1]] = info["priv"]
        out["der" + name[-1]] = info["der"]
        out["pin" + name[-1]] = info["pin"]
    return out


def load_keys(key_dir):
    key_dir = os.path.abspath(key_dir)
    out = {"dir": key_dir}
    for name in ("keyA", "keyB"):
        pem_path = os.path.join(key_dir, name + ".pem")
        with open(pem_path, "rb") as f:
            info = key_info_from_pem(f.read())
        out["priv" + name[-1]] = info["priv"]
        out["der" + name[-1]] = info["der"]
        out["pin" + name[-1]] = info["pin"]
    return out


def _pin_bytes(pin):
    if isinstance(pin, bytes):
        return pin
    return str(pin).encode("ascii")


def make_blobs(derA, pinA, derB, pinB):
    plains = {
        "keyA": bytes(derA),
        "ctxA": _pin_bytes(pinA),
        "keyB": bytes(derB),
        "ctxB": _pin_bytes(pinB),
        "keyC": bytes(derB),
        "ctxC": _pin_bytes(pinB),
    }
    for name in ("keyA", "keyB", "keyC"):
        der = plains[name]
        n, e = parse_spki(der)
        if n.bit_length() != 2048 or e != 65537:
            raise ValueError("%s is not RSA-2048 e=65537" % name)
        want_pin = hashlib.sha256(der).hexdigest().encode("ascii")
        got_pin = plains["ctx" + name[-1]]
        if got_pin != want_pin:
            raise ValueError("%s pin does not match the key" % name)
    blobs = []
    for name in BLOB_ORDER:
        sp = KEY_SPECS[name]
        plain = plains[name]
        if len(plain) != sp["size"]:
            raise ValueError("%s must be %d bytes" % (name, sp["size"]))
        enc = encode_blob(plain, sp["init"], sp["addc"], sp["subc"])
        if decode_blob(enc, sp["init"], sp["addc"], sp["subc"]) != plain:
            raise ValueError("%s encode round-trip failed" % name)
        blobs.append({
            "name": name,
            "va": sp["va"],
            "rva": sp["rva"],
            "file_off": sp["file_off"],
            "size": sp["size"],
            "init": sp["init"],
            "addc": sp["addc"],
            "subc": sp["subc"],
            "encoded": enc,
            "plain": plain,
            "encoded_hex": enc.hex(),
            "plain_hex": plain.hex(),
            "plain_sha256": hashlib.sha256(plain).hexdigest(),
        })
    return blobs


def _blob_bytes(blob):
    enc = blob.get("encoded")
    if enc is None:
        enc = bytes.fromhex(blob.get("encoded_hex") or "")
    elif isinstance(enc, str):
        enc = bytes.fromhex(enc)
    plain = blob.get("plain")
    if plain is None:
        plain = bytes.fromhex(blob.get("plain_hex") or "")
    elif isinstance(plain, str):
        plain = bytes.fromhex(plain)
    return bytes(enc), bytes(plain)


def blobs_to_json(blobs):
    items = []
    for blob in blobs:
        enc, plain = _blob_bytes(blob)
        item = {k: v for k, v in blob.items() if k not in ("encoded", "plain", "encoded_hex", "plain_hex")}
        item["encoded_hex"] = enc.hex()
        item["plain_hex"] = plain.hex()
        items.append(item)
    return {"version": 1, "asset_mac": ASSET_MAC, "key_id": KEY_ID, "blobs": items}


def blobs_from_json(data):
    items = data.get("blobs") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("blob file has no blobs list")
    out = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("bad blob entry")
        blob = dict(item)
        if not blob.get("encoded_hex") or not blob.get("plain_hex"):
            raise ValueError("blob %s is missing hex data" % blob.get("name"))
        blob["encoded"] = bytes.fromhex(blob["encoded_hex"])
        blob["plain"] = bytes.fromhex(blob["plain_hex"])
        out.append(blob)
    return out


def save_blobs(path, blobs):
    data = blobs_to_json(blobs)
    _write_bytes(path, json.dumps(data, indent=1).encode("utf-8"))
    return data


def load_blobs(path):
    with open(path, "r", encoding="utf-8") as f:
        return blobs_from_json(json.load(f))


# ---------------------------------------------------------------------------
# Release manifest
# ---------------------------------------------------------------------------
def manifest_payload(manifest):
    sig_field = manifest.get("release_signature") if isinstance(manifest, dict) else None
    if not isinstance(sig_field, str) or "." not in sig_field:
        raise ValueError("manifest has no release_signature")
    payload_b64, sig_b64 = sig_field.split(".", 1)
    if not payload_b64 or not sig_b64:
        raise ValueError("manifest release_signature is incomplete")
    return b64d(payload_b64)


def resign_manifest(manifest_bytes, priv):
    hashes, _serialization, padding, _rsa = _crypto()
    manifest = json.loads(bytes(manifest_bytes).decode("utf-8-sig"))
    payload = manifest_payload(manifest)
    sig = priv.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    manifest["release_signature"] = (
        base64.b64encode(payload).decode("ascii") + "." + base64.b64encode(sig).decode("ascii")
    )
    return json.dumps(manifest, separators=(",", ":")).encode("utf-8")


def prepare_manifest(manifest_bytes, priv=None, resign=False):
    if not resign:
        return bytes(manifest_bytes)
    if priv is None:
        raise ValueError("priv is required to re-sign the manifest")
    return resign_manifest(manifest_bytes, priv)


def verify_manifest_signature(manifest_bytes, der):
    manifest = json.loads(bytes(manifest_bytes).decode("utf-8-sig"))
    payload = manifest_payload(manifest)
    sig_b64 = manifest["release_signature"].split(".", 1)[1]
    sig = b64d(sig_b64)
    ok = rsa_verify_sha256(der, hashlib.sha256(payload).digest(), sig)
    return ok, payload


def load_manifest(path):
    with open(path, "rb") as f:
        return f.read()


def save_manifest(path, data):
    _write_bytes(path, bytes(data))
    return path


def fetch_manifest(url=ACTIVE_RELEASE_URL, timeout=15):
    req = urllib.request.Request(
        url, headers={"User-Agent": "DriftClient/1.0", "Accept": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ---------------------------------------------------------------------------
# Dynamic proof replies
# ---------------------------------------------------------------------------
def missing_fields(req):
    if not isinstance(req, dict):
        return list(REQUIRED_FIELDS)
    return [name for name in REQUIRED_FIELDS if name not in req]


def asset_mac_for(session_token):
    return hmac.new(session_token.encode("ascii"), ASSET_MAC.encode("ascii"), hashlib.sha256).hexdigest()


def activation_payload(req, session_token, now, key_id=KEY_ID, expires_at=EXPIRES_AT, ttl=TOKEN_TTL):
    return {
        "kind": "activation_proof",
        "hwid": req["hwid"],
        "request_nonce": req["nonce"],
        "key_id": key_id,
        "release_id": req["release_id"],
        "release_channel": req["release_channel"],
        "text_sha256": req["text_sha256"],
        "file_sha256": req["file_sha256"],
        "asset_sha256": ASSET_MAC,
        "session_token_sha256": hashlib.sha256(session_token.encode("ascii")).hexdigest(),
        "license_expires_at": expires_at,
        "exp": int(now) + int(ttl),
        "iat": int(now),
    }


def validate_reply(req, priv, key_id=KEY_ID, expires_at=EXPIRES_AT, ttl=TOKEN_TTL, now=None, session_token=None):
    now = int(time.time()) if now is None else int(now)
    session_token = session_token or secrets.token_hex(32)
    payload = activation_payload(req, session_token, now, key_id=key_id, expires_at=expires_at, ttl=ttl)
    token = sign_token(payload, priv)
    return {
        "valid": True,
        "error": False,
        "activation_token": token,
        "key_id": key_id,
        "expires_at": expires_at,
        "session_token": session_token,
        "asset_mac": asset_mac_for(session_token),
    }


def redeem_reply():
    return {"success": True, "error": False}


def activate_reply():
    return {"activated": True}


def lease_payload(req, lease_id, session_token, now, ttl=LEASE_TTL, kind=LEASE_KIND):
    return {
        "kind": kind,
        "v": LEASE_V,
        "lease_id": lease_id,
        "hwid": req.get("hwid", ""),
        "session_sha256": hashlib.sha256(session_token.encode("ascii")).hexdigest(),
        "release_id": req.get("release_id", ""),
        "release_channel": req.get("release_channel", ""),
        "text_sha256": req.get("text_sha256", ""),
        "file_sha256": req.get("file_sha256", ""),
        "iat": int(now),
        "exp": int(now) + int(ttl),
        "request_nonce": req.get("nonce", ""),
    }


def lease_reply(req, priv_b, session_token, now=None, ttl=LEASE_TTL, lease_id=None, renew_nonce=None, kind=LEASE_KIND):
    now = int(time.time()) if now is None else int(now)
    lease_id = lease_id or secrets.token_hex(16)
    renew_nonce = renew_nonce or secrets.token_hex(32)
    payload = lease_payload(req, lease_id, session_token, now, ttl=ttl, kind=kind)
    token = sign_token(payload, priv_b)
    return {
        "success": True,
        "error": False,
        "lease": token,
        "lease_token": token,
        "token": token,
        "lease_id": lease_id,
        "renew_nonce": renew_nonce,
        "iat": now,
        "exp": now + int(ttl),
    }


OFFSETS_NAMES = (
    "AbsolutePosition AccountAge Adornee Alloc_Malloc Anchored AnchoredMask AngularVelocity AnimationId "
    "AtmosphereColor AtmosphereDecay AtmosphereDensity AtmosphereGlare AtmosphereHaze AttributeToNext "
    "AttributeToValue Attribute_Key Attribute_Size Attribute_TypeIdRva Attribute_Value "
    "AttributesMap_Attributes AttributesMap_Length AutoJumpEnabled AutoRotate BanningEnabled "
    "BasePartCastShadow BasePartColor3 BasePartReflectance BeamBrightness BeamColor BeamLightEmission "
    "BeamLightInfuence BloomEnabled BloomIntensity BloomSize BloomThreshold BlurEnabled BlurSize CFrame "
    "CachedItemFileMesh Camera CameraMaxZoomDistance CameraMinZoomDistance CameraMode CameraPos "
    "CameraRotation CameraSubject CameraType CanCollideMask CanQueryMask CanTouchMask "
    "CharacterAppearanceId CharacterMeshBodyPart CharacterMeshMeshId Children ChildrenEnd ClassDescriptor "
    "ClassDescriptorToClassName ClickDetectorMaxActivationDistance ClockTime ColorCorrectionBrightness "
    "ColorCorrectionContrast ColorCorrectionEnabled ColorCorrectionTintColor CreatorId Creator_create "
    "Creator_isCreatable DataModelDeleterPointer DataModelPrimitiveCount DataModelToRenderView1 "
    "DataModelToRenderView2 DataModelToRenderView3 DataSenderMaxBandwidthBps DecalTexture Deleter "
    "DeleterBack DepthOfFieldEnabled Dimensions DisplayName EvaluateStateMachine FFlagList FFlagToFlag "
    "FFlagToValue FOV FakeDataModelPointer FakeDataModelToDataModel FallenPartsDestroyHeight FogColor "
    "FogEnd FogStart ForceNewAFKDuration FramePositionOffsetX FramePositionOffsetY FramePositionX "
    "FramePositionY FrameRotation FrameSizeOffsetX FrameSizeOffsetY FrameSizeX FrameSizeY FrameVisible "
    "GameId GameLoaded Gravity Health HealthDisplayDistance HipHeight HumanoidDisplayName "
    "HumanoidIsWalking HumanoidState HumanoidStateId InputObject InputObject2 InsetMaxX InsetMaxY "
    "InsetMinX InsetMinY InstanceAttributePointer1 InstanceAttributePointer2 InstanceCapabilities "
    "Instance_ComponentMap Instance_SetAttribute Instance_SetParent JobEnd JobId JobStart Job_Name "
    "JobsPointer JumpHeight JumpPower LightingAmbient LightingBrightness LightingClockTime "
    "LightingGlobalShadows LightingOutdoorAmbient LocalPlayer LocalScriptByteCode "
    "LocalScriptBytecodePointer LocalScriptHash LruNodeAssetId LruNodeCachedItem LruNodeNext "
    "LuaState_Base LuaState_Global LuaState_Top LuauGlobal_GCthreshold LuauGlobal_currentwhite "
    "LuauGlobal_dummynode_rva LuauGlobal_gcgoal LuauGlobal_gcopages LuauGlobal_gcopages_end "
    "LuauGlobal_gcopages_large LuauGlobal_gcopages_sizeclass LuauGlobal_gcstate LuauGlobal_gcstepmul "
    "LuauGlobal_gcstepsize LuauGlobal_gray LuauGlobal_grayagain LuauGlobal_mainthread "
    "LuauGlobal_page_next_all LuauGlobal_page_next_free LuauGlobal_strt_hash LuauGlobal_strt_nuse "
    "LuauGlobal_strt_size LuauGlobal_totalbytes LuauGlobal_weak LuauTable_array LuauTable_gclist "
    "LuauTable_lsizenode LuauTable_node LuauTable_sizearray LuauTable_tt MCPCache MCPLruCache "
    "MCPLruHolder Massless MaterialType MaxHealth MaxSlopeAngle MeshDataFaces MeshDataFacesEnd "
    "MeshDataVertices MeshDataVerticesEnd MeshPartColor3 MeshPartMeshId MeshPartMeshIdAlt MeshPartTexture "
    "ModelInstance ModelPrimaryPart ModelScale ModuleScriptByteCode ModuleScriptBytecodePointer "
    "ModuleScriptHash MoonTextureId MousePosition MouseSensitivity MoveDirection Name NameContainer "
    "NameDisplayDistance NameSize NextGenReplicatorEnabledRead3 NextGenReplicatorEnabledWrite4 "
    "NextGenReplicatorEnabledWriteServerSync OnDemandInstance OutdoorAmbient Parent PartSize "
    "PhysicsSenderMaxBandwidthBps PhysicsSenderMaxBandwidthBpsScaling Ping PlaceId PlaceVersion "
    "PlayerConfigurerPointer PlayerMouse Position Primitive PrimitiveFlags PrimitiveValidateValue "
    "PrimitivesPointer1 PrimitivesPointer2 ProximityPromptActionText ProximityPromptEnabled "
    "ProximityPromptGamepadKeyCode ProximityPromptHoldDuraction ProximityPromptKeyCode "
    "ProximityPromptMaxActivationDistance ProximityPromptMaxObjectText ProximityPromptRequiresLineOfSight "
    "RaycastBoundDesc RaycastBoundFn ReadOnlyGravity Reflection_CreatorTable Reflection_EntryValue "
    "Reflection_NameRegistry Reflection_NameTable Reflection_TableEmpty Reflection_TableEnd "
    "Reflection_TableStart Reflection_TableStride RenderJobToDataModel RenderJobToFakeDataModel "
    "RenderJobToRenderView RequireBypass RigType RootPartR15 RootPartR6 Rotation RunContext Sandboxed "
    "ScreenGuiEnabled ScriptContext ScriptContextVm_LuaState ScriptContextVm_LuaStateAlt "
    "ScriptContextVm_VmWrapper ScriptContextVm_VmWrapper2 ScriptContextVm_VmWrapperBig Sit SkyboxBk "
    "SkyboxDn SkyboxFt SkyboxLf SkyboxRt SkyboxUp SoundId SpecialMeshMeshId SpecialMeshOffset "
    "SpecialMeshScale StarCount StringLength SunRaysEnabled SunTextureId TagList TaskSchedulerMaxFPS "
    "TaskSchedulerPointer Team TeamColor TextLabelText TextLabelVisible Tool_Grip_Position Transparency "
    "UserId Value ValueGetSetToValue Velocity Viewport ViewportSize VisualEngine VisualEnginePointer "
    "VisualEngineToDataModel1 VisualEngineToDataModel2 VtRva_BindableEvent_Slot7 VtRva_Camera_Slot0 "
    "VtRva_ClickDetector_Slot7 VtRva_DataModel_Slot0 VtRva_Explosion_Slot7 VtRva_Humanoid_Slot0 "
    "VtRva_ImageButton_Slot7 VtRva_Player_Slot0 VtRva_ProximityPrompt_Slot7 VtRva_RemoteEvent_Slot7 "
    "VtRva_RemoteFunction_Slot7 VtRva_TextButton_Slot7 VtRva_Tool_Slot0 VtRva_TouchTransmitter_Slot7 "
    "VtRva_UnreliableRemoteEvent_Slot7 VtRva_WorldRoot_Slot0 WalkSpeed WalkSpeedCheck WaterReflectance "
    "WaterTransparency Workspace WorkspaceCurrentCamera WorkspaceDistributedGameTime WorkspaceGravity "
    "WorkspaceToWorld WorldGravity viewmatrix"
).split()


OFFSETS_BUILD = "version-dad5a61e875c45b3"
REAL_OFFSETS = {"AbsolutePosition":244,"AccountAge":916,"Adornee":216,"Alloc_Malloc":7675824,"Anchored":0,"AnchoredMask":2,"AngularVelocity":236,"AnimationId":168,"AtmosphereColor":160,"AtmosphereDecay":172,"AtmosphereDensity":184,"AtmosphereGlare":188,"AtmosphereHaze":192,"AttributeToNext":88,"AttributeToValue":24,"Attribute_Key":0,"Attribute_Size":88,"Attribute_TypeIdRva":148217904,"Attribute_Value":24,"AttributesMap_Attributes":8,"AttributesMap_Length":16,"AutoJumpEnabled":460,"AutoRotate":461,"BanningEnabled":0,"BasePartCastShadow":288,"BasePartColor3":284,"BasePartReflectance":244,"BeamBrightness":360,"BeamColor":224,"BeamLightEmission":372,"BeamLightInfuence":376,"BloomEnabled":152,"BloomIntensity":160,"BloomSize":164,"BloomThreshold":168,"BlurEnabled":152,"BlurSize":160,"CFrame":176,"CachedItemFileMesh":64,"Camera":1232,"CameraMaxZoomDistance":928,"CameraMinZoomDistance":932,"CameraMode":936,"CameraPos":228,"CameraRotation":192,"CameraSubject":176,"CameraType":288,"CanCollideMask":8,"CanQueryMask":32,"CanTouchMask":16,"CharacterAppearanceId":824,"CharacterMeshBodyPart":304,"CharacterMeshMeshId":224,"Children":112,"ChildrenEnd":8,"ClassDescriptor":24,"ClassDescriptorToClassName":8,"ClickDetectorMaxActivationDistance":208,"ClockTime":176,"ColorCorrectionBrightness":220,"ColorCorrectionContrast":228,"ColorCorrectionEnabled":152,"ColorCorrectionTintColor":208,"CreatorId":408,"Creator_create":0,"Creator_isCreatable":16,"DataModelDeleterPointer":0,"DataModelPrimitiveCount":429,"DataModelToRenderView1":480,"DataModelToRenderView2":8,"DataModelToRenderView3":40,"DataSenderMaxBandwidthBps":0,"DecalTexture":456,"Deleter":0,"DeleterBack":0,"DepthOfFieldEnabled":152,"Dimensions":2832,"DisplayName":288,"EvaluateStateMachine":465,"FFlagList":0,"FFlagToFlag":0,"FFlagToValue":0,"FOV":296,"FakeDataModelPointer":155251728,"FakeDataModelToDataModel":504,"FallenPartsDestroyHeight":652,"FogColor":220,"FogEnd":280,"FogStart":284,"ForceNewAFKDuration":0,"FramePositionOffsetX":0,"FramePositionOffsetY":0,"FramePositionX":0,"FramePositionY":0,"FrameRotation":0,"FrameSizeOffsetX":0,"FrameSizeOffsetY":0,"FrameSizeX":0,"FrameSizeY":0,"FrameVisible":837,"GameId":416,"GameLoaded":1512,"Gravity":664,"Health":388,"HealthDisplayDistance":380,"HipHeight":392,"HumanoidDisplayName":160,"HumanoidIsWalking":2622,"HumanoidState":2216,"HumanoidStateId":32,"InputObject":232,"InputObject2":248,"InsetMaxX":0,"InsetMaxY":0,"InsetMinX":0,"InsetMinY":0,"InstanceAttributePointer1":0,"InstanceAttributePointer2":0,"InstanceCapabilities":0,"Instance_ComponentMap":56,"Instance_SetAttribute":0,"Instance_SetParent":31435056,"JobEnd":208,"JobId":264,"JobStart":200,"Job_Name":24,"JobsPointer":0,"JumpHeight":408,"JumpPower":412,"LightingAmbient":184,"LightingBrightness":260,"LightingClockTime":176,"LightingGlobalShadows":308,"LightingOutdoorAmbient":232,"LocalPlayer":280,"LocalScriptByteCode":376,"LocalScriptBytecodePointer":24,"LocalScriptHash":392,"LruNodeAssetId":16,"LruNodeCachedItem":64,"LruNodeNext":0,"LuaState_Base":96,"LuaState_Global":112,"LuaState_Top":72,"LuauGlobal_GCthreshold":80,"LuauGlobal_currentwhite":16,"LuauGlobal_dummynode_rva":113365472,"LuauGlobal_gcgoal":0,"LuauGlobal_gcopages":144,"LuauGlobal_gcopages_end":120,"LuauGlobal_gcopages_large":160,"LuauGlobal_gcopages_sizeclass":168,"LuauGlobal_gcstate":17,"LuauGlobal_gcstepmul":20,"LuauGlobal_gcstepsize":16,"LuauGlobal_gray":40,"LuauGlobal_grayagain":48,"LuauGlobal_mainthread":112,"LuauGlobal_page_next_all":8,"LuauGlobal_page_next_free":24,"LuauGlobal_strt_hash":64,"LuauGlobal_strt_nuse":0,"LuauGlobal_strt_size":56,"LuauGlobal_totalbytes":88,"LuauGlobal_weak":32,"LuauTable_array":40,"LuauTable_gclist":32,"LuauTable_lsizenode":4,"LuauTable_node":24,"LuauTable_sizearray":8,"LuauTable_tt":1,"MCPCache":192,"MCPLruCache":32,"MCPLruHolder":192,"Massless":290,"MaterialType":598,"MaxHealth":416,"MaxSlopeAngle":420,"MeshDataFaces":48,"MeshDataFacesEnd":56,"MeshDataVertices":0,"MeshDataVerticesEnd":8,"MeshPartColor3":284,"MeshPartMeshId":784,"MeshPartMeshIdAlt":0,"MeshPartTexture":832,"ModelInstance":720,"ModelPrimaryPart":600,"ModelScale":324,"ModuleScriptByteCode":288,"ModuleScriptBytecodePointer":24,"ModuleScriptHash":0,"MoonTextureId":176,"MousePosition":188,"MouseSensitivity":0,"MoveDirection":308,"Name":0,"NameContainer":104,"NameDisplayDistance":424,"NameSize":16,"NextGenReplicatorEnabledRead3":0,"NextGenReplicatorEnabledWrite4":0,"NextGenReplicatorEnabledWriteServerSync":0,"OnDemandInstance":0,"OutdoorAmbient":232,"Parent":96,"PartSize":452,"PhysicsSenderMaxBandwidthBps":0,"PhysicsSenderMaxBandwidthBpsScaling":0,"Ping":0,"PlaceId":424,"PlaceVersion":452,"PlayerConfigurerPointer":0,"PlayerMouse":5008,"Position":212,"Primitive":376,"PrimitiveFlags":446,"PrimitiveValidateValue":6,"PrimitivesPointer1":0,"PrimitivesPointer2":0,"ProximityPromptActionText":152,"ProximityPromptEnabled":318,"ProximityPromptGamepadKeyCode":292,"ProximityPromptHoldDuraction":296,"ProximityPromptKeyCode":300,"ProximityPromptMaxActivationDistance":304,"ProximityPromptMaxObjectText":216,"ProximityPromptRequiresLineOfSight":319,"RaycastBoundDesc":145569456,"RaycastBoundFn":176,"ReadOnlyGravity":2600,"Reflection_CreatorTable":154671848,"Reflection_EntryValue":8,"Reflection_NameRegistry":145823864,"Reflection_NameTable":80,"Reflection_TableEmpty":32,"Reflection_TableEnd":8,"Reflection_TableStart":0,"Reflection_TableStride":16,"RenderJobToDataModel":496,"RenderJobToFakeDataModel":408,"RenderJobToRenderView":480,"RequireBypass":0,"RigType":440,"RootPartR15":0,"RootPartR6":0,"Rotation":176,"RunContext":0,"Sandboxed":0,"ScreenGuiEnabled":608,"ScriptContext":1104,"ScriptContextVm_LuaState":0,"ScriptContextVm_LuaStateAlt":0,"ScriptContextVm_VmWrapper":0,"ScriptContextVm_VmWrapper2":0,"ScriptContextVm_VmWrapperBig":0,"Sit":471,"SkyboxBk":224,"SkyboxDn":272,"SkyboxFt":320,"SkyboxLf":368,"SkyboxRt":416,"SkyboxUp":464,"SoundId":176,"SpecialMeshMeshId":224,"SpecialMeshOffset":160,"SpecialMeshScale":172,"StarCount":560,"StringLength":16,"SunRaysEnabled":152,"SunTextureId":512,"TagList":0,"TaskSchedulerMaxFPS":176,"TaskSchedulerPointer":154794632,"Team":784,"TeamColor":1004,"TextLabelText":2744,"TextLabelVisible":837,"Tool_Grip_Position":1152,"Transparency":280,"UserId":184,"Value":160,"ValueGetSetToValue":0,"Velocity":224,"Viewport":644,"ViewportSize":708,"VisualEngine":32,"VisualEnginePointer":149461240,"VisualEngineToDataModel1":2800,"VisualEngineToDataModel2":504,"VtRva_BindableEvent_Slot7":0,"VtRva_Camera_Slot0":0,"VtRva_ClickDetector_Slot7":0,"VtRva_DataModel_Slot0":124076992,"VtRva_Explosion_Slot7":0,"VtRva_Humanoid_Slot0":122982632,"VtRva_ImageButton_Slot7":0,"VtRva_Player_Slot0":124006216,"VtRva_ProximityPrompt_Slot7":0,"VtRva_RemoteEvent_Slot7":0,"VtRva_RemoteFunction_Slot7":0,"VtRva_TextButton_Slot7":0,"VtRva_Tool_Slot0":0,"VtRva_TouchTransmitter_Slot7":0,"VtRva_UnreliableRemoteEvent_Slot7":0,"VtRva_WorldRoot_Slot0":121978432,"WalkSpeed":456,"WalkSpeedCheck":924,"WaterReflectance":544,"WaterTransparency":548,"Workspace":360,"WorkspaceCurrentCamera":1232,"WorkspaceDistributedGameTime":1264,"WorkspaceGravity":664,"WorkspaceToWorld":1072,"WorldGravity":664,"viewmatrix":432}


def default_offsets_plaintext(values=None):
    vals = values or {}
    return json.dumps(
        {name: int(vals.get(name, REAL_OFFSETS.get(name, 0))) for name in OFFSETS_NAMES},
        separators=(",", ":"),
    ).encode("utf-8")


def offsets_key(signature_b64, session_token, nonce):
    raw = (
        OFFSETS_KEY_PREFIX + str(signature_b64).encode("ascii") + b"|"
        + str(session_token).encode("ascii") + b"|" + str(nonce).encode("ascii")
    )
    return hashlib.sha256(raw).digest()


def offsets_aad(release_id, hwid, nonce):
    return (str(release_id) + "|" + str(hwid) + "|" + str(nonce)).encode("ascii")


def offsets_sign(priv_b, message):
    hashes, _serialization, padding, _rsa = _crypto()
    sig = priv_b.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode("ascii")


def offsets_reply(req, priv_b, session_token, plaintext=None, now=None, ttl=OFFSETS_TTL, nonce=None, nonce12=None):
    now = int(time.time()) if now is None else int(now)
    nonce = nonce or secrets.token_hex(16)
    nonce12 = nonce12 or os.urandom(12)
    plaintext = default_offsets_plaintext() if plaintext is None else bytes(plaintext)
    release_id = req.get("release_id", "")
    hwid = req.get("hwid", "")
    text_sha = req.get("text_sha256", "")
    file_sha = req.get("file_sha256", "")
    req_nonce = req.get("nonce", "")
    iat = now
    exp = now + int(ttl)
    sess_hex = hashlib.sha256(session_token.encode("ascii")).hexdigest()
    msg1 = (
        OFFSETS_V2_PREFIX + release_id + "|" + hwid + "|" + OFFSETS_ALG + "|" + nonce + "|" + sess_hex
    ).encode("ascii")
    msg2 = (
        OFFSETS_V3_PREFIX + release_id + "|" + hwid + "|" + OFFSETS_ALG + "|" + nonce + "|" + req_nonce
        + "|" + text_sha + "|" + file_sha + "|" + str(iat) + "|" + str(exp) + "|" + sess_hex
    ).encode("ascii")
    sig1 = offsets_sign(priv_b, msg1)
    sig2 = offsets_sign(priv_b, msg2)
    key = offsets_key(sig1, session_token, nonce)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ct_tag = AESGCM(key).encrypt(nonce12, plaintext, offsets_aad(release_id, hwid, nonce))
    payload = base64.b64encode(nonce12 + ct_tag).decode("ascii")
    return {
        "success": True,
        "release_id": release_id,
        "alg": OFFSETS_ALG,
        "payload": payload,
        "nonce": nonce,
        "signature": sig1,
        "iat": iat,
        "exp": exp,
        "protocol": OFFSETS_PROTOCOL,
        "request_nonce": req_nonce,
        "text_sha256": text_sha,
        "file_sha256": file_sha,
        "signature_v3": sig2,
    }


# ---------------------------------------------------------------------------
# Proof service + HTTP(S) server
# ---------------------------------------------------------------------------
class KeyGateService:
    def __init__(self, priv, manifest_bytes, key_id=KEY_ID, expires_at=EXPIRES_AT, ttl=TOKEN_TTL,
                 validate_hook=None, log_path=None, clock=None, resigned=False, priv_b=None,
                 offsets_plaintext=None):
        self.priv = priv
        self.priv_b = priv_b
        self.last_session_token = None
        self.last_lease = None
        self.offsets_plaintext = offsets_plaintext
        self.manifest_bytes = bytes(manifest_bytes)
        self.key_id = key_id
        self.expires_at = expires_at
        self.ttl = int(ttl)
        self.validate_hook = validate_hook
        self.log_path = log_path
        self.clock = clock or time.time
        self.resigned = bool(resigned)
        self.records = []
        self.lock = threading.Lock()
        if log_path:
            try:
                os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
                with open(log_path, "w", encoding="utf-8"):
                    pass
            except Exception:
                pass

    def snapshot(self):
        with self.lock:
            return list(self.records)

    def _record(self, rec):
        with self.lock:
            self.records.append(rec)
            if self.log_path:
                try:
                    with open(self.log_path, "a", encoding="utf-8") as f:
                        f.write(json.dumps(rec) + "\n")
                except Exception:
                    pass

    def _route(self, method, route, req, headers, parsed, rec):
        if method == "GET" and route == MANIFEST_PATH:
            return 200, self.manifest_bytes, {
                "kind": "manifest", "resigned": self.resigned, "len": len(self.manifest_bytes),
            }
        if method == "POST" and route == VALIDATE_PATH:
            if not isinstance(req, dict):
                return 400, _json_bytes({"error": "bad json"}), {"error": "bad json"}
            missing = missing_fields(req)
            if missing:
                return 400, _json_bytes({"error": "missing fields", "missing": missing}), {
                    "error": "missing", "missing": missing,
                }
            hook_result = None
            hook_error = None
            if self.validate_hook is not None:
                try:
                    hook_result = self.validate_hook(req)
                except Exception as exc:
                    hook_error = repr(exc)[:200]
            resp = validate_reply(
                req, self.priv, key_id=self.key_id, expires_at=self.expires_at,
                ttl=self.ttl, now=int(self.clock()),
            )
            self.last_session_token = resp["session_token"]
            payload = _token_payload(resp["activation_token"])
            info = {
                "key_id": resp["key_id"],
                "expires_at": resp["expires_at"],
                "session_token": resp["session_token"],
                "asset_mac": resp["asset_mac"],
                "token_len": len(resp["activation_token"]),
                "nonce_echo": req.get("nonce"),
                "exp": payload.get("exp"),
                "iat": payload.get("iat"),
            }
            if hook_result is not None:
                info["hook"] = hook_result if _json_safe(hook_result) else str(hook_result)[:200]
            if hook_error is not None:
                info["hook_error"] = hook_error
            return 200, _json_bytes(resp), info
        if method == "POST" and route == REDEEM_PATH:
            return 200, _json_bytes(redeem_reply()), {"success": True}
        if method == "POST" and route in (LEASE_PATH, LEASE_RENEW_PATH):
            if not isinstance(req, dict):
                return 400, _json_bytes({"error": "bad json"}), {"error": "bad json"}
            if self.priv_b is None:
                return 500, _json_bytes({"success": False, "error": "lease key missing"}), {"error": "no keyB"}
            session_token = self.last_session_token or secrets.token_hex(32)
            prev = self.last_lease or {}
            lease_id = prev.get("lease_id") if route == LEASE_RENEW_PATH else None
            renew_nonce = prev.get("renew_nonce") if route == LEASE_RENEW_PATH else None
            resp = lease_reply(
                req, self.priv_b, session_token, now=int(self.clock()), ttl=self.ttl,
                lease_id=lease_id, renew_nonce=renew_nonce,
            )
            self.last_lease = {"lease_id": resp["lease_id"], "renew_nonce": resp["renew_nonce"]}
            payload = _token_payload(resp["lease"])
            info = {
                "lease_id": resp["lease_id"],
                "token_len": len(resp["lease"]),
                "renew_nonce": resp["renew_nonce"],
                "kind": payload.get("kind"),
                "session_sha256": payload.get("session_sha256"),
                "exp": payload.get("exp"),
                "iat": payload.get("iat"),
            }
            return 200, _json_bytes(resp), info
        if method == "POST" and route == OFFSETS_PATH:
            if not isinstance(req, dict):
                return 400, _json_bytes({"error": "bad json"}), {"error": "bad json"}
            if self.priv_b is None:
                return 500, _json_bytes({"success": False, "error": "offsets key missing"}), {"error": "no keyB"}
            session_token = self.last_session_token or secrets.token_hex(32)
            self.last_session_token = session_token
            plaintext = self.offsets_plaintext
            if callable(plaintext):
                plaintext = plaintext()
            resp = offsets_reply(
                req, self.priv_b, session_token, plaintext=plaintext, now=int(self.clock()), ttl=OFFSETS_TTL,
            )
            payload_raw = b64d(resp["payload"])
            info = {
                "kind": "offsets",
                "release_id": resp["release_id"],
                "nonce": resp["nonce"],
                "iat": resp["iat"],
                "exp": resp["exp"],
                "protocol": resp["protocol"],
                "payload_len": len(payload_raw),
                "signature_len": len(resp["signature"]),
                "signature_v3_len": len(resp["signature_v3"]),
                "request_nonce": resp["request_nonce"],
            }
            return 200, _json_bytes(resp), info
        if method == "GET" and route == ACTIVATE_PATH:
            info = {"activated": True}
            hwid = (urllib.parse.parse_qs(parsed.query).get("hwid") or [""])[0]
            if hwid:
                info["hwid_q"] = hwid[:80]
            proof = _header(headers, "X-Activation-Proof")
            if proof:
                info["x_activation_proof_len"] = len(proof)
            return 200, _json_bytes(activate_reply()), info
        return 404, _json_bytes({"error": "not found"}), {"error": "not found"}

    def dispatch(self, method, path, body=b"", headers=None):
        method = (method or "").upper()
        path = path or ""
        parsed = urllib.parse.urlparse(path)
        route = parsed.path
        body = body or b""
        req = None
        if body:
            try:
                req = json.loads(body.decode("utf-8"))
            except Exception:
                req = None
        rec = {
            "t": time.strftime("%H:%M:%S"),
            "epoch": round(time.time(), 3),
            "method": method,
            "path": path,
            "ua": _header(headers, "User-Agent"),
            "host": _header(headers, "Host"),
            "body_len": len(body),
        }
        if isinstance(req, dict):
            rec["req"] = {k: req.get(k) for k in REQUEST_FIELDS if k in req}
        status, data, info = self._route(method, route, req, headers, parsed, rec)
        rec["status"] = status
        rec.update(info)
        self._record(rec)
        return status, data, info


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass


class ProofServer:
    def __init__(self, service=None, host=DEFAULT_HOST, port=DEFAULT_PORT, priv=None, manifest_bytes=None,
                 cert=None, cert_key=None, log_path=None, validate_hook=None, key_id=KEY_ID,
                 expires_at=EXPIRES_AT, ttl=TOKEN_TTL, clock=None, resign=False, priv_b=None,
                 offsets_plaintext=None):
        if service is None:
            if priv is None:
                raise ValueError("ProofServer needs service or priv")
            if manifest_bytes is None:
                raise ValueError("ProofServer needs manifest_bytes")
            served = prepare_manifest(manifest_bytes, priv, resign=resign)
            service = KeyGateService(
                priv, served, key_id=key_id, expires_at=expires_at, ttl=ttl,
                validate_hook=validate_hook, log_path=log_path, clock=clock, resigned=resign,
                priv_b=priv_b, offsets_plaintext=offsets_plaintext,
            )
        if cert and not cert_key:
            raise ValueError("cert_key is required with cert")
        if cert_key and not cert:
            raise ValueError("cert is required with cert_key")
        self.service = service
        self.host = host
        self.port = int(port)
        self.cert = cert
        self.cert_key = cert_key
        self.httpd = None
        self.thread = None
        self.stop_event = threading.Event()

    def snapshot(self):
        return self.service.snapshot()

    def start(self):
        if self.httpd is not None:
            return self
        self.stop_event.clear()
        proof = self.service

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "DriftKeyGate/1.0"

            def log_message(self, fmt, *args):
                return

            def _handle(self):
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except Exception:
                    length = 0
                if length < 0 or length > 4 * 1024 * 1024:
                    data = b'{"error":"body too large"}'
                    self.send_response(413)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    try:
                        self.wfile.write(data)
                    except Exception:
                        self.close_connection = True
                    return
                body = self.rfile.read(length) if length else b""
                try:
                    status, data, _info = proof.dispatch(self.command, self.path, body, self.headers)
                except Exception as exc:
                    status = 500
                    data = json.dumps({"error": "server: %r" % exc}).encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(data)
                    self.wfile.flush()
                except Exception:
                    self.close_connection = True

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle
            do_PATCH = _handle

        srv = QuietThreadingHTTPServer((self.host, self.port), Handler)
        if self.cert and self.cert_key:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.cert, self.cert_key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        self.httpd = srv
        self.port = srv.server_address[1]
        self.thread = threading.Thread(
            target=srv.serve_forever, kwargs={"poll_interval": 0.1}, name="drift-keygate", daemon=True
        )
        self.thread.start()
        return self

    def stop(self):
        self.stop_event.set()
        srv, self.httpd = self.httpd, None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        thread, self.thread = self.thread, None
        if thread is not None:
            try:
                thread.join(timeout=2.0)
            except Exception:
                pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()
        return False


def ensure_self_signed_cert(cert_path, key_path, host=KEY_HOST, days=3650):
    if os.path.isfile(cert_path) and os.path.isfile(key_path):
        return cert_path, key_path
    import datetime as dt
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = dt.datetime.now(dt.timezone.utc)
    san = [x509.DNSName(host)] + [
        x509.IPAddress(ipaddress.ip_address(ip)) for ip in ("127.0.0.1", "127.0.0.2")
    ]
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
    )
    cert = builder.sign(key, hashes.SHA256())
    _write_bytes(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    _write_bytes(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        ),
    )
    return cert_path, key_path


# ---------------------------------------------------------------------------
# In-memory 4-blob patch (VirtualProtectEx -> WriteProcessMemory -> restore)
# ---------------------------------------------------------------------------
if wt is not None:
    class MODULEINFO(ctypes.Structure):
        _fields_ = [("lpBaseOfDll", ctypes.c_void_p), ("SizeOfImage", wt.DWORD), ("EntryPoint", ctypes.c_void_p)]
else:
    MODULEINFO = None


class Win32Memory:
    """Thin ctypes wrapper around OpenProcess / VirtualProtectEx / WriteProcessMemory."""

    def __init__(self, k32=None):
        if wt is None or ctypes is None:
            raise RuntimeError("Win32 memory API is only available on Windows")
        if k32 is None:
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.restype = wt.HANDLE
            k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
            k32.VirtualProtectEx.restype = wt.BOOL
            k32.VirtualProtectEx.argtypes = [
                wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD),
            ]
            k32.ReadProcessMemory.restype = wt.BOOL
            k32.ReadProcessMemory.argtypes = [
                wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
            ]
            k32.WriteProcessMemory.restype = wt.BOOL
            k32.WriteProcessMemory.argtypes = [
                wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
            ]
            k32.FlushInstructionCache.restype = wt.BOOL
            k32.FlushInstructionCache.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t]
            k32.VirtualAllocEx.restype = ctypes.c_void_p
            k32.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
            k32.K32EnumProcessModules.restype = wt.BOOL
            k32.K32EnumProcessModules.argtypes = [
                wt.HANDLE, ctypes.POINTER(wt.HMODULE), wt.DWORD, ctypes.POINTER(wt.DWORD),
            ]
            k32.K32GetModuleInformation.restype = wt.BOOL
            k32.K32GetModuleInformation.argtypes = [
                wt.HANDLE, wt.HMODULE, ctypes.c_void_p, wt.DWORD,
            ]
            k32.CloseHandle.restype = wt.BOOL
            k32.CloseHandle.argtypes = [wt.HANDLE]
            k32.GetLastError.restype = wt.DWORD
        self.k32 = k32

    def last_error(self):
        try:
            return int(self.k32.GetLastError())
        except Exception:
            return 0

    def open_process(self, pid, access=PROCESS_ACCESS):
        try:
            handle = self.k32.OpenProcess(access, False, int(pid))
        except Exception:
            return None
        return handle or None

    def close(self, handle):
        try:
            if handle:
                self.k32.CloseHandle(handle)
        except Exception:
            pass

    def base(self, handle):
        mods = (wt.HMODULE * 512)()
        needed = wt.DWORD(0)
        if not self.k32.K32EnumProcessModules(handle, mods, ctypes.sizeof(mods), ctypes.byref(needed)):
            return None
        info = MODULEINFO()
        if not self.k32.K32GetModuleInformation(handle, mods[0], ctypes.byref(info), ctypes.sizeof(info)):
            return None
        base = int(info.lpBaseOfDll or 0)
        return base or None

    def alloc(self, handle, size=0x100, protect=PAGE_READWRITE):
        try:
            addr = self.k32.VirtualAllocEx(
                handle, None, int(size), MEM_COMMIT_RESERVE, int(protect)
            )
        except Exception:
            return None
        return int(addr) if addr else None

    def read(self, handle, addr, size):
        buf = ctypes.create_string_buffer(int(size))
        got = ctypes.c_size_t(0)
        ok = self.k32.ReadProcessMemory(
            handle, ctypes.c_void_p(int(addr)), buf, int(size), ctypes.byref(got)
        )
        if not ok:
            return None
        return buf.raw[:got.value]

    def write(self, handle, addr, data):
        data = bytes(data)
        addr_p = ctypes.c_void_p(int(addr))
        old = wt.DWORD(0)
        if not self.k32.VirtualProtectEx(handle, addr_p, len(data), PAGE_READWRITE, ctypes.byref(old)):
            return False, "VirtualProtectEx err %d" % self.last_error()
        got = ctypes.c_size_t(0)
        ok = self.k32.WriteProcessMemory(handle, addr_p, data, len(data), ctypes.byref(got))
        err = self.last_error()
        self.k32.VirtualProtectEx(handle, addr_p, len(data), old.value, ctypes.byref(old))
        self.k32.FlushInstructionCache(handle, addr_p, len(data))
        if not ok or got.value != len(data):
            return False, "WriteProcessMemory ok=%s wrote=%d err=%d" % (ok, got.value, err)
        return True, "ok"


def patch_process(pid, blobs, api=None, base=None):
    """Patch the 4 key blobs into pid. Returns a result dict; never raises on IO errors."""
    api = api or Win32Memory()
    pid = int(pid)
    handle = api.open_process(pid)
    if not handle:
        return {
            "ok": False, "pid": pid, "base": base,
            "detail": "OpenProcess err %d" % api.last_error(), "blobs": [],
        }
    try:
        if base is None:
            base = api.base(handle)
        if not base:
            return {
                "ok": False, "pid": pid, "base": None,
                "detail": "module base not found (err %d)" % api.last_error(), "blobs": [],
            }
        base = int(base)
        results = []
        ok_all = True
        for blob in blobs:
            if "rva" not in blob:
                raise ValueError("blob %s has no rva" % blob.get("name"))
            name = blob.get("name") or "?"
            enc, plain = _blob_bytes(blob)
            addr = base + int(blob["rva"])
            before = api.read(handle, addr, len(enc))
            ok, msg = api.write(handle, addr, enc)
            after = api.read(handle, addr, len(enc))
            dec = None
            if after is not None:
                sp = KEY_SPECS.get(name)
                if sp is not None:
                    dec = decode_blob(after, sp["init"], sp["addc"], sp["subc"])
                elif blob.get("init") is not None:
                    dec = decode_blob(after, blob["init"], blob["addc"], blob["subc"])
            match = bool(dec is not None and dec == plain)
            changed = bool(before is not None and after is not None and before != after)
            results.append({
                "name": name,
                "va": addr,
                "write": msg,
                "changed": changed,
                "decode_match": match,
                "sha256": hashlib.sha256(plain).hexdigest() if plain else "",
            })
            if not ok or not match:
                ok_all = False
        return {
            "ok": ok_all,
            "pid": pid,
            "base": base,
            "detail": ("all %d blobs patched" % len(blobs)) if ok_all else "patch failed",
            "blobs": results,
        }
    finally:
        api.close(handle)


PIN_ARRAY_RVA = 0xB30730
PIN_SLOTS = 10
PIN_SLOT = 9


def cert_spki_pin(cert_path):
    """sha256 hex of the certificate public key (SPKI DER) — the value pinned in the client's pin list."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()


def patch_pinlist(pid, pin_hex, slot=PIN_SLOT, api=None, base=None):
    """Replace one cert-pin slot in the .data pin list of a running Drift.exe (in memory only)."""
    pid = int(pid)
    if not isinstance(slot, int) or slot < 0 or slot >= PIN_SLOTS:
        return {"ok": False, "pid": pid, "slot": slot, "detail": "bad pin slot"}
    if isinstance(pin_hex, bytes):
        try:
            pin_hex = pin_hex.decode("ascii")
        except Exception:
            pin_hex = ""
    if not isinstance(pin_hex, str) or len(pin_hex) != 64 or any(c not in "0123456789abcdef" for c in pin_hex):
        return {"ok": False, "pid": pid, "slot": slot, "detail": "pin must be 64 lowercase hex"}
    api = api or Win32Memory()
    handle = api.open_process(pid)
    if not handle:
        return {"ok": False, "pid": pid, "detail": "OpenProcess err %d" % api.last_error()}
    try:
        if base is None:
            base = api.base(handle)
        if not base:
            return {"ok": False, "pid": pid, "detail": "module base not found (err %d)" % api.last_error()}
        base = int(base)
        raw = api.read(handle, base + PIN_ARRAY_RVA, 8 * PIN_SLOTS)
        if raw is None or len(raw) < 8 * PIN_SLOTS:
            return {"ok": False, "pid": pid, "base": base, "detail": "cannot read pin list"}
        ptrs = struct.unpack("<%dQ" % PIN_SLOTS, raw)
        old = None
        if ptrs[slot]:
            ob = api.read(handle, ptrs[slot], 80)
            if ob:
                z = ob.find(b"\0")
                old = ob[: z if z >= 0 else len(ob)].decode("ascii", "replace")
        if not hasattr(api, "alloc"):
            return {"ok": False, "pid": pid, "base": base, "detail": "api has no alloc"}
        mem = api.alloc(handle, 0x100)
        if not mem:
            return {"ok": False, "pid": pid, "base": base, "detail": "VirtualAllocEx err %d" % api.last_error()}
        mem = int(mem)
        ok1, msg1 = api.write(handle, mem, pin_hex.encode("ascii") + b"\0")
        slot_addr = base + PIN_ARRAY_RVA + slot * 8
        ok2, msg2 = api.write(handle, slot_addr, struct.pack("<Q", mem))
        ptr_raw = api.read(handle, slot_addr, 8)
        ptr = struct.unpack("<Q", ptr_raw)[0] if ptr_raw is not None and len(ptr_raw) == 8 else None
        after = api.read(handle, ptr if ptr is not None else mem, len(pin_hex) + 1)
        after_s = (after or b"").split(b"\0")[0].decode("ascii", "replace")
        good = bool(ok1 and ok2 and ptr == mem and after_s == pin_hex)
        if good:
            detail = "ok"
        elif not ok1:
            detail = msg1
        elif not ok2:
            detail = msg2
        elif ptr != mem:
            detail = "slot pointer mismatch"
        else:
            detail = "verify failed"
        return {
            "ok": good, "pid": pid, "base": base, "slot": slot, "old": old, "new": after_s,
            "ptr": ptr, "detail": detail,
        }
    finally:
        api.close(handle)


_PROC_CACHE = {"ts": 0.0, "procs": None}
PROC_SNAPSHOT_TTL = 1.0


def _snapshot_procs(max_age=None):
    """Cached Toolhelp snapshot {pid: (lower_name, ppid)}. Never spawns a process."""
    if max_age is None:
        max_age = PROC_SNAPSHOT_TTL
    now = time.time()
    cached = _PROC_CACHE.get("procs")
    if cached is not None and now - float(_PROC_CACHE.get("ts") or 0) < max_age:
        return cached
    if ctypes is None or wt is None:
        return None
    try:
        TH32CS_SNAPPROCESS = 0x2

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", wt.WCHAR * 260),
            ]

        k32 = ctypes.windll.kernel32
        k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        k32.Process32FirstW.restype = wt.BOOL
        k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.c_void_p]
        k32.Process32NextW.restype = wt.BOOL
        k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.c_void_p]
        k32.CloseHandle.restype = wt.BOOL
        k32.CloseHandle.argtypes = [wt.HANDLE]
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or int(snap) == ctypes.c_void_p(-1).value:
            return None
        out = {}
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if not k32.Process32FirstW(snap, ctypes.byref(entry)):
                return None
            while True:
                out[int(entry.th32ProcessID)] = (entry.szExeFile.lower(), int(entry.th32ParentProcessID))
                if not k32.Process32NextW(snap, ctypes.byref(entry)):
                    break
        finally:
            k32.CloseHandle(snap)
        _PROC_CACHE["ts"] = now
        _PROC_CACHE["procs"] = out
        return out
    except Exception:
        return None


def list_process_names():
    """Lower-case names of running processes from the cached Toolhelp snapshot."""
    snap = _snapshot_procs()
    if not snap:
        return set()
    return {name for name, _ppid in snap.values()}


def _pids_toolhelp(name):
    snap = _snapshot_procs()
    if snap is None:
        return None
    low = name.lower()
    return [pid for pid, (pname, _ppid) in snap.items() if pname == low]


def find_process_pids(name="Drift.exe", run=None):
    """Return running PIDs for name (Toolhelp snapshot, tasklist fallback)."""
    if run is None:
        fast = _pids_toolhelp(name)
        if fast is not None:
            return fast

        def run(cmd):
            return subprocess.run(
                cmd, capture_output=True, text=True, creationflags=0x08000000, timeout=30
            )
    try:
        res = run(["tasklist", "/FI", "IMAGENAME eq " + name, "/FO", "CSV", "/NH"])
        out = getattr(res, "stdout", "") or ""
    except Exception:
        return []
    pids = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith('"'):
            continue
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2 and parts[0].lower() == name.lower() and parts[1].isdigit():
            pids.append(int(parts[1]))
    return pids
