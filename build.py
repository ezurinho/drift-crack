#!/usr/bin/env python3
"""Build DriftSetup.exe and DriftAutoPatch.exe with PyInstaller.

Usage: python build.py
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(HERE, "dist")
BUILD = os.path.join(HERE, "build")


def run(cmd):
    print(">", " ".join(cmd))
    r = subprocess.run(cmd)
    if r.returncode != 0:
        sys.exit(r.returncode)


def build_autopatch():
    run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--windowed",
        "--name", "DriftAutoPatch", "--paths", HERE,
        "--hidden-import", "drift_keygate",
        "--add-data", os.path.join(HERE, "crack_ui.js") + ";.",
        "--distpath", DIST, "--workpath", BUILD, "--specpath", BUILD,
        os.path.join(HERE, "drift_autopatch.py"),
    ])


def build_setup():
    ap_exe = os.path.join(DIST, "DriftAutoPatch.exe")
    data = [
        "--add-data=%s;." % os.path.join(HERE, "drift_autopatch.py"),
        "--add-data=%s;." % os.path.join(HERE, "drift_core.py"),
        "--add-data=%s;." % os.path.join(HERE, "drift_keygate.py"),
        "--add-data=%s;." % os.path.join(HERE, "crack_ui.js"),
        "--add-data=%s;." % ap_exe,
    ]
    run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--windowed",
        "--name", "DriftSetup", "--paths", HERE,
        "--distpath", DIST, "--workpath", BUILD, "--specpath", BUILD,
    ] + data + [os.path.join(HERE, "installer", "DriftSetup.py")])


def copy_extras():
    os.makedirs(DIST, exist_ok=True)
    for name in ("drift_core.py", "drift_keygate.py", "drift_autopatch.py", "crack_ui.js", "version.json", "notes_v0.1.4.md"):
        src = os.path.join(HERE, name)
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(DIST, name))


if __name__ == "__main__":
    build_autopatch()
    build_setup()
    copy_extras()
    print("dist ready:", DIST)
