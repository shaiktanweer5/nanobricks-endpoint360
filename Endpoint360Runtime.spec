
# -*- mode: python ; coding: utf-8 -*-

"""
Nanobricks Endpoint360
PyInstaller single-EXE build specification.
"""

from pathlib import Path

PROJECT = Path(SPECPATH).resolve()

# Application and assessment scripts.

SCRIPT_FILES = [
    "launch_endpoint360.py",
    "endpoint360.py",
    "dashboard_server.py",
    "collector/system_inventory.py",
    "security/windows_security.py",
    "security/advanced_security.py",
    "software/software_assessment.py",
    "updates/windows_updates.py",
    "health/device_health.py",
    "network/network_security.py",
    "compliance/compliance_engine.py",
]

# Required dashboard resources.

DASHBOARD_FILES = [
    "dashboard/index.html",
    "dashboard/style.css",
    "dashboard/app.js",
    "dashboard/compliance.js",
    "dashboard/assets/nano-log.png",
]

# Include only explicitly required files.
# Reports, logs, caches and unrelated files are excluded.

datas = []

for filename in SCRIPT_FILES + DASHBOARD_FILES:

    source = PROJECT / filename

    if not source.is_file():
        raise FileNotFoundError(
            f"Required build resource missing: {filename}"
        )

    destination = str(
        Path(filename).parent
    )

    datas.append(
        (str(source), destination)
    )

# Dependencies used by dynamically executed scripts.

HIDDEN_IMPORTS = [
    "uuid",
    "launch_endpoint360",
    "webbrowser",
    "ctypes",
    "winreg",
    "socket",
    "platform",
    "shutil",
    "urllib.request",
    "http.server",
    "urllib.parse",
    "json",
    "subprocess",
    "runpy",
    "logging.handlers",
]

# Analyze application dependencies.

a = Analysis(
    [str(PROJECT / "build_entry.py")],
    pathex=[str(PROJECT)],
    binaries=[],
    datas=datas,
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

# Generate a single Windows executable.

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="NanobricksEndpoint360",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)
