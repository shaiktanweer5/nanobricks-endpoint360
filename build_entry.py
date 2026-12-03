
"""
Nanobricks Endpoint360
Single-EXE application entry point.

Executes approved application scripts using
Python or the PyInstaller packaged runtime.
"""

import os
import runpy
import sys

from pathlib import Path


# Approved application scripts.

ALLOWED_SCRIPTS = frozenset({
    "launch_endpoint360.py",
    "endpoint360.py",
    "compliance/compliance_engine.py",
    "dashboard_server.py",
    "collector/system_inventory.py",
    "security/windows_security.py",
    "software/software_assessment.py",
    "updates/windows_updates.py",
    "security/advanced_security.py",
    "health/device_health.py",
    "network/network_security.py",
})


def application_root():
    """Locate the trusted application directory."""

    if getattr(sys, "frozen", False):
        root = Path(sys._MEIPASS).resolve()
    else:
        root = Path(__file__).resolve().parent

    if not root.is_dir():
        raise RuntimeError(
            "Endpoint360 application directory is unavailable."
        )

    return root


def run_script(name):
    """Execute only an approved application script."""

    name = Path(name).as_posix()

    if name not in ALLOWED_SCRIPTS:
        raise RuntimeError(
            f"Unsupported Endpoint360 module: {name}"
        )

    root = application_root()

    script = (root / name).resolve()

    # Prevent scripts from resolving outside the application.
    if not script.is_relative_to(root):
        raise RuntimeError(
            "Invalid application script location."
        )

    if not script.is_file():
        raise RuntimeError(
            f"Required application file missing: {name}"
        )

    # Preserve application-relative resource paths.
    os.chdir(root)

    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    # Preserve the script execution interface.
    sys.argv = [str(script)]

    runpy.run_path(
        str(script),
        run_name="__main__",
    )


def main():
    """Handle normal startup and internal module execution."""

    arguments = sys.argv[1:]

    if not arguments:
        run_script("launch_endpoint360.py")
        return

    if len(arguments) == 2 and arguments[0] == "--run-script":
        run_script(arguments[1])
        return

    raise RuntimeError(
        "Unsupported Endpoint360 application arguments."
    )


if __name__ == "__main__":

    try:
        main()

    except Exception as error:
        print(f"Endpoint360 startup error: {error}")
        sys.exit(1)
