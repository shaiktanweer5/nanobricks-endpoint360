
"""
Nanobricks Endpoint360 Free

Single-EXE Application Launcher

Responsibilities:
1. Run the Windows assessment engine.
2. Support completed and partial assessments.
3. Verify newly generated assessment reports.
4. Run the security compliance engine.
5. Verify the generated compliance report.
6. Preserve customer reports.
7. Start the local dashboard.
8. Manage dashboard startup and shutdown.

Assessment mode: READ ONLY
No Windows security settings or applications are modified.
"""

import json
import logging
from logging.handlers import RotatingFileHandler
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import webbrowser

from pathlib import Path
from urllib.request import urlopen


# --------------------------------------------------
# APPLICATION SETTINGS
# --------------------------------------------------

ROOT = Path(__file__).resolve().parent

IS_PACKAGED = getattr(sys, "frozen", False)

PRODUCT_NAME = "Nanobricks Endpoint360"

DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 8765

DASHBOARD_URL = (
    f"http://{DASHBOARD_HOST}:{DASHBOARD_PORT}/"
)

ASSESSMENT_API = DASHBOARD_URL + "api/latest-report"
COMPLIANCE_API = DASHBOARD_URL + "api/latest-compliance"

ASSESSMENT_REPORTS = ROOT / "reports"
COMPLIANCE_REPORTS = ROOT / "compliance" / "reports"

ASSESSMENT_PATTERN = "*-Endpoint360-*.json"
COMPLIANCE_PATTERN = "*-Compliance-*.json"

DASHBOARD_START_TIMEOUT = 30


# --------------------------------------------------
# BUILD SCRIPT EXECUTION COMMAND
# --------------------------------------------------

def get_command(script_name):
    """
    Support normal Python execution and
    packaged single-EXE execution.
    """

    if IS_PACKAGED:

        return [
            sys.executable,
            "--run-script",
            script_name,
        ]

    return [
        sys.executable,
        str(ROOT / script_name),
    ]


# --------------------------------------------------
# RUN A PYTHON SCRIPT
# --------------------------------------------------

def run_script(script_name):
    """
    Execute a Python script and return its exit code.

    The caller decides whether the exit code
    represents success, partial success or failure.
    """

    script_path = ROOT / script_name

    if not script_path.is_file():

        raise RuntimeError(
            f"Required script not found: {script_name}"
        )

    print(
        f"\nRunning {script_name}...",
        flush=True,
    )

    result = subprocess.run(
        get_command(script_name),
        cwd=str(ROOT),
        check=False,
    )

    return result.returncode


# --------------------------------------------------
# RECORD EXISTING REPORTS
# --------------------------------------------------

def snapshot_reports(directory, pattern):
    """
    Record existing report paths, modification times
    and file sizes before starting an assessment.

    This helps prevent unchanged historical reports
    from being treated as newly generated evidence.
    """

    snapshot = {}

    if not directory.is_dir():
        return snapshot

    for report in directory.glob(pattern):

        if not report.is_file():
            continue

        information = report.stat()

        snapshot[report.resolve()] = (
            information.st_mtime_ns,
            information.st_size,
        )

    return snapshot


# --------------------------------------------------
# FIND A FRESH REPORT
# --------------------------------------------------

def find_fresh_report(directory, pattern, previous_reports):
    """
    Verify that the newest report was created
    or modified during the current execution.
    """

    current_reports = snapshot_reports(
        directory,
        pattern,
    )

    if not current_reports:

        raise RuntimeError(
            f"No report found in: {directory}"
        )

    latest_report = max(
        current_reports,
        key=lambda path: current_reports[path][0],
    )

    # Reject the latest report if it was not changed
    # during the current execution.
    if (
        latest_report in previous_reports
        and current_reports[latest_report]
        == previous_reports[latest_report]
    ):

        raise RuntimeError(
            "No fresh report was generated. "
            "Historical reports will not be reused."
        )

    return latest_report


# --------------------------------------------------
# READ AND VALIDATE JSON
# --------------------------------------------------

def read_json_report(report_path):
    """
    Read a JSON report and verify its basic structure.
    """

    try:

        with report_path.open(
            "r",
            encoding="utf-8",
        ) as file:

            data = json.load(file)

    except (OSError, UnicodeError, json.JSONDecodeError) as error:

        raise RuntimeError(
            f"Unable to read report: {report_path.name}. "
            f"Details: {error}"
        ) from error

    if not isinstance(data, dict):

        raise RuntimeError(
            "Invalid report format."
        )

    if data.get("Product") != PRODUCT_NAME:

        raise RuntimeError(
            "Unexpected report product."
        )

    computer_name = data.get("ComputerName")

    if (
        not isinstance(computer_name, str)
        or computer_name.casefold() != platform.node().casefold()
    ):

        raise RuntimeError(
            "Report does not belong to the current computer."
        )

    return data


# --------------------------------------------------
# RUN AND VERIFY ENDPOINT ASSESSMENT
# --------------------------------------------------

def validate_assessment_id(report):
    """Validate and return the assessment UUID."""

    from uuid import UUID

    assessment_id = report.get("AssessmentId")

    if not isinstance(assessment_id, str):
        raise RuntimeError(
            "Assessment ID is missing or invalid."
        )

    try:
        parsed_id = UUID(assessment_id)

    except ValueError as error:
        raise RuntimeError(
            "Assessment ID is not a valid UUID."
        ) from error

    if parsed_id.version != 4 or str(parsed_id) != assessment_id:
        raise RuntimeError(
            "Assessment ID must be a canonical UUID v4."
        )

    return assessment_id


def run_assessment():
    """
    Run the assessment and determine whether
    the result is completed, partial or failed.
    """

    print("\n" + "=" * 55)
    print(" STAGE 1: ENDPOINT ASSESSMENT")
    print("=" * 55)

    # Remember reports that existed before execution.
    previous_reports = snapshot_reports(
        ASSESSMENT_REPORTS,
        ASSESSMENT_PATTERN,
    )

    # Run the unified assessment engine.
    exit_code = run_script("endpoint360.py")

    # The current assessment engine uses:
    # 0 = Completed
    # 1 = Partial or failed
    #
    # Any other exit code indicates an unexpected error.
    if exit_code not in (0, 1):

        raise RuntimeError(
            f"Assessment engine exited unexpectedly: {exit_code}"
        )

    # Ensure that a fresh combined report exists.
    report_path = find_fresh_report(
        ASSESSMENT_REPORTS,
        ASSESSMENT_PATTERN,
        previous_reports,
    )

    report = read_json_report(report_path)

    summary = report.get("Summary")
    modules = report.get("Modules")

    assessment_id = validate_assessment_id(report)

    print(f"Assessment ID: {assessment_id}")

    if not isinstance(summary, dict):

        raise RuntimeError(
            "Assessment summary is missing or invalid."
        )

    if not isinstance(modules, dict) or not modules:

        raise RuntimeError(
            "Assessment module results are missing."
        )

    status = summary.get("Status")

    total = summary.get("TotalModules")
    completed = summary.get("CompletedModules")
    failed = summary.get("FailedModules")

    if any(
        type(value) is not int
        for value in (total, completed, failed)
    ):

        raise RuntimeError(
            "Invalid assessment module counters."
        )

    if (
        total <= 0
        or completed < 0
        or failed < 0
        or completed + failed != total
        or len(modules) != total
    ):

        raise RuntimeError(
            "Assessment module counters are inconsistent."
        )

    # Verify the summary against the individual modules.
    completed_count = 0

    for module in modules.values():

        if not isinstance(module, dict):

            raise RuntimeError(
                "Invalid individual module result."
            )

        module_status = module.get("Status")

        if module_status not in (
            "Completed",
            "Failed",
            "Timeout",
        ):

            raise RuntimeError(
                "Unknown assessment module status."
            )

        if module_status == "Completed":

            if not isinstance(module.get("Data"), dict):

                raise RuntimeError(
                    "Completed module contains invalid evidence."
                )

            completed_count += 1

    if completed_count != completed:

        raise RuntimeError(
            "Module results do not match the assessment summary."
        )

    # Stop if no modules completed successfully.
    if status == "Failed" and completed == 0 and exit_code == 1:

        raise RuntimeError(
            "All assessment modules failed. "
            "The dashboard will not display historical results."
        )

    # Accept a fully completed assessment.
    if (
        status == "Completed"
        and completed == total
        and exit_code == 0
    ):

        print(
            "\nAssessment completed successfully.",
            flush=True,
        )

    # Accept a partial assessment with usable evidence.
    elif (
        status == "Partial"
        and 0 < completed < total
        and exit_code == 1
    ):

        print(
            "\nWARNING: Assessment partially completed.",
            flush=True,
        )

        print(
            f"Completed modules: {completed}/{total}"
        )

        print(
            "Continuing with successfully collected evidence."
        )

        print(
            "Unavailable evidence must be treated as Not Assessed."
        )

    else:

        raise RuntimeError(
            "Assessment status and exit code are inconsistent."
        )

    print(f"\nVerified assessment report: {report_path}")

    return report_path, report


# --------------------------------------------------
# RUN AND VERIFY COMPLIANCE ENGINE
# --------------------------------------------------

def run_compliance(assessment_path, assessment_report):
    """
    Evaluate available security evidence and verify
    that the compliance report belongs to this assessment.
    """

    print("\n" + "=" * 55)
    print(" STAGE 2: SECURITY COMPLIANCE")
    print("=" * 55)

    # Remember existing compliance reports.
    previous_reports = snapshot_reports(
        COMPLIANCE_REPORTS,
        COMPLIANCE_PATTERN,
    )

    exit_code = run_script(
        "compliance/compliance_engine.py"
    )

    if exit_code != 0:

        raise RuntimeError(
            f"Compliance engine failed: {exit_code}"
        )

    report_path = find_fresh_report(
        COMPLIANCE_REPORTS,
        COMPLIANCE_PATTERN,
        previous_reports,
    )

    report = read_json_report(report_path)

    if report.get("Module") != "Security Compliance":

        raise RuntimeError(
            "Unexpected compliance report module."
        )

    # Verify computer identity.
    if (
        report["ComputerName"].casefold()
        != assessment_report["ComputerName"].casefold()
    ):

        raise RuntimeError(
            "Compliance report computer identity does not match."
        )

    assessment_id = validate_assessment_id(assessment_report)
    compliance_id = validate_assessment_id(report)

    if assessment_id != compliance_id:
        raise RuntimeError(
            "Compliance assessment ID does not match."
        )

    print("Compliance assessment ID verified.")

    # Verify that compliance evaluated the current assessment.
    source_report = report.get("SourceReport")

    if not isinstance(source_report, str) or not source_report:

        raise RuntimeError(
            "Compliance report source is missing."
        )

    if Path(source_report).resolve() != assessment_path.resolve():

        raise RuntimeError(
            "Compliance report references a different assessment."
        )

    summary = report.get("Summary")
    checks = report.get("Checks")

    if not isinstance(summary, dict):

        raise RuntimeError(
            "Compliance summary is missing or invalid."
        )

    if not isinstance(checks, list) or not checks:

        raise RuntimeError(
            "Compliance control results are missing."
        )

    print(
        "\nCompliance evaluation completed successfully.",
        flush=True,
    )

    print(f"Verified compliance report: {report_path}")

    print(f"Total controls: {summary.get('Total', 'Unknown')}")
    print(f"Passed: {summary.get('Pass', 'Unknown')}")
    print(f"Failed: {summary.get('Fail', 'Unknown')}")
    print(f"Warnings: {summary.get('Warning', 'Unknown')}")
    print(f"Not Assessed: {summary.get('NotAssessed', 'Unknown')}")

    score = summary.get("ComplianceScore")

    if score is None:

        print("Compliance Score: Not Available")

    else:

        print(f"Compliance Score: {score}%")

    return report_path, report


# --------------------------------------------------
# PRESERVE CUSTOMER REPORTS
# --------------------------------------------------

def save_reports():
    """
    Preserve assessment reports outside the temporary
    extraction directory used by a one-file EXE.
    """

    local_appdata = os.environ.get("LOCALAPPDATA")

    if local_appdata:

        destination = (
            Path(local_appdata)
            / "Nanobricks"
            / "Endpoint360"
            / "reports"
        )

    else:

        destination = (
            Path.home()
            / "Nanobricks"
            / "Endpoint360"
            / "reports"
        )

    folders = [
        "reports",
        "collector/reports",
        "security/reports",
        "software/reports",
        "updates/reports",
        "health/reports",
        "network/reports",
        "compliance/reports",
    ]

    copied = 0

    for folder in folders:

        source = ROOT / folder

        if not source.is_dir():
            continue

        output = destination / folder

        output.mkdir(
            parents=True,
            exist_ok=True,
        )

        for report in source.glob("*.json"):

            shutil.copy2(
                report,
                output / report.name,
            )

            copied += 1

    print(f"\nReports preserved: {copied}")

    print(
        f"Reports saved to: {destination}",
        flush=True,
    )


# --------------------------------------------------
# CHECK DASHBOARD PORT
# --------------------------------------------------

def dashboard_port_available():
    """
    Verify that the dashboard port is available
    before starting the local server.
    """

    try:

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as connection:

            connection.bind(
                (DASHBOARD_HOST, DASHBOARD_PORT)
            )

        return True

    except OSError:

        return False


# --------------------------------------------------
# READ DASHBOARD API
# --------------------------------------------------

def read_dashboard_api(url):
    """
    Read a JSON response from the local dashboard.
    """

    with urlopen(url, timeout=2) as response:

        if response.status != 200:

            raise RuntimeError(
                "Dashboard API returned an unexpected status."
            )

        return json.load(response)


# --------------------------------------------------
# VERIFY DASHBOARD READINESS
# --------------------------------------------------

def dashboard_is_ready(assessment_report, compliance_report):
    """
    Verify that the dashboard is running and serving
    the current assessment and compliance reports.
    """

    try:

        with urlopen(
            DASHBOARD_URL,
            timeout=2,
        ) as response:

            if response.status != 200:
                return False

        current_assessment = read_dashboard_api(
            ASSESSMENT_API
        )

        current_compliance = read_dashboard_api(
            COMPLIANCE_API
        )

        return (
            current_assessment == assessment_report
            and current_compliance == compliance_report
        )

    except Exception:

        return False


# --------------------------------------------------
# STOP DASHBOARD SERVER
# --------------------------------------------------

def stop_dashboard(server):
    """
    Stop only the dashboard process started
    by this application launcher.
    """

    if server is None:
        return

    if server.poll() is not None:
        return

    print("\nStopping dashboard...", flush=True)

    server.terminate()

    try:

        server.wait(timeout=5)

    except subprocess.TimeoutExpired:

        server.kill()
        server.wait()

    print("Dashboard stopped successfully.")


# --------------------------------------------------
# START LOCAL DASHBOARD
# --------------------------------------------------

def start_dashboard(assessment_report, compliance_report):
    """
    Start the local dashboard server and verify
    that it serves the current assessment results.
    """

    print("\n" + "=" * 55)
    print(" STAGE 3: LOCAL DASHBOARD")
    print("=" * 55)

    if not dashboard_port_available():

        raise RuntimeError(
            f"Port {DASHBOARD_PORT} is already in use. "
            "Close the previous Endpoint360 dashboard."
        )

    print("\nStarting local dashboard...", flush=True)

    server = subprocess.Popen(
        get_command("dashboard_server.py"),
        cwd=str(ROOT),
    )

    deadline = (
        time.monotonic() + DASHBOARD_START_TIMEOUT
    )

    try:

        while time.monotonic() < deadline:

            if server.poll() is not None:

                raise RuntimeError(
                    "Dashboard server exited unexpectedly."
                )

            if dashboard_is_ready(
                assessment_report,
                compliance_report,
            ):

                if server.poll() is not None:

                    raise RuntimeError(
                        "Dashboard server stopped during startup."
                    )

                print(
                    "Dashboard and report APIs verified.",
                    flush=True,
                )

                return server

            time.sleep(0.5)

        raise RuntimeError(
            "Dashboard startup verification timed out."
        )

    except BaseException:

        stop_dashboard(server)
        raise


# --------------------------------------------------
# DISPLAY FINAL APPLICATION STATUS
# --------------------------------------------------

def display_application_status(assessment, compliance):
    """
    Display an accurate application execution summary.
    """

    assessment_summary = assessment["Summary"]
    compliance_summary = compliance["Summary"]

    print("\n" + "=" * 55)
    print(" ENDPOINT360 APPLICATION SUMMARY")
    print("=" * 55)

    print(f"Computer: {assessment['ComputerName']}")

    print(
        f"Assessment Status: "
        f"{assessment_summary['Status']}"
    )

    print(
        f"Modules Completed: "
        f"{assessment_summary['CompletedModules']}/"
        f"{assessment_summary['TotalModules']}"
    )

    print(
        f"Module Errors: "
        f"{assessment_summary.get('ErrorModules', 'Unknown')}"
    )

    print(
        f"Module Timeouts: "
        f"{assessment_summary.get('TimedOutModules', 'Unknown')}"
    )

    print(
        f"Assessment Duration: "
        f"{assessment.get('DurationSeconds', 'Unknown')} seconds"
    )

    score = compliance_summary.get("ComplianceScore")

    if score is None:

        print("Compliance Score: Not Available")

    else:

        print(f"Compliance Score: {score}%")

    print(
        f"Controls Not Assessed: "
        f"{compliance_summary.get('NotAssessed', 'Unknown')}"
    )

    print("\nAssessment Mode: READ ONLY")

    print(f"Dashboard: {DASHBOARD_URL}")

    print("\nKeep this window open while using Endpoint360.")
    print("Press Ctrl+C to stop the dashboard.")


# --------------------------------------------------
# MAIN APPLICATION
# --------------------------------------------------


def configure_logging():

    logger = logging.getLogger("endpoint360")

    logger.setLevel(logging.INFO)

    if not logger.handlers:

        try:

            folder = (
                Path(
                    os.environ.get("LOCALAPPDATA")
                    or Path.home()
                )
                / "Nanobricks"
                / "Endpoint360"
                / "logs"
            )

            folder.mkdir(
                parents=True,
                exist_ok=True
            )

            handler = RotatingFileHandler(
                folder / "application.log",
                maxBytes=1024 * 1024,
                backupCount=3,
                encoding="utf-8"
            )

            handler.setFormatter(
                logging.Formatter(
                    "%(asctime)s %(levelname)s %(message)s"
                )
            )

            logger.addHandler(handler)

        except OSError:

            print(
                "Warning: application log could not be opened."
            )

            logger.addHandler(
                logging.NullHandler()
            )

    return logger


def run_application():

    logger = configure_logging()

    logger.info("Endpoint360 v0.8.0 started")


    print("=" * 55)
    print(" NANOBRICKS ENDPOINT360 FREE v0.8.0")
    print("=" * 55)

    print("Endpoint Security and Compliance Assessment")
    print("Assessment Mode: READ ONLY")
    print(f"Computer: {platform.node()}")

    execution_mode = (
        "Packaged Windows EXE"
        if IS_PACKAGED
        else "Python Development"
    )

    print(f"Execution Mode: {execution_mode}")

    # Check the port before performing a new assessment.
    if not dashboard_port_available():

        raise RuntimeError(
            f"Port {DASHBOARD_PORT} is already in use. "
            "Close the previous dashboard before continuing."
        )

    server = None

    try:

        # Stage 1: Execute and verify the assessment.

        assessment_path, assessment_report = run_assessment()

        for name, module in assessment_report["Modules"].items():

            logger.info(
                "Module %s: %s",
                name,
                module.get("Status")
            )


        # Stage 2: Evaluate and verify compliance.
        compliance_path, compliance_report = run_compliance(
            assessment_path,
            assessment_report,
        )


        logger.info("Compliance evaluation completed")

        # Preserve reports before opening the dashboard.

        if IS_PACKAGED:

            save_reports()

        # Stage 3: Start and verify the dashboard.
        server = start_dashboard(
            assessment_report,
            compliance_report,
        )


        logger.info("Dashboard started")

        # Display the overall application result.

        display_application_status(
            assessment_report,
            compliance_report,
        )

        # Open the default browser.
        try:

            opened = webbrowser.open(DASHBOARD_URL)

            if not opened:

                print(
                    "\nOpen the dashboard manually "
                    f"in your browser: {DASHBOARD_URL}"
                )

        except Exception as error:

            print(f"\nUnable to open browser: {error}")
            print(f"Open manually: {DASHBOARD_URL}")

        # Keep the parent application running.
        # Required for PyInstaller single-EXE mode.
        exit_code = server.wait()

        if exit_code != 0:

            raise RuntimeError(
                f"Dashboard server exited: {exit_code}"
            )

        return 0

    except KeyboardInterrupt:


        logger.info("Stopped by user")

        print("\nEndpoint360 stopped by user.")


        return 0

    except Exception as error:

        print(f"\nERROR: {error}")


        logger.error(
            "Application failure: %s",
            type(error).__name__
        )

        # Preserve available reports even when a packaged

        # assessment or compliance evaluation fails.
        if IS_PACKAGED:

            try:

                save_reports()

            except Exception as save_error:

                print(
                    f"Unable to preserve reports: {save_error}"
                )

        return 1


    finally:

        stop_dashboard(server)

        logger.info("Application stopped")



# --------------------------------------------------
# START APPLICATION
# --------------------------------------------------

def main():
    """Prevent overlapping Endpoint360 launcher sessions."""

    import msvcrt

    folder = (
        Path(os.environ.get("LOCALAPPDATA") or Path.home())
        / "Nanobricks"
        / "Endpoint360"
    )

    folder.mkdir(parents=True, exist_ok=True)

    lock_path = folder / "assessment.lock"

    with lock_path.open("a+b") as lock:

        if lock.seek(0, os.SEEK_END) == 0:
            lock.write(b"\0")
            lock.flush()

        lock.seek(0)

        try:
            msvcrt.locking(
                lock.fileno(),
                msvcrt.LK_NBLCK,
                1,
            )

        except OSError:
            print(
                "Unable to acquire the Endpoint360 session lock. "
                "Another instance may already be running.",
                flush=True,
            )
            return 1

        try:
            return run_application()

        finally:
            lock.seek(0)
            msvcrt.locking(
                lock.fileno(),
                msvcrt.LK_UNLCK,
                1,
            )


if __name__ == "__main__":

    try:

        sys.exit(main())

    except Exception as error:

        print(f"\nERROR: {error}")

        sys.exit(1)
