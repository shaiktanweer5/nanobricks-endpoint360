
"""
Nanobricks Endpoint360 Free

Main Windows Assessment Engine

What this file does:
1. Runs seven Windows assessment modules independently.
2. Handles module failures and timeouts.
3. Validates generated JSON reports.
4. Measures individual module execution duration.
5. Combines results into one assessment report.
6. Supports completed, partial and failed assessments.
7. Displays the final assessment summary.

Assessment mode: READ ONLY
No Windows settings or applications are modified.
"""

import json
import platform
import subprocess
import sys
import time

from datetime import datetime
from pathlib import Path


# --------------------------------------------------
# APPLICATION SETTINGS
# --------------------------------------------------

VERSION = "0.7.0"

BASE_DIR = Path(__file__).resolve().parent

IS_PACKAGED = getattr(sys, "frozen", False)

MODULE_TIMEOUT = 180


# --------------------------------------------------
# WINDOWS ASSESSMENT MODULES
# --------------------------------------------------

MODULES = [
    {
        "Name": "System Inventory",
        "Script": BASE_DIR / "collector" / "system_inventory.py",
        "ReportDirectory": BASE_DIR / "collector" / "reports",
        "ReportPattern": "*-PythonInventory-*.json",
    },
    {
        "Name": "Windows Security",
        "Script": BASE_DIR / "security" / "windows_security.py",
        "ReportDirectory": BASE_DIR / "security" / "reports",
        "ReportPattern": "*-PythonSecurity-*.json",
    },
    {
        "Name": "Software Assessment",
        "Script": BASE_DIR / "software" / "software_assessment.py",
        "ReportDirectory": BASE_DIR / "software" / "reports",
        "ReportPattern": "*-PythonSoftware-*.json",
    },
    {
        "Name": "Windows Updates",
        "Script": BASE_DIR / "updates" / "windows_updates.py",
        "ReportDirectory": BASE_DIR / "updates" / "reports",
        "ReportPattern": "*-PythonUpdates-*.json",
    },
    {
        "Name": "Advanced Security",
        "Script": BASE_DIR / "security" / "advanced_security.py",
        "ReportDirectory": BASE_DIR / "security" / "reports",
        "ReportPattern": "*-AdvancedSecurity-*.json",
    },
    {
        "Name": "Device Health",
        "Script": BASE_DIR / "health" / "device_health.py",
        "ReportDirectory": BASE_DIR / "health" / "reports",
        "ReportPattern": "*-DeviceHealth-*.json",
    },
    {
        "Name": "Network Security",
        "Script": BASE_DIR / "network" / "network_security.py",
        "ReportDirectory": BASE_DIR / "network" / "reports",
        "ReportPattern": "*-NetworkSecurity-*.json",
    },
]


# --------------------------------------------------
# CREATE A MODULE ERROR RESULT
# --------------------------------------------------

def module_error(message, status="Failed"):
    """
    Return a standard error result for a failed module.
    """

    return {
        "Status": status,
        "Error": message,
        "Data": None,
    }


# --------------------------------------------------
# FIND THE LATEST MODULE REPORT
# --------------------------------------------------

def find_latest_report(directory, pattern):
    """
    Find the newest matching JSON report in a folder.

    Return None if the folder or report does not exist.
    """

    if not directory.exists():
        return None

    reports = [
        path
        for path in directory.glob(pattern)
        if path.is_file()
    ]

    if not reports:
        return None

    return max(
        reports,
        key=lambda path: path.stat().st_mtime_ns,
    )


# --------------------------------------------------
# BUILD THE COMMAND TO RUN A MODULE
# --------------------------------------------------

def get_module_command(script):
    """
    Development mode:
        Run the module using Python.

    Packaged Windows EXE:
        Run the module using the packaged runtime.
    """

    if IS_PACKAGED:
        return [
            sys.executable,
            "--run-script",
            str(script.relative_to(BASE_DIR)),
        ]

    return [
        sys.executable,
        str(script),
    ]


# --------------------------------------------------
# VALIDATE MODULE REPORT
# --------------------------------------------------

def validate_module_report(data):
    """
    Perform basic validation of the generated report.

    Detailed module-specific evidence validation is
    handled separately by the compliance engine.
    """

    if not isinstance(data, dict):
        return False, "Module report must be a JSON object."

    if not data:
        return False, "Module report is empty."

    # Verify computer identity when the field is available.
    computer_name = data.get("ComputerName")

    if computer_name is not None:

        if not isinstance(computer_name, str):
            return False, "Invalid computer name in module report."

        if computer_name.strip().casefold() != platform.node().casefold():
            return False, "Module report belongs to a different computer."

    return True, None


# --------------------------------------------------
# RUN ONE ASSESSMENT MODULE
# --------------------------------------------------

def run_module(module):
    """
    Execute one collector and read its generated report.

    Possible results:
        Completed
        Failed
        Timeout
    """

    name = module["Name"]
    script = module["Script"]

    print(f"\nRunning: {name}")
    print("-" * 48)

    # Verify that the collector exists.
    if not script.is_file():

        print(f"ERROR: Module not found: {script}")

        return module_error(
            "Module script not found."
        )

    # Remember the previous report so that an unchanged
    # old assessment is not used as current evidence.
    previous_report = find_latest_report(
        module["ReportDirectory"],
        module["ReportPattern"],
    )

    previous_path = (
        str(previous_report.resolve())
        if previous_report else None
    )

    previous_modified = (
        previous_report.stat().st_mtime_ns
        if previous_report else None
    )

    # Run the collector.
    try:

        result = subprocess.run(
            get_module_command(script),
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=MODULE_TIMEOUT,
            check=False,
        )

    except subprocess.TimeoutExpired:

        print("ERROR: Module timed out.")

        return module_error(
            f"Assessment exceeded {MODULE_TIMEOUT} seconds.",
            status="Timeout",
        )

    except OSError as error:

        print(f"ERROR: {error}")

        return module_error(str(error))

    # Display collector output.
    if result.stdout:
        print(result.stdout.rstrip())

    # Display collector diagnostics.
    if result.stderr:

        print("\nModule diagnostics:")
        print(result.stderr.rstrip())

    # Check whether the collector completed successfully.
    if result.returncode != 0:

        return module_error(
            result.stderr.strip()
            or f"Module exited with code {result.returncode}"
        )

    # Find the report generated by this collector.
    latest_report = find_latest_report(
        module["ReportDirectory"],
        module["ReportPattern"],
    )

    if latest_report is None:

        return module_error(
            "No module report was generated."
        )

    current_path = str(latest_report.resolve())
    current_modified = latest_report.stat().st_mtime_ns

    # Reject an unchanged previous report.
    if (
        current_path == previous_path
        and current_modified == previous_modified
    ):

        return module_error(
            "Module did not generate a new report."
        )

    # Read the new JSON report.
    try:

        with latest_report.open(
            "r",
            encoding="utf-8",
        ) as file:

            data = json.load(file)

    except (OSError, UnicodeError, json.JSONDecodeError) as error:

        return module_error(
            f"Could not read module report: {error}"
        )

    # Validate the report before using its evidence.
    valid, validation_error = validate_module_report(data)

    if not valid:

        print(f"ERROR: {validation_error}")

        return module_error(validation_error)

    # Return successfully collected evidence.
    return {
        "Status": "Completed",
        "Error": None,
        "SourceReport": str(latest_report),
        "Data": data,
    }


# --------------------------------------------------
# EXECUTE MODULE SAFELY
# --------------------------------------------------

def execute_module_safely(module):
    """
    Execute an individual module safely.

    An unexpected module error must not terminate
    the entire Endpoint360 assessment.
    """

    name = module["Name"]

    started = datetime.now().astimezone()
    start_timer = time.perf_counter()

    try:

        result = run_module(module)

    except Exception as error:

        print(f"\nERROR: {name} encountered an unexpected error.")
        print(f"Error type: {type(error).__name__}")
        print(f"Details: {error}")

        result = module_error(
            f"{type(error).__name__}: {error}"
        )

    completed = datetime.now().astimezone()

    duration = round(
        time.perf_counter() - start_timer,
        2,
    )

    # Add execution information without removing
    # existing dashboard-compatible report fields.
    result["StartedAt"] = started.isoformat()
    result["CompletedAt"] = completed.isoformat()
    result["DurationSeconds"] = duration

    print("-" * 48)
    print(f"Module: {name}")
    print(f"Status: {result['Status']}")
    print(f"Duration: {duration} seconds")

    if result["Error"]:
        print(f"Error: {result['Error']}")

    return result


# --------------------------------------------------
# CREATE ASSESSMENT SUMMARY
# --------------------------------------------------

def create_assessment_summary(results):
    """
    Calculate the overall assessment status and
    module completion statistics.
    """

    total = len(MODULES)

    successful = sum(
        1
        for result in results.values()
        if result["Status"] == "Completed"
    )

    errors = sum(
        1
        for result in results.values()
        if result["Status"] == "Failed"
    )

    timed_out = sum(
        1
        for result in results.values()
        if result["Status"] == "Timeout"
    )

    unsuccessful = total - successful

    if unsuccessful == 0:
        overall_status = "Completed"

    elif successful > 0:
        overall_status = "Partial"

    else:
        overall_status = "Failed"

    completion_percentage = (
        round((successful / total) * 100, 2)
        if total else 0
    )

    return {
        "TotalModules": total,
        "CompletedModules": successful,

        # Preserve the existing meaning of FailedModules:
        # all modules that did not complete successfully.
        "FailedModules": unsuccessful,

        # Additional detailed counters.
        "ErrorModules": errors,
        "TimedOutModules": timed_out,
        "CompletionPercentage": completion_percentage,
        "Status": overall_status,
    }


# --------------------------------------------------
# SAVE COMBINED ASSESSMENT REPORT
# --------------------------------------------------

def save_combined_report(report, completed):
    """
    Save the combined assessment as a JSON report.
    """

    reports_directory = BASE_DIR / "reports"

    reports_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    timestamp = completed.strftime(
        "%Y%m%d-%H%M%S-%f"
    )

    report_path = reports_directory / (
        f"{platform.node()}-Endpoint360-{timestamp}.json"
    )

    # Write to a temporary file first.
    # This reduces the risk of the dashboard reading
    # an incomplete JSON report while it is being saved.
    temporary_path = report_path.with_suffix(".tmp")

    try:

        with temporary_path.open(
            "w",
            encoding="utf-8",
        ) as file:

            json.dump(
                report,
                file,
                indent=2,
                ensure_ascii=False,
            )

        temporary_path.replace(report_path)

    finally:

        if temporary_path.exists():
            temporary_path.unlink()

    return report_path


# --------------------------------------------------
# DISPLAY FINAL ASSESSMENT SUMMARY
# --------------------------------------------------

def display_summary(report, report_path):
    """
    Display the final Endpoint360 assessment summary.
    """

    summary = report["Summary"]
    results = report["Modules"]

    print("\n" + "=" * 60)
    print(" ENDPOINT360 FINAL SUMMARY")
    print("=" * 60)

    for name, result in results.items():

        duration = result.get("DurationSeconds", 0)

        print(
            f"{name}: "
            f"{result['Status']} "
            f"({duration}s)"
        )

        if result["Error"]:
            print(f"  Error: {result['Error']}")

    print("-" * 60)

    print(f"Computer: {report['ComputerName']}")

    print(
        f"Modules Completed: "
        f"{summary['CompletedModules']}/"
        f"{summary['TotalModules']}"
    )

    print(f"Modules Failed: {summary['FailedModules']}")
    print(f"Module Errors: {summary['ErrorModules']}")
    print(f"Module Timeouts: {summary['TimedOutModules']}")

    print(
        f"Completion Percentage: "
        f"{summary['CompletionPercentage']}%"
    )

    print(
        f"Assessment Duration: "
        f"{report['DurationSeconds']} seconds"
    )

    print(f"Overall Status: {summary['Status']}")

    print(f"\nCombined Report: {report_path}")

    print("\nAssessment finished.")
    print("No Windows settings or applications were modified.")


# --------------------------------------------------
# RUN ALL SEVEN ASSESSMENT MODULES
# --------------------------------------------------

def main():

    print("=" * 60)
    print(" NANOBRICKS ENDPOINT360")
    print(f" Unified Assessment Launcher v{VERSION}")
    print("=" * 60)

    print("\nAssessment mode: READ ONLY")

    print(
        f"Running {len(MODULES)} "
        f"Windows assessment modules..."
    )

    print(f"Module timeout: {MODULE_TIMEOUT} seconds")

    # Record the complete assessment start time.
    started = datetime.now().astimezone()
    start_timer = time.perf_counter()

    results = {}

    # Execute each module independently.
    for module in MODULES:

        name = module["Name"]

        results[name] = execute_module_safely(module)

    # Record the assessment completion time.
    completed = datetime.now().astimezone()

    duration = round(
        time.perf_counter() - start_timer,
        2,
    )

    # Calculate final assessment statistics.
    summary = create_assessment_summary(results)

    # Preserve the existing combined JSON structure.
    from uuid import uuid4

    combined_report = {
        "AssessmentId": str(uuid4()),
        "Product": "Nanobricks Endpoint360",
        "Version": VERSION,
        "ComputerName": platform.node(),
        "AssessmentStarted": started.isoformat(),
        "AssessmentCompleted": completed.isoformat(),
        "AssessmentMode": "Read Only",
        "DurationSeconds": duration,
        "Summary": summary,
        "Modules": results,
    }

    # Save the combined assessment report.
    try:

        report_path = save_combined_report(
            combined_report,
            completed,
        )

    except (OSError, TypeError, ValueError) as error:

        print("\nERROR: Unable to save assessment report.")
        print(f"Details: {error}")

        return 1

    # Display the final summary.
    display_summary(
        combined_report,
        report_path,
    )

    # Preserve existing exit-code behavior until
    # launch_endpoint360.py is reviewed.
    #
    # 0 = All modules completed.
    # 1 = Partial or failed assessment.

    return 0 if summary["Status"] == "Completed" else 1


# --------------------------------------------------
# START APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    sys.exit(main())
