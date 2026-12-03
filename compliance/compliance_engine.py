
"""
Nanobricks Endpoint360
Security Compliance Engine v0.3.0

Features:
- 17 endpoint compliance controls
- Security baseline evaluation
- Evidence coverage calculation
- Severity-based finding classification
- Prioritized recommendations
- Partial assessment support
- Safe JSON report saving

Assessment mode: READ ONLY

This assessment is not a formal regulatory
compliance certification.
"""

import json
import math
import platform
import re

from datetime import datetime, timezone
from pathlib import Path


# ==================================================
# APPLICATION SETTINGS
# ==================================================

VERSION = "0.3.0"

PRODUCT = "Nanobricks Endpoint360"

BASELINE = "Nanobricks Endpoint Security Baseline v0.2"

ROOT = Path(__file__).resolve().parent.parent

UNIFIED_REPORTS = ROOT / "reports"

COMPLIANCE_REPORTS = ROOT / "compliance" / "reports"

SIGNATURE_MAX_AGE_DAYS = 7

MINIMUM_PASSWORD_LENGTH = 12

MINIMUM_FREE_DISK_PERCENTAGE = 15


# ==================================================
# CONTROL CONFIGURATION
# ==================================================

CONTROLS = {
    "Microsoft Defender": {
        "Severity": "Critical",
        "Category": "Endpoint Protection",
        "Module": "Windows Security",
    },
    "Defender Signatures": {
        "Severity": "Medium",
        "Category": "Endpoint Protection",
        "Module": "Windows Security",
    },
    "Windows Firewall": {
        "Severity": "High",
        "Category": "Network Protection",
        "Module": "Windows Security",
    },
    "TPM": {
        "Severity": "High",
        "Category": "Hardware Security",
        "Module": "Windows Security",
    },
    "Secure Boot": {
        "Severity": "High",
        "Category": "Hardware Security",
        "Module": "Windows Security",
    },
    "BitLocker": {
        "Severity": "High",
        "Category": "Data Protection",
        "Module": "Windows Security",
    },
    "User Account Control": {
        "Severity": "High",
        "Category": "Identity and Access",
        "Module": "Advanced Security",
    },
    "Remote Desktop": {
        "Severity": "High",
        "Category": "Identity and Access",
        "Module": "Advanced Security",
    },
    "Guest Account": {
        "Severity": "Medium",
        "Category": "Identity and Access",
        "Module": "Advanced Security",
    },
    "Built-in Administrator": {
        "Severity": "Medium",
        "Category": "Identity and Access",
        "Module": "Advanced Security",
    },
    "Local Password Policy": {
        "Severity": "High",
        "Category": "Identity and Access",
        "Module": "Advanced Security",
    },
    "Pending Restart": {
        "Severity": "Medium",
        "Category": "Device Health",
        "Module": "Device Health",
    },
    "Disk Free Space": {
        "Severity": "Medium",
        "Category": "Device Health",
        "Module": "Device Health",
    },
    "Physical Disk Health": {
        "Severity": "High",
        "Category": "Device Health",
        "Module": "Device Health",
    },
    "SMBv1": {
        "Severity": "Critical",
        "Category": "Network Protection",
        "Module": "Network Security",
    },
    "SMB Signing": {
        "Severity": "Medium",
        "Category": "Network Protection",
        "Module": "Network Security",
    },
    "Listening Services": {
        "Severity": "Medium",
        "Category": "Network Protection",
        "Module": "Network Security",
    },
}


SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
}


# ==================================================
# GENERAL HELPERS
# ==================================================

def as_dict(value):
    """
    Return a dictionary or an empty dictionary.
    """

    return value if isinstance(value, dict) else {}


def collected(data):
    """
    Check whether evidence was collected successfully.
    """

    return as_dict(data).get("Status") == "Collected"


def evidence_reason(data, default):
    """
    Preserve the reason why evidence was unavailable.
    """

    data = as_dict(data)

    reason = data.get("Reason")
    status = data.get("Status")

    if reason:
        return str(reason)

    if status:
        return f"{default} Collection status: {status}."

    return default


# ==================================================
# FINDING PRIORITY
# ==================================================

def get_priority(status, severity):
    """
    Assign an operational review priority.

    Severity describes the importance of a control.
    Priority describes the recommended response.
    """

    if status == "Pass":
        return "Maintain"

    if status == "Not Assessed":
        return "Verify Evidence"

    if status == "Fail":

        if severity == "Critical":
            return "Immediate"

        if severity == "High":
            return "High"

        return "Medium"

    if status == "Warning":

        if severity in ("Critical", "High"):
            return "High"

        return "Medium"

    return "Review"


# ==================================================
# STANDARD CONTROL RESULT
# ==================================================

def verdict(control, status, evidence, recommendation):

    configuration = CONTROLS[control]

    severity = configuration["Severity"]

    return {
        "Control": control,
        "Result": status,
        "Severity": severity,
        "Category": configuration["Category"],
        "Module": configuration["Module"],
        "Priority": get_priority(status, severity),
        "Evidence": str(evidence),
        "Recommendation": recommendation,
    }


def unknown(control, reason):

    return verdict(
        control,
        "Not Assessed",
        reason,
        "Collect and verify the required evidence. "
        "Use authorized administrator access where necessary.",
    )


# ==================================================
# UNIFIED REPORT LOADING
# ==================================================

def load_unified_report():

    files = sorted(
        UNIFIED_REPORTS.glob("*-Endpoint360-*.json"),
        key=lambda path: path.stat().st_mtime_ns,
        reverse=True,
    )

    if not files:
        raise FileNotFoundError(
            "No unified Endpoint360 assessment report found."
        )

    # Do not fall back to an older report if the
    # latest report is invalid.
    path = files[0].resolve()

    with path.open("r", encoding="utf-8") as file:

        report = json.load(file)

    if not isinstance(report, dict):
        raise ValueError("Invalid unified assessment report.")

    if report.get("Product") != PRODUCT:
        raise ValueError("Unexpected assessment product.")

    computer = report.get("ComputerName")

    if not isinstance(computer, str) or not computer:
        raise ValueError("Computer identity is missing.")

    if computer.casefold() != platform.node().casefold():
        raise ValueError(
            "Assessment belongs to a different computer."
        )

    modules = report.get("Modules")

    if not isinstance(modules, dict):
        raise ValueError("Assessment module evidence is missing.")

    summary = as_dict(report.get("Summary"))

    if summary.get("Status") not in (
        "Completed",
        "Partial",
    ):
        raise ValueError(
            "Assessment has no verified completed or partial result."
        )

    return path, report


# ==================================================
# EXTRACT MODULE EVIDENCE
# ==================================================

def section(report, name):

    modules = as_dict(report.get("Modules"))

    module = as_dict(modules.get(name))

    if module.get("Status") != "Completed":
        return {}

    data = as_dict(module.get("Data"))

    if data.get("Module") != name:
        return {}

    computer = data.get("ComputerName")

    if not isinstance(computer, str):
        return {}

    if computer.casefold() != report["ComputerName"].casefold():
        return {}

    return data


def evidence_item(container, name):

    container = as_dict(container)

    item = as_dict(container.get(name))

    if item.get("Status") != "Collected":
        return None

    data = item.get("Data")

    return data if isinstance(data, dict) else None


# ==================================================
# CONTROL 01: MICROSOFT DEFENDER
# ==================================================

def evaluate_defender(data):

    control = "Microsoft Defender"

    data = as_dict(data)

    if not collected(data):

        return unknown(
            control,
            evidence_reason(
                data,
                "Microsoft Defender evidence unavailable.",
            ),
        )

    service = data.get("AMServiceEnabled")
    antivirus = data.get("AntivirusEnabled")
    realtime = data.get("RealTimeProtectionEnabled")

    values = (service, antivirus, realtime)

    if any(value is False for value in values):

        return verdict(
            control,
            "Fail",
            "One or more Microsoft Defender protection "
            "components are disabled.",
            "Verify whether an approved third-party endpoint "
            "protection product is active. Review Defender "
            "services and real-time protection.",
        )

    if all(value is True for value in values):

        return verdict(
            control,
            "Pass",
            "Antivirus service and real-time protection "
            "are enabled.",
            "Maintain active endpoint protection.",
        )

    return unknown(
        control,
        "Defender protection evidence is incomplete.",
    )


# ==================================================
# CONTROL 02: DEFENDER SIGNATURES
# ==================================================

def evaluate_signatures(data):

    control = "Defender Signatures"

    data = as_dict(data)

    if not collected(data):

        return unknown(
            control,
            evidence_reason(
                data,
                "Defender signature evidence unavailable.",
            ),
        )

    age = data.get("AntivirusSignatureAge")

    if isinstance(age, bool) or age is None:

        return unknown(
            control,
            "Antivirus signature age is unavailable.",
        )

    try:

        age = float(age)

        if not math.isfinite(age) or age < 0:
            raise ValueError("Invalid signature age")

    except (TypeError, ValueError, OverflowError):

        return unknown(
            control,
            "Antivirus signature age could not be interpreted.",
        )

    status = (
        "Pass"
        if age <= SIGNATURE_MAX_AGE_DAYS
        else "Warning"
    )

    return verdict(
        control,
        status,
        f"Antivirus signatures are {age:g} day(s) old.",
        "Maintain current antivirus signatures and verify "
        "automatic signature update health.",
    )


# ==================================================
# CONTROL 03: WINDOWS FIREWALL
# ==================================================

def evaluate_firewall(data):

    control = "Windows Firewall"

    data = as_dict(data)

    if not collected(data):

        return unknown(
            control,
            evidence_reason(
                data,
                "Firewall evidence unavailable.",
            ),
        )

    profiles = data.get("Profiles")

    if not isinstance(profiles, list) or not profiles:

        return unknown(
            control,
            "No usable firewall profiles were returned.",
        )

    expected = {"domain", "private", "public"}

    observed = {}

    for profile in profiles:

        if not isinstance(profile, dict):

            return unknown(
                control,
                "Invalid firewall profile evidence.",
            )

        name = str(profile.get("Name", "")).lower()

        if name not in expected or name in observed:

            return unknown(
                control,
                "Firewall profiles are incomplete or duplicated.",
            )

        enabled = profile.get("Enabled")

        if type(enabled) is bool:

            observed[name] = enabled

        elif type(enabled) is int and enabled in (0, 1):

            observed[name] = bool(enabled)

        else:

            return unknown(
                control,
                f"Unknown firewall status for {name}.",
            )

    if set(observed) != expected:

        return unknown(
            control,
            "Domain, Private and Public profiles were "
            "not all returned.",
        )

    disabled = [
        name.title()
        for name, enabled in observed.items()
        if not enabled
    ]

    if disabled:

        return verdict(
            control,
            "Fail",
            "Disabled firewall profiles: "
            + ", ".join(disabled),
            "Review disabled firewall profiles against the "
            "approved endpoint security baseline.",
        )

    return verdict(
        control,
        "Pass",
        "Domain, Private and Public firewall profiles "
        "are enabled.",
        "Maintain firewall protection across all profiles.",
    )


# ==================================================
# CONTROL 04: TPM
# ==================================================

def evaluate_tpm(data):

    control = "TPM"

    data = as_dict(data)

    if (
        not collected(data)
        and data.get("Status") != "Not Present"
    ):

        return unknown(
            control,
            evidence_reason(data, "TPM evidence unavailable."),
        )

    if data.get("TpmPresent") is False:

        return verdict(
            control,
            "Fail",
            "TPM was reported as not present.",
            "Verify device hardware and TPM requirements.",
        )

    if data.get("TpmPresent") is not True:

        return unknown(
            control,
            "TPM presence could not be verified.",
        )

    ready = data.get("TpmReady")
    enabled = data.get("TpmEnabled")
    activated = data.get("TpmActivated")

    values = (ready, enabled, activated)

    if any(value is False for value in values):

        return verdict(
            control,
            "Warning",
            "TPM is present but not fully ready, enabled "
            "or activated.",
            "Review TPM configuration with authorized "
            "IT personnel.",
        )

    if all(value is True for value in values):

        return verdict(
            control,
            "Pass",
            "TPM is present, ready, enabled and activated.",
            "Maintain approved TPM configuration.",
        )

    return unknown(
        control,
        "TPM readiness evidence is incomplete.",
    )


# ==================================================
# CONTROL 05: SECURE BOOT
# ==================================================

def evaluate_secure_boot(data):

    control = "Secure Boot"

    data = as_dict(data)

    if not collected(data):

        return unknown(
            control,
            evidence_reason(
                data,
                "Secure Boot evidence unavailable.",
            ),
        )

    enabled = data.get("Enabled")

    if enabled is True:

        return verdict(
            control,
            "Pass",
            "Secure Boot is enabled.",
            "Maintain approved Secure Boot configuration.",
        )

    if enabled is False:

        return verdict(
            control,
            "Fail",
            "Secure Boot is disabled.",
            "Review firmware compatibility, recovery "
            "requirements and Secure Boot configuration "
            "with authorized IT personnel.",
        )

    return unknown(
        control,
        "Secure Boot status is unknown.",
    )


# ==================================================
# CONTROL 06: BITLOCKER
# ==================================================

def evaluate_bitlocker(data):

    control = "BitLocker"

    data = as_dict(data)

    if not collected(data):

        return unknown(
            control,
            evidence_reason(
                data,
                "Drive encryption evidence unavailable.",
            ),
        )

    volumes = data.get("Volumes")

    if not isinstance(volumes, list) or not volumes:

        return unknown(
            control,
            "No drive encryption evidence available.",
        )

    # Preserve the existing C: system drive assumption.
    system_drive = next(
        (
            volume
            for volume in volumes
            if isinstance(volume, dict)
            and str(
                volume.get("MountPoint", "")
            ).upper() == "C:"
        ),
        None,
    )

    if system_drive is None:

        return unknown(
            control,
            "System drive C: was not found.",
        )

    status = str(
        system_drive.get("VolumeStatus", "")
    ).lower()

    protection = str(
        system_drive.get("ProtectionStatus", "")
    ).lower()

    try:

        percentage = float(
            system_drive.get("EncryptionPercentage")
        )

    except (TypeError, ValueError, OverflowError):

        percentage = None

    if (
        status == "fullyencrypted"
        and protection in ("on", "1")
        and percentage == 100
    ):

        return verdict(
            control,
            "Pass",
            "System drive C: is fully encrypted "
            "and protection is on.",
            "Maintain encryption and approved recovery "
            "key management.",
        )

    if (
        status == "fullydecrypted"
        or protection in ("off", "0")
    ):

        return verdict(
            control,
            "Fail",
            "System drive C: is decrypted or encryption "
            "protection is off.",
            "Review encryption requirements, Windows edition "
            "capabilities and recovery key backup procedures.",
        )

    if status in (
        "encryptioninprogress",
        "decryptioninprogress",
    ):

        return verdict(
            control,
            "Warning",
            "Drive encryption transition is in progress.",
            "Verify the intended encryption operation "
            "and its completion.",
        )

    return unknown(
        control,
        "Drive encryption evidence is incomplete "
        "or unsupported.",
    )


# ==================================================
# CONTROL 07: USER ACCOUNT CONTROL
# ==================================================

def evaluate_uac(security):

    control = "User Account Control"

    data = evidence_item(security, "UAC")

    if data is None:

        return unknown(
            control,
            "UAC evidence unavailable.",
        )

    enabled = data.get("EnableLUA")

    if type(enabled) is not int:

        return unknown(
            control,
            "UAC enabled state is unavailable.",
        )

    if enabled == 0:

        return verdict(
            control,
            "Fail",
            "User Account Control is disabled.",
            "Review UAC settings against the approved baseline.",
        )

    if enabled != 1:

        return unknown(
            control,
            "Unknown UAC configuration.",
        )

    secure = data.get("PromptOnSecureDesktop")

    if type(secure) is not int or secure not in (0, 1):

        return unknown(
            control,
            "UAC is enabled but secure desktop "
            "configuration is unavailable.",
        )

    return verdict(
        control,
        "Pass" if secure == 1 else "Warning",
        f"UAC enabled; secure desktop setting: {secure}.",
        "Maintain UAC and approved secure desktop settings.",
    )


# ==================================================
# CONTROL 08: REMOTE DESKTOP
# ==================================================

def evaluate_rdp(security):

    control = "Remote Desktop"

    data = evidence_item(
        security,
        "RemoteDesktop",
    )

    if data is None:

        return unknown(
            control,
            "Remote Desktop evidence unavailable.",
        )

    enabled = data.get("ConnectionsAllowed")

    if type(enabled) is not bool:

        return unknown(
            control,
            "Remote Desktop enabled state is unknown.",
        )

    if not enabled:

        return verdict(
            control,
            "Pass",
            "Remote Desktop connections are disabled.",
            "Keep Remote Desktop disabled unless "
            "business requirements justify access.",
        )

    return verdict(
        control,
        "Warning",
        f"Remote Desktop enabled; "
        f"NLA required: {data.get('NLARequired')}.",
        "Restrict RDP to authorized users and trusted "
        "networks. Verify Network Level Authentication.",
    )


# ==================================================
# CONTROLS 09 AND 10: BUILT-IN ACCOUNTS
# ==================================================

def evaluate_local_account(security, control, account):

    data = evidence_item(security, "LocalUsers")

    if data is None:

        return unknown(
            control,
            "Local account inventory unavailable.",
        )

    users = data.get("Users")

    if not isinstance(users, list):

        return unknown(
            control,
            "Local user evidence is incomplete.",
        )

    # Built-in account SIDs end in these identifiers.
    expected_rid = (
        "501"
        if account == "Guest"
        else "500"
    )

    matching = []

    for user in users:

        if not isinstance(user, dict):
            continue

        sid = user.get("SID")

        if isinstance(sid, str) and sid:

            if (
                sid.startswith("S-1-5-21-")
                and sid.endswith("-" + expected_rid)
            ):
                matching.append(user)

        else:

            # Fallback for existing collector reports
            # that do not contain a string SID.
            name = str(user.get("Name", ""))

            if name.casefold() == account.casefold():

                matching.append(user)

    if len(matching) != 1:

        return unknown(
            control,
            "Built-in account identity could not be verified.",
        )

    enabled = matching[0].get("Enabled")

    if type(enabled) is not bool:

        return unknown(
            control,
            "Account enabled state is unavailable.",
        )

    return verdict(
        control,
        "Warning" if enabled else "Pass",
        f"Built-in {account} account enabled: {enabled}.",
        "Keep built-in accounts disabled unless explicitly "
        "required by an approved operational policy.",
    )


# ==================================================
# CONTROL 11: LOCAL PASSWORD POLICY
# ==================================================

def evaluate_password_policy(security):

    control = "Local Password Policy"

    data = evidence_item(
        security,
        "PasswordPolicy",
    )

    if data is None:

        return unknown(
            control,
            "Local password policy evidence unavailable.",
        )

    raw = data.get("RawOutput")

    if not isinstance(raw, str):

        return unknown(
            control,
            "Password policy output is unavailable.",
        )

    match = re.search(
        r"Minimum password length:\s*(\d+)",
        raw,
        re.IGNORECASE,
    )

    if not match:

        return unknown(
            control,
            "Minimum password length could not be parsed.",
        )

    length = int(match.group(1))

    status = (
        "Pass"
        if length >= MINIMUM_PASSWORD_LENGTH
        else "Warning"
    )

    return verdict(
        control,
        status,
        f"Local minimum password length: {length}. "
        "This does not establish Microsoft-account "
        "or domain password policy.",
        f"Review the approved local password baseline. "
        f"Current Nanobricks baseline requires at least "
        f"{MINIMUM_PASSWORD_LENGTH} characters.",
    )


# ==================================================
# CONTROL 12: PENDING RESTART
# ==================================================

def evaluate_pending_restart(health):

    control = "Pending Restart"

    data = evidence_item(
        health,
        "PendingRestart",
    )

    if data is None:

        return unknown(
            control,
            "Pending restart evidence unavailable.",
        )

    required = data.get("Required")

    if type(required) is not bool:

        return unknown(
            control,
            "Restart requirement is unknown.",
        )

    return verdict(
        control,
        "Warning" if required else "Pass",
        f"Restart required: {required}. "
        f"Indicators: {data.get('Indicators', [])}.",
        "Schedule an authorized restart when required "
        "and verify update completion.",
    )


# ==================================================
# CONTROL 13: DISK FREE SPACE
# ==================================================

def evaluate_disk_space(health):

    control = "Disk Free Space"

    data = evidence_item(health, "Storage")

    if data is None:

        return unknown(
            control,
            "Storage evidence unavailable.",
        )

    drives = data.get("Drives")

    if not isinstance(drives, list) or not drives:

        return unknown(
            control,
            "No usable drive information.",
        )

    percentages = []

    for drive in drives:

        if not isinstance(drive, dict):

            return unknown(
                control,
                "Invalid drive information.",
            )

        value = drive.get("FreePercentage")

        if (
            type(value) not in (int, float)
            or not 0 <= value <= 100
        ):

            return unknown(
                control,
                "Incomplete drive free space evidence.",
            )

        name = drive.get("Drive", "?")

        percentages.append((name, value))

    low = [
        name
        for name, value in percentages
        if value < MINIMUM_FREE_DISK_PERCENTAGE
    ]

    details = ", ".join(
        f"{name} {value:.1f}%"
        for name, value in percentages
    )

    return verdict(
        control,
        "Warning" if low else "Pass",
        f"Free space: {details}.",
        f"Maintain at least "
        f"{MINIMUM_FREE_DISK_PERCENTAGE}% free space "
        "on assessed volumes. Review storage utilization "
        "without deleting customer data automatically.",
    )


# ==================================================
# CONTROL 14: PHYSICAL DISK HEALTH
# ==================================================

def evaluate_disk_health(health):

    control = "Physical Disk Health"

    data = evidence_item(
        health,
        "PhysicalDisks",
    )

    if data is None:

        return unknown(
            control,
            "Physical disk health evidence unavailable.",
        )

    disks = data.get("Disks")

    if not isinstance(disks, list) or not disks:

        return unknown(
            control,
            "No physical disk information.",
        )

    statuses = []

    for disk in disks:

        if not isinstance(disk, dict):

            return unknown(
                control,
                "Invalid physical disk information.",
            )

        status = disk.get("HealthStatus")

        if not isinstance(status, str):

            return unknown(
                control,
                "Physical disk health status unavailable.",
            )

        status = status.strip().lower()

        if status in ("", "unknown"):

            return unknown(
                control,
                "Physical disk health is unknown.",
            )

        statuses.append(status)

    unhealthy = [
        status
        for status in statuses
        if status != "healthy"
    ]

    return verdict(
        control,
        "Warning" if unhealthy else "Pass",
        "Windows-reported disk health: "
        + ", ".join(statuses)
        + ". Not a full SMART diagnostic.",
        "Investigate unhealthy physical disks and "
        "maintain verified backups.",
    )


# ==================================================
# CONTROL 15: SMB VERSION 1
# ==================================================

def evaluate_smbv1(network):

    control = "SMBv1"

    data = evidence_item(
        network,
        "SMBConfiguration",
    )

    if data is None:

        return unknown(
            control,
            "SMB configuration evidence unavailable.",
        )

    enabled = data.get("SMB1Enabled")

    if type(enabled) is not bool:

        return unknown(
            control,
            "SMBv1 enabled state could not be verified.",
        )

    return verdict(
        control,
        "Fail" if enabled else "Pass",
        f"SMBv1 enabled: {enabled}.",
        "Disable SMBv1 after reviewing business "
        "compatibility requirements and authorized changes.",
    )


# ==================================================
# CONTROL 16: SMB SIGNING
# ==================================================

def evaluate_smb_signing(network):

    control = "SMB Signing"

    data = evidence_item(
        network,
        "SMBConfiguration",
    )

    if data is None:

        return unknown(
            control,
            "SMB signing evidence unavailable.",
        )

    required = data.get("RequireSecuritySignature")

    if type(required) is not bool:

        return unknown(
            control,
            "SMB server signing requirement is unknown.",
        )

    return verdict(
        control,
        "Pass" if required else "Warning",
        f"SMB server signing required: {required}.",
        "Review SMB server signing requirements and "
        "client compatibility before changing settings.",
    )


# ==================================================
# CONTROL 17: LISTENING SERVICES
# ==================================================

def evaluate_listening_services(network):

    control = "Listening Services"

    data = evidence_item(
        network,
        "ListeningPorts",
    )

    if data is None:

        return unknown(
            control,
            "Listening socket evidence unavailable.",
        )

    connections = data.get("Connections")

    if not isinstance(connections, list):

        return unknown(
            control,
            "Listening socket information is invalid.",
        )

    sensitive = []

    monitored_ports = {
        80,
        135,
        139,
        445,
        3389,
    }

    for entry in connections:

        if not isinstance(entry, dict):

            return unknown(
                control,
                "Incomplete listening socket evidence.",
            )

        address = entry.get("LocalAddress")
        port = entry.get("LocalPort")

        if (
            not isinstance(address, str)
            or not address
            or type(port) is not int
            or not 0 <= port <= 65535
        ):

            return unknown(
                control,
                "Listening socket address or port is invalid.",
            )

        if (
            address in ("0.0.0.0", "::")
            and port in monitored_ports
        ):

            sensitive.append(
                f"{address}:{port}"
            )

    details = (
        ", ".join(sorted(set(sensitive)))
        if sensitive
        else "None observed"
    )

    return verdict(
        control,
        "Warning" if sensitive else "Pass",
        "Potentially sensitive wildcard listeners: "
        + details
        + ". Local listening does not establish "
        "external network reachability.",
        "Verify service ownership, business requirements, "
        "firewall restrictions and actual network exposure.",
    )


# ==================================================
# SAFE CONTROL EXECUTION
# ==================================================

def evaluate_safely(control, evaluator, *args):

    try:

        result = evaluator(*args)

        if not isinstance(result, dict):

            raise ValueError(
                "Invalid control evaluation result."
            )

        if result.get("Control") != control:

            raise ValueError(
                "Unexpected control identity."
            )

        if result.get("Result") not in (
            "Pass",
            "Fail",
            "Warning",
            "Not Assessed",
        ):

            raise ValueError(
                "Invalid compliance result."
            )

        return result

    except Exception as error:

        return unknown(
            control,
            f"Evaluation error: "
            f"{type(error).__name__}: {error}",
        )


# ==================================================
# EVALUATE ALL 17 CONTROLS
# ==================================================

def evaluate_controls(source):

    security_report = section(
        source,
        "Windows Security",
    )

    advanced_report = section(
        source,
        "Advanced Security",
    )

    health_report = section(
        source,
        "Device Health",
    )

    network_report = section(
        source,
        "Network Security",
    )

    security = as_dict(
        security_report.get("Security")
    )

    advanced = as_dict(
        advanced_report.get("Security")
    )

    health = as_dict(
        health_report.get("Health")
    )

    network = as_dict(
        network_report.get("Network")
    )

    evaluations = [
        (
            "Microsoft Defender",
            evaluate_defender,
            (security.get("Defender"),),
        ),
        (
            "Defender Signatures",
            evaluate_signatures,
            (security.get("Defender"),),
        ),
        (
            "Windows Firewall",
            evaluate_firewall,
            (security.get("Firewall"),),
        ),
        (
            "TPM",
            evaluate_tpm,
            (security.get("TPM"),),
        ),
        (
            "Secure Boot",
            evaluate_secure_boot,
            (security.get("SecureBoot"),),
        ),
        (
            "BitLocker",
            evaluate_bitlocker,
            (security.get("BitLocker"),),
        ),
        (
            "User Account Control",
            evaluate_uac,
            (advanced,),
        ),
        (
            "Remote Desktop",
            evaluate_rdp,
            (advanced,),
        ),
        (
            "Guest Account",
            evaluate_local_account,
            (advanced, "Guest Account", "Guest"),
        ),
        (
            "Built-in Administrator",
            evaluate_local_account,
            (
                advanced,
                "Built-in Administrator",
                "Administrator",
            ),
        ),
        (
            "Local Password Policy",
            evaluate_password_policy,
            (advanced,),
        ),
        (
            "Pending Restart",
            evaluate_pending_restart,
            (health,),
        ),
        (
            "Disk Free Space",
            evaluate_disk_space,
            (health,),
        ),
        (
            "Physical Disk Health",
            evaluate_disk_health,
            (health,),
        ),
        (
            "SMBv1",
            evaluate_smbv1,
            (network,),
        ),
        (
            "SMB Signing",
            evaluate_smb_signing,
            (network,),
        ),
        (
            "Listening Services",
            evaluate_listening_services,
            (network,),
        ),
    ]

    checks = []

    for control, evaluator, args in evaluations:

        check = evaluate_safely(
            control,
            evaluator,
            *args,
        )

        checks.append(check)

    # Prevent silently missing or duplicated controls.
    names = [
        check["Control"]
        for check in checks
    ]

    if (
        len(names) != len(CONTROLS)
        or set(names) != set(CONTROLS)
    ):

        raise ValueError(
            "Compliance control configuration is inconsistent."
        )

    return checks


# ==================================================
# COMPLIANCE SUMMARY
# ==================================================

def create_summary(checks):

    total = len(checks)

    passed = sum(
        check["Result"] == "Pass"
        for check in checks
    )

    failed = sum(
        check["Result"] == "Fail"
        for check in checks
    )

    warnings = sum(
        check["Result"] == "Warning"
        for check in checks
    )

    not_assessed = sum(
        check["Result"] == "Not Assessed"
        for check in checks
    )

    evaluated = total - not_assessed

    # Preserve the existing compliance score formula.
    score = (
        round(100 * passed / evaluated, 1)
        if evaluated
        else None
    )

    coverage = (
        round(100 * evaluated / total, 2)
        if total
        else None
    )

    if evaluated == 0:

        assessment_status = "Not Assessed"

    elif not_assessed > 0:

        assessment_status = "Partial"

    else:

        assessment_status = "Completed"

    return {
        "Total": total,
        "Pass": passed,
        "Fail": failed,
        "Warning": warnings,
        "NotAssessed": not_assessed,
        "Evaluated": evaluated,
        "ComplianceScore": score,
        "EvidenceCoverage": coverage,
        "AssessmentStatus": assessment_status,
        "Findings": failed + warnings,
        "ScoreMethod": (
            "Pass / (Pass + Fail + Warning) * 100; "
            "Not Assessed excluded. "
            "All evaluated controls weighted equally."
        ),
        "CoverageMethod": (
            "Evaluated controls / Total controls * 100."
        ),
    }


# ==================================================
# SEVERITY CLASSIFICATION
# ==================================================

def create_severity_summary(checks):

    summary = {}

    for severity in (
        "Critical",
        "High",
        "Medium",
        "Low",
    ):

        matching = [
            check
            for check in checks
            if check["Severity"] == severity
        ]

        summary[severity] = {
            "Total": len(matching),
            "Pass": sum(
                c["Result"] == "Pass"
                for c in matching
            ),
            "Fail": sum(
                c["Result"] == "Fail"
                for c in matching
            ),
            "Warning": sum(
                c["Result"] == "Warning"
                for c in matching
            ),
            "NotAssessed": sum(
                c["Result"] == "Not Assessed"
                for c in matching
            ),
            "Findings": sum(
                c["Result"] in ("Fail", "Warning")
                for c in matching
            ),
        }

    return summary


# ==================================================
# CATEGORY SUMMARY
# ==================================================

def create_category_summary(checks):

    categories = {}

    for check in checks:

        category = check["Category"]

        if category not in categories:

            categories[category] = {
                "Total": 0,
                "Pass": 0,
                "Fail": 0,
                "Warning": 0,
                "NotAssessed": 0,
            }

        item = categories[category]

        item["Total"] += 1

        status = check["Result"]

        if status == "Not Assessed":
            status = "NotAssessed"

        item[status] += 1

    for item in categories.values():

        evaluated = (
            item["Total"]
            - item["NotAssessed"]
        )

        item["Evaluated"] = evaluated

        item["ComplianceScore"] = (
            round(
                100 * item["Pass"] / evaluated,
                1,
            )
            if evaluated
            else None
        )

        item["EvidenceCoverage"] = round(
            100 * evaluated / item["Total"],
            2,
        )

    return categories


# ==================================================
# PRIORITIZED RECOMMENDATIONS
# ==================================================

def create_recommendations(checks):

    findings = [
        check.copy()
        for check in checks
        if check["Result"] in (
            "Fail",
            "Warning",
        )
    ]

    result_order = {
        "Fail": 0,
        "Warning": 1,
    }

    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(
                item["Severity"],
                4,
            ),
            result_order.get(
                item["Result"],
                2,
            ),
        )
    )

    evidence_gaps = [
        check.copy()
        for check in checks
        if check["Result"] == "Not Assessed"
    ]

    evidence_gaps.sort(
        key=lambda item: SEVERITY_ORDER.get(
            item["Severity"],
            4,
        )
    )

    return findings, evidence_gaps


# ==================================================
# OVERALL REVIEW STATUS
# ==================================================

def create_review_status(checks):

    # This is a baseline review status, not a
    # quantitative enterprise risk rating.

    critical_failures = any(
        check["Result"] == "Fail"
        and check["Severity"] == "Critical"
        for check in checks
    )

    high_failures = any(
        check["Result"] == "Fail"
        and check["Severity"] == "High"
        for check in checks
    )

    any_failures = any(
        check["Result"] == "Fail"
        for check in checks
    )

    any_warnings = any(
        check["Result"] == "Warning"
        for check in checks
    )

    any_unknown = any(
        check["Result"] == "Not Assessed"
        for check in checks
    )

    if critical_failures:
        return "Critical Findings"

    if high_failures:
        return "High Severity Findings"

    if any_failures:
        return "Failed Controls"

    if any_warnings and any_unknown:
        return "Review Required - Incomplete Evidence"

    if any_warnings:
        return "Review Required"

    if any_unknown:
        return "Incomplete Evidence"

    return "Baseline Passed"


# ==================================================
# SAVE COMPLIANCE REPORT
# ==================================================

def save_report(report):

    COMPLIANCE_REPORTS.mkdir(
        parents=True,
        exist_ok=True,
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d-%H%M%S-%f"
    )

    computer = report["ComputerName"]

    output = COMPLIANCE_REPORTS / (
        f"{computer}-Compliance-{timestamp}.json"
    )

    temporary = output.with_suffix(".tmp")

    try:

        with temporary.open(
            "w",
            encoding="utf-8",
        ) as file:

            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False,
                allow_nan=False,
            )

        temporary.replace(output)

    finally:

        if temporary.exists():
            temporary.unlink()

    return output


# ==================================================
# DISPLAY COMPLIANCE RESULTS
# ==================================================

def display_results(report, output):

    summary = report["Summary"]

    print("=" * 65)
    print(" NANOBRICKS ENDPOINT360")
    print(f" Security Compliance Engine v{VERSION}")
    print("=" * 65)

    print(f"Computer: {report['ComputerName']}")

    print("Assessment Mode: READ ONLY")

    print(f"Baseline: {BASELINE}")

    print("\nCONTROL RESULTS")
    print("-" * 65)

    for check in report["Checks"]:

        print(
            f"{check['Control']}: "
            f"{check['Result']} "
            f"[{check['Severity']}]"
        )

    print("\nCOMPLIANCE SUMMARY")
    print("-" * 65)

    print(f"Total: {summary['Total']}")
    print(f"Pass: {summary['Pass']}")
    print(f"Fail: {summary['Fail']}")
    print(f"Warning: {summary['Warning']}")
    print(f"NotAssessed: {summary['NotAssessed']}")
    print(f"Evaluated: {summary['Evaluated']}")
    print(f"Findings: {summary['Findings']}")

    score = summary["ComplianceScore"]

    if score is None:

        print("ComplianceScore: Not Available")

    else:

        print(f"ComplianceScore: {score}%")

    print(
        f"EvidenceCoverage: "
        f"{summary['EvidenceCoverage']}%"
    )

    print(
        f"AssessmentStatus: "
        f"{summary['AssessmentStatus']}"
    )

    print(
        f"ReviewStatus: "
        f"{summary['ReviewStatus']}"
    )

    print("\nFINDINGS BY SEVERITY")
    print("-" * 65)

    for severity, values in report[
        "SeveritySummary"
    ].items():

        print(
            f"{severity}: "
            f"{values['Findings']} findings, "
            f"{values['NotAssessed']} not assessed"
        )

    print("\nPRIORITIZED RECOMMENDATIONS")
    print("-" * 65)

    if not report["Recommendations"]:

        print("No failed or warning controls identified.")

    for check in report["Recommendations"]:

        print(
            f"\n[{check['Priority']}] "
            f"{check['Control']}"
        )

        print(
            f"Recommendation: "
            f"{check['Recommendation']}"
        )

    print("\nEVIDENCE GAPS")
    print("-" * 65)

    if not report["EvidenceGaps"]:

        print("No missing control evidence.")

    for check in report["EvidenceGaps"]:

        print(
            f"{check['Control']}: "
            f"{check['Evidence']}"
        )

    print("\n" + "-" * 65)

    print(f"Report: {output}")

    print("Compliance evaluation completed.")

    print("No Windows settings were modified.")


# ==================================================
# MAIN COMPLIANCE ENGINE
# ==================================================

def main():

    try:

        source_path, source = load_unified_report()

        checks = evaluate_controls(source)

        summary = create_summary(checks)

        summary["ReviewStatus"] = create_review_status(
            checks
        )

        severity_summary = create_severity_summary(
            checks
        )

        category_summary = create_category_summary(
            checks
        )

        recommendations, evidence_gaps = (
            create_recommendations(checks)
        )

        report = {
            "Product": PRODUCT,
            "Module": "Security Compliance",
            "Version": VERSION,
            "ComputerName": source["ComputerName"],
            "AssessmentTimeUTC": datetime.now(
                timezone.utc
            ).isoformat(),
            "AssessmentMode": "Read Only",
            "Baseline": BASELINE,
            "AssessmentId": source.get("AssessmentId"),
            "SourceReport": str(source_path),
            "Summary": summary,
            "Checks": checks,
            "SeveritySummary": severity_summary,
            "CategorySummary": category_summary,
            "Recommendations": recommendations,
            "EvidenceGaps": evidence_gaps,
            "BaselineConfiguration": {
                "SignatureMaxAgeDays":
                    SIGNATURE_MAX_AGE_DAYS,
                "MinimumPasswordLength":
                    MINIMUM_PASSWORD_LENGTH,
                "MinimumFreeDiskPercentage":
                    MINIMUM_FREE_DISK_PERCENTAGE,
            },
            "Disclaimer": (
                "Configurable baseline assessment only. "
                "Not a regulatory compliance certification. "
                "Control severity does not establish "
                "actual exploitability. Missing evidence "
                "must not be interpreted as a passed control. "
                "Some findings require contextual validation."
            ),
        }

        output = save_report(report)

        display_results(report, output)

        return 0

    except Exception as error:

        print("\nCOMPLIANCE ENGINE ERROR")

        print(
            f"{type(error).__name__}: {error}"
        )

        return 1


# ==================================================
# START APPLICATION
# ==================================================

if __name__ == "__main__":

    raise SystemExit(main())
