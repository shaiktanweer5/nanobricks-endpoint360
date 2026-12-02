# Nanobricks Endpoint360 Free v0.7.0

Endpoint Security, Compliance and Device Visibility.

A read-only Windows endpoint assessment application
with a local enterprise dashboard.

## Features

- System Inventory
- Windows Security
- Software Inventory
- Windows Updates
- Device Health
- Network Security
- Identity and Advanced Security
- Security Compliance
- Prioritized Recommendations
- Combined and Compliance JSON Exports

## Technology

- Python
- HTML
- CSS
- Vanilla JavaScript
- PyInstaller

No external frontend libraries or CDNs required.

## Run from source

Activate the project's Python virtual environment.

Run:

    python launch_endpoint360.py

Dashboard:

    http://127.0.0.1:8765/

For previously generated reports:

    python dashboard_server.py

## Application logs

Logs are stored in:

    %LOCALAPPDATA%/Nanobricks/Endpoint360/logs/

Operational logs use bounded file rotation.

## Windows EXE build

    python -m PyInstaller --clean --noconfirm Endpoint360Runtime.spec

Test the executable on a supported Windows machine
before distribution.

## Security and privacy

Endpoint360 performs read-only assessments.

It does not automatically modify security settings,
install updates or apply remediation.

Reports contain potentially sensitive device,
account and network evidence.

Do not commit generated reports to GitHub.

Device Health information is a saved assessment
snapshot, not continuous monitoring.

Listening sockets do not establish external exposure.

Windows-reported disk health is not a complete SMART
diagnostic. Battery charge is not battery wear.

Compliance results evaluate the Nanobricks baseline.
They are not regulatory certification.

## Release validation

Before customer distribution, verify:

- All ten dashboard workspaces
- Both JSON exports
- Search and filters
- Standard user execution
- Authorized administrator execution
- Partial assessment handling
- Module timeouts
- Port collision handling
- EXE report preservation
- Dashboard shutdown

## Developed by

Nanobricks Technology Services

https://www.nanobricks.in/
