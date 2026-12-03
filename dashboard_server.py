
"""
Nanobricks Endpoint360
Local Dashboard Server v0.3.1

Serves a read-only dashboard and a validated
assessment and compliance report pair.

Uses Python standard library only.
"""

import json

from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer,
)

from pathlib import Path
from urllib.parse import urlsplit


VERSION = "0.3.1"

PRODUCT_NAME = "Nanobricks Endpoint360"

ROOT = Path(__file__).resolve().parent

DASHBOARD = ROOT / "dashboard"

REPORTS = ROOT / "reports"

COMPLIANCE_REPORTS = ROOT / "compliance" / "reports"

HOST = "127.0.0.1"

PORT = 8765


# Explicitly approved dashboard resources.

STATIC_FILES = {
    "/": (
        "index.html",
        "text/html; charset=utf-8",
    ),
    "/index.html": (
        "index.html",
        "text/html; charset=utf-8",
    ),
    "/style.css": (
        "style.css",
        "text/css; charset=utf-8",
    ),
    "/app.js": (
        "app.js",
        "application/javascript; charset=utf-8",
    ),
    "/compliance.js": (
        "compliance.js",
        "application/javascript; charset=utf-8",
    ),
    "/assets/nano-log.png": (
        "assets/nano-log.png",
        "image/png",
    ),
    "/favicon.ico": (
        "assets/nano-log.png",
        "image/png",
    ),
}


ALLOWED_HOSTS = {
    f"{HOST}:{PORT}",
    f"localhost:{PORT}",
}


def find_latest_report(directory, pattern):
    """Return the newest matching report."""

    reports = [
        path
        for path in directory.glob(pattern)
        if path.is_file()
    ]

    if not reports:
        raise FileNotFoundError(
            f"No matching reports in {directory.name}"
        )

    return max(
        reports,
        key=lambda path: (
            path.stat().st_mtime_ns,
            path.name,
        ),
    )


def load_report(path):
    """Load and validate a JSON report."""

    with path.open(
        "r",
        encoding="utf-8-sig",
    ) as file:

        report = json.load(file)

    if not isinstance(report, dict):
        raise ValueError(
            "Report must be a JSON object."
        )

    if report.get("Product") != PRODUCT_NAME:
        raise ValueError(
            "Unexpected report product."
        )

    computer = report.get("ComputerName")

    if not isinstance(computer, str) or not computer.strip():
        raise ValueError(
            "Report computer identity is missing."
        )

    return report


def load_report_pair():
    """Load a consistent assessment and compliance pair."""

    assessment_path = find_latest_report(
        REPORTS,
        "*-Endpoint360-*.json",
    )

    compliance_path = find_latest_report(
        COMPLIANCE_REPORTS,
        "*-Compliance-*.json",
    )

    assessment = load_report(
        assessment_path
    )

    compliance = load_report(
        compliance_path
    )

    if not isinstance(
        assessment.get("Summary"), dict
    ):
        raise ValueError(
            "Assessment summary is missing."
        )

    if not isinstance(
        assessment.get("Modules"), dict
    ) or not assessment["Modules"]:
        raise ValueError(
            "Assessment module results are missing."
        )

    if compliance.get("Module") != "Security Compliance":
        raise ValueError(
            "Unexpected compliance report module."
        )

    if not isinstance(
        compliance.get("Summary"), dict
    ):
        raise ValueError(
            "Compliance summary is missing."
        )

    if not isinstance(
        compliance.get("Checks"), list
    ) or not compliance["Checks"]:
        raise ValueError(
            "Compliance checks are missing."
        )

    if (
        assessment["ComputerName"].casefold()
        != compliance["ComputerName"].casefold()
    ):
        raise ValueError(
            "Report computer identities do not match."
        )

    # Validate that both reports belong to the same assessment.

    from launch_endpoint360 import validate_assessment_id

    try:
        assessment_id = validate_assessment_id(assessment)
        compliance_id = validate_assessment_id(compliance)

    except RuntimeError as error:
        raise ValueError(str(error)) from error

    if assessment_id != compliance_id:
        raise ValueError(
            "Assessment and compliance IDs do not match."
        )

    print(
        f"Verified Assessment ID: {assessment_id}",
        flush=True,
    )

    source = compliance.get("SourceReport")

    if not isinstance(source, str) or not source:
        raise ValueError(
            "Compliance report source is missing."
        )

    source_path = Path(source).resolve()

    if source_path != assessment_path.resolve():
        raise ValueError(
            "Compliance report belongs to a different "
            "assessment. Run Endpoint360 again."
        )

    return {
        "/api/latest-report": assessment,
        "/api/latest-compliance": compliance,
    }


class DashboardServer(ThreadingHTTPServer):
    """Local dashboard with session-specific reports."""

    daemon_threads = True

    def __init__(self, address, handler, reports):

        self.reports = reports

        super().__init__(address, handler)


class DashboardHandler(BaseHTTPRequestHandler):
    """Serve approved dashboard resources and reports."""

    server_version = "Endpoint360"
    sys_version = ""

    def setup(self):

        super().setup()

        self.connection.settimeout(15)

    def end_headers(self):

        headers = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "object-src 'none'; "
                "frame-ancestors 'none'; "
                "base-uri 'none'; "
                "form-action 'none'"
            ),
        }

        for name, value in headers.items():

            self.send_header(name, value)

        super().end_headers()

    def valid_request(self):
        """Reject unexpected hosts and cross-site requests."""

        host = self.headers.get("Host", "")

        if host not in ALLOWED_HOSTS:

            self.send_json(
                {"error": "Invalid host"},
                403,
            )

            return False

        fetch_site = self.headers.get(
            "Sec-Fetch-Site"
        )

        if fetch_site in (
            "cross-site",
            "same-site",
        ):

            self.send_json(
                {"error": "Cross-origin request denied"},
                403,
            )

            return False

        origin = self.headers.get("Origin")

        if origin and origin != f"http://{host}":

            self.send_json(
                {"error": "Invalid request origin"},
                403,
            )

            return False

        return True

    def do_GET(self):

        if not self.valid_request():
            return

        try:

            path = urlsplit(self.path).path

        except ValueError:

            self.send_json(
                {"error": "Invalid request path"},
                400,
            )

            return

        # Return the validated session report.

        if path in self.server.reports:

            self.send_json(
                self.server.reports[path]
            )

            return

        # Serve only explicitly approved assets.

        if path in STATIC_FILES:

            self.serve_static_file(path)

            return

        self.send_json(
            {"error": "Resource not found"},
            404,
        )

    def do_POST(self):

        self.send_json(
            {"error": "Read-only server"},
            405,
        )

    def do_PUT(self):

        self.do_POST()

    def do_DELETE(self):

        self.do_POST()

    def do_PATCH(self):

        self.do_POST()

    def serve_static_file(self, path):

        filename, content_type = STATIC_FILES[path]

        try:

            requested_file = (
                DASHBOARD / filename
            ).resolve()

            if not requested_file.is_relative_to(
                DASHBOARD.resolve()
            ):

                self.send_json(
                    {"error": "Access denied"},
                    403,
                )

                return

            content = requested_file.read_bytes()

        except FileNotFoundError:

            self.send_json(
                {"error": "Dashboard file not found"},
                404,
            )

            return

        except OSError:

            self.send_json(
                {"error": "Unable to read dashboard file"},
                500,
            )

            return

        self.send_content(
            content,
            content_type,
        )

    def send_content(
        self,
        content,
        content_type,
        status=200,
    ):

        self.send_response(status)

        self.send_header(
            "Content-Type",
            content_type,
        )

        self.send_header(
            "Content-Length",
            str(len(content)),
        )

        if status == 405:

            self.send_header("Allow", "GET")

        self.end_headers()

        try:

            self.wfile.write(content)

        except (
            BrokenPipeError,
            ConnectionResetError,
            ConnectionAbortedError,
            TimeoutError,
        ):

            # Client disconnected before response completed.
            pass

    def send_json(self, data, status=200):

        content = json.dumps(
            data,
            ensure_ascii=False,
        ).encode("utf-8")

        self.send_content(
            content,
            "application/json; charset=utf-8",
            status,
        )


def main():
    """Validate reports and start the local dashboard."""

    try:

        reports = load_report_pair()

        server = DashboardServer(
            (HOST, PORT),
            DashboardHandler,
            reports,
        )

    except (OSError, ValueError) as error:

        print(
            f"Dashboard startup failed: {error}",
            flush=True,
        )

        return 1

    print("=" * 55)
    print(" NANOBRICKS ENDPOINT360")
    print(f" Local Dashboard Server v{VERSION}")
    print("=" * 55)

    print(f"\nDashboard: http://{HOST}:{PORT}")

    print(
        f"Assessment API: "
        f"http://{HOST}:{PORT}/api/latest-report"
    )

    print(
        f"Compliance API: "
        f"http://{HOST}:{PORT}/api/latest-compliance"
    )

    print("\nReport validation: Completed")
    print("Report mode: Current session snapshot")
    print("Mode: READ ONLY")
    print("Press Ctrl+C to stop.\n", flush=True)

    try:

        server.serve_forever()

    except KeyboardInterrupt:

        print("\nDashboard server stopped.")

    finally:

        server.server_close()

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
