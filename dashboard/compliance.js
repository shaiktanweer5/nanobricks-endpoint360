
"use strict";

/*
 * Nanobricks Endpoint360
 * Security Compliance Dashboard v0.2.0
 *
 * Features:
 * - Compliance score
 * - Evidence coverage
 * - Severity classification
 * - Category compliance
 * - Prioritized recommendations
 * - Evidence gaps
 * - Customer-friendly error messages
 *
 * Read-only dashboard visualization.
 */

document.addEventListener("DOMContentLoaded", async () => {

    const API = "/api/latest-compliance";

    const STATUS_TYPES = {
        "Pass": "collected",
        "Fail": "failed",
        "Warning": "attention",
        "Not Assessed": "restricted"
    };

    const SEVERITIES = [
        "Critical",
        "High",
        "Medium",
        "Low"
    ];


    // ==========================================
    // DOM HELPERS
    // ==========================================

    const element = (id) => document.getElementById(id);


    function setText(id, value) {

        const target = element(id);

        if (target) {
            target.textContent = String(
                value ?? "Not available"
            );
        }
    }


    function isObject(value) {

        return (
            value !== null &&
            typeof value === "object" &&
            !Array.isArray(value)
        );
    }


    function formatPercentage(value, decimals = 1) {

        if (
            typeof value !== "number" ||
            !Number.isFinite(value) ||
            value < 0 ||
            value > 100
        ) {
            return "Not available";
        }

        return value.toFixed(decimals) + "%";
    }


    function formatCount(value) {

        if (
            Number.isInteger(value) &&
            value >= 0
        ) {
            return value;
        }

        return "Not available";
    }


    function setProgress(id, value) {

        const target = element(id);

        if (!target) return;

        const percentage = (
            typeof value === "number" &&
            Number.isFinite(value)
        )
            ? Math.max(0, Math.min(100, value))
            : 0;

        target.style.width = percentage + "%";

        target.setAttribute(
            "aria-valuenow",
            String(percentage)
        );
    }


    // ==========================================
    // STATUS BADGES
    // ==========================================

    function createBadge(message, type) {

        const badge = document.createElement("span");

        badge.className = "status " + type;

        badge.textContent = message;

        return badge;
    }


    function setStatus(message, type) {

        const badge = element("compliance-status");

        if (!badge) return;

        badge.textContent = message;

        badge.className = "status " + type;
    }


    function createStatusBadge(status) {

        return createBadge(
            status,
            STATUS_TYPES[status] || "unknown"
        );
    }


    // ==========================================
    // TABLE HELPERS
    // ==========================================

    function addCell(row, value) {

        const cell = document.createElement("td");

        cell.textContent = String(
            value ?? "Not available"
        );

        row.appendChild(cell);

        return cell;
    }


    function showTableMessage(id, message, columns) {

        const body = element(id);

        if (!body) return;

        body.replaceChildren();

        const row = document.createElement("tr");

        const cell = document.createElement("td");

        cell.colSpan = columns;

        cell.textContent = message;

        row.appendChild(cell);

        body.appendChild(row);
    }


    // ==========================================
    // CUSTOMER-FRIENDLY EVIDENCE
    // ==========================================

    function friendlyEvidence(check) {

        const evidence = String(
            check.Evidence ?? "Evidence unavailable."
        );

        if (check.Result !== "Not Assessed") {
            return evidence;
        }

        const text = evidence.toLowerCase();

        const permissionErrors = [
            "access denied",
            "access was denied",
            "permissiondenied",
            "unauthorizedaccessexception",
            "administrator privileges",
            "proper privileges",
            "0x80041003"
        ];

        const requiresAdministrator =
            permissionErrors.some(
                (message) => text.includes(message)
            );

        if (requiresAdministrator) {

            return (
                "Required permissions are unavailable. " +
                "Run an authorized administrator assessment " +
                "to verify this control."
            );
        }

        return evidence;
    }


    // ==========================================
    // REPORT VALIDATION
    // ==========================================

    function validateReport(report) {

        if (!isObject(report)) {

            throw new Error(
                "Invalid compliance report."
            );
        }

        if (
            report.Product !== "Nanobricks Endpoint360" ||
            report.Module !== "Security Compliance"
        ) {

            throw new Error(
                "Unexpected compliance report identity."
            );
        }

        if (!isObject(report.Summary)) {

            throw new Error(
                "Compliance summary is unavailable."
            );
        }

        if (
            !Array.isArray(report.Checks) ||
            report.Checks.length === 0
        ) {

            throw new Error(
                "Compliance controls are unavailable."
            );
        }

        for (const check of report.Checks) {

            if (
                !isObject(check) ||
                typeof check.Control !== "string" ||
                !Object.hasOwn(
                    STATUS_TYPES,
                    check.Result
                )
            ) {

                throw new Error(
                    "Invalid compliance control result."
                );
            }
        }

        const summary = report.Summary;

        const counters = [
            summary.Total,
            summary.Pass,
            summary.Fail,
            summary.Warning,
            summary.NotAssessed,
            summary.Evaluated
        ];

        if (
            counters.some(
                (value) =>
                    !Number.isInteger(value) ||
                    value < 0
            )
        ) {

            throw new Error(
                "Invalid compliance summary counters."
            );
        }

        const counts = {
            Pass: 0,
            Fail: 0,
            Warning: 0,
            "Not Assessed": 0
        };

        for (const check of report.Checks) {

            counts[check.Result] += 1;
        }

        if (
            summary.Total !== report.Checks.length ||
            summary.Pass !== counts.Pass ||
            summary.Fail !== counts.Fail ||
            summary.Warning !== counts.Warning ||
            summary.NotAssessed !== counts["Not Assessed"] ||
            summary.Evaluated !==
                summary.Total - summary.NotAssessed
        ) {

            throw new Error(
                "Compliance summary does not match " +
                "individual control results."
            );
        }
    }


    // ==========================================
    // EVIDENCE COVERAGE
    // ==========================================

    function calculateCoverage(summary) {

        if (
            typeof summary.EvidenceCoverage === "number" &&
            Number.isFinite(summary.EvidenceCoverage) &&
            summary.EvidenceCoverage >= 0 &&
            summary.EvidenceCoverage <= 100
        ) {

            return summary.EvidenceCoverage;
        }

        // Compatibility with older compliance reports.

        if (
            Number.isInteger(summary.Total) &&
            summary.Total > 0 &&
            Number.isInteger(summary.Evaluated) &&
            summary.Evaluated >= 0 &&
            summary.Evaluated <= summary.Total
        ) {

            return (
                summary.Evaluated /
                summary.Total
            ) * 100;
        }

        return null;
    }


    // ==========================================
    // COMPLIANCE SUMMARY
    // ==========================================

    function renderSummary(report) {

        const summary = report.Summary;

        const score = summary.ComplianceScore;

        const coverage = calculateCoverage(summary);

        const findings =
            summary.Fail + summary.Warning;

        setText(
            "compliance-score",
            formatPercentage(score)
        );

        setText(
            "compliance-evaluated",
            formatCount(summary.Evaluated)
        );

        setText(
            "compliance-pass",
            formatCount(summary.Pass)
        );

        setText(
            "compliance-fail",
            formatCount(summary.Fail)
        );

        setText(
            "compliance-warning",
            formatCount(summary.Warning)
        );

        setText(
            "compliance-not-assessed",
            formatCount(summary.NotAssessed)
        );

        // New dashboard fields.
        // These are optional until HTML is updated.

        setText(
            "compliance-total",
            formatCount(summary.Total)
        );

        setText(
            "compliance-evidence-coverage",
            formatPercentage(coverage, 2)
        );

        setText(
            "compliance-findings",
            formatCount(findings)
        );

        setText(
            "compliance-review-status",
            summary.ReviewStatus ?? "Review assessment results"
        );

        const assessmentStatus =
            summary.AssessmentStatus ??
            (
                summary.Evaluated === 0
                    ? "Not Assessed"
                    : summary.NotAssessed > 0
                        ? "Partial"
                        : "Completed"
            );

        setText(
            "compliance-assessment-status",
            assessmentStatus
        );

        setText(
            "compliance-engine-version",
            report.Version ?? "Unknown"
        );

        setText(
            "compliance-baseline",
            report.Baseline
        );

        setText(
            "compliance-score-method",
            summary.ScoreMethod
        );

        setText(
            "compliance-coverage-method",
            summary.CoverageMethod ??
                "Evaluated controls / Total controls * 100."
        );

        setProgress(
            "compliance-score-progress",
            score
        );

        setProgress(
            "compliance-coverage-progress",
            coverage
        );
    }


    // ==========================================
    // MAIN COMPLIANCE TABLE
    // ==========================================

    function renderControls(checks) {

        const body = element(
            "compliance-table-body"
        );

        if (!body) return;

        body.replaceChildren();

        for (const check of checks) {

            const row = document.createElement("tr");

            addCell(row, check.Control);

            const statusCell =
                document.createElement("td");

            statusCell.appendChild(
                createStatusBadge(check.Result)
            );

            row.appendChild(statusCell);

            const severity = SEVERITIES.includes(
                check.Severity
            )
                ? check.Severity
                : "Unknown";

            addCell(row, severity);

            const evidenceCell = addCell(
                row,
                friendlyEvidence(check)
            );

            // Retain the original technical evidence
            // in the local dashboard for troubleshooting.

            evidenceCell.title = String(
                check.Evidence ?? ""
            );

            addCell(
                row,
                check.Recommendation
            );

            body.appendChild(row);
        }
    }


    // ==========================================
    // SEVERITY SUMMARY
    // ==========================================

    function renderSeveritySummary(report) {

        const body = element(
            "compliance-severity-body"
        );

        if (!body) return;

        body.replaceChildren();

        for (const severity of SEVERITIES) {

            const checks = report.Checks.filter(
                (check) => check.Severity === severity
            );

            const failed = checks.filter(
                (check) => check.Result === "Fail"
            ).length;

            const warnings = checks.filter(
                (check) => check.Result === "Warning"
            ).length;

            const notAssessed = checks.filter(
                (check) => check.Result === "Not Assessed"
            ).length;

            const row = document.createElement("tr");

            addCell(row, severity);
            addCell(row, failed);
            addCell(row, warnings);
            addCell(row, notAssessed);
            addCell(row, failed + warnings);

            body.appendChild(row);
        }
    }


    // ==========================================
    // CATEGORY COMPLIANCE
    // ==========================================

    function renderCategories(report) {

        const body = element(
            "compliance-category-body"
        );

        if (!body) return;

        const categories = report.CategorySummary;

        if (
            !isObject(categories) ||
            Object.keys(categories).length === 0
        ) {

            showTableMessage(
                "compliance-category-body",
                "Category information is unavailable.",
                5
            );

            return;
        }

        body.replaceChildren();

        for (
            const [category, summary]
            of Object.entries(categories)
        ) {

            if (!isObject(summary)) continue;

            const row = document.createElement("tr");

            addCell(row, category);

            addCell(
                row,
                formatCount(summary.Total)
            );

            addCell(
                row,
                formatCount(summary.Pass)
            );

            addCell(
                row,
                formatPercentage(
                    summary.ComplianceScore
                )
            );

            addCell(
                row,
                formatPercentage(
                    summary.EvidenceCoverage,
                    2
                )
            );

            body.appendChild(row);
        }
    }


    // ==========================================
    // PRIORITIZED RECOMMENDATIONS
    // ==========================================

    function renderRecommendations(report) {

        const body = element(
            "compliance-recommendations-body"
        );

        if (!body) return;

        const findings = Array.isArray(
            report.Recommendations
        )
            ? report.Recommendations
            : report.Checks.filter(
                (check) =>
                    check.Result === "Fail" ||
                    check.Result === "Warning"
            );

        body.replaceChildren();

        if (findings.length === 0) {

            showTableMessage(
                "compliance-recommendations-body",
                "No failed or warning controls identified.",
                5
            );

            return;
        }

        for (const check of findings) {

            if (!isObject(check)) continue;

            const row = document.createElement("tr");

            addCell(
                row,
                check.Priority ?? "Review"
            );

            addCell(row, check.Control);

            const statusCell =
                document.createElement("td");

            statusCell.appendChild(
                createStatusBadge(check.Result)
            );

            row.appendChild(statusCell);

            addCell(row, check.Severity);

            addCell(
                row,
                check.Recommendation
            );

            body.appendChild(row);
        }
    }


    // ==========================================
    // EVIDENCE GAPS
    // ==========================================

    function renderEvidenceGaps(report) {

        const body = element(
            "compliance-evidence-gaps-body"
        );

        if (!body) return;

        const gaps = report.Checks.filter(
            (check) => check.Result === "Not Assessed"
        );

        body.replaceChildren();

        if (gaps.length === 0) {

            showTableMessage(
                "compliance-evidence-gaps-body",
                "No missing control evidence.",
                4
            );

            return;
        }

        for (const check of gaps) {

            const row = document.createElement("tr");

            addCell(row, check.Control);

            addCell(row, check.Severity);

            const evidenceCell = addCell(
                row,
                friendlyEvidence(check)
            );

            evidenceCell.title = String(
                check.Evidence ?? ""
            );

            addCell(
                row,
                check.Recommendation
            );

            body.appendChild(row);
        }
    }


    // ==========================================
    // OVERALL COMPLIANCE STATUS
    // ==========================================

    function renderOverallStatus(summary) {

        if (summary.Evaluated === 0) {

            setStatus(
                "No Controls Assessed",
                "restricted"
            );

            return;
        }

        if (summary.Fail > 0) {

            setStatus(
                "Failed Controls Identified",
                "failed"
            );

            return;
        }

        if (
            summary.Warning > 0 &&
            summary.NotAssessed > 0
        ) {

            setStatus(
                "Review Required - Incomplete Evidence",
                "attention"
            );

            return;
        }

        if (summary.NotAssessed > 0) {

            setStatus(
                "Partial Compliance Assessment",
                "restricted"
            );

            return;
        }

        if (summary.Warning > 0) {

            setStatus(
                "Review Required",
                "attention"
            );

            return;
        }

        setStatus(
            "Baseline Passed",
            "collected"
        );
    }


    // ==========================================
    // CLEAR UNAVAILABLE DATA
    // ==========================================

    function renderUnavailable() {

        const fields = [
            "compliance-score",
            "compliance-evaluated",
            "compliance-pass",
            "compliance-fail",
            "compliance-warning",
            "compliance-not-assessed",
            "compliance-total",
            "compliance-evidence-coverage",
            "compliance-findings",
            "compliance-review-status",
            "compliance-assessment-status",
            "compliance-engine-version",
            "compliance-baseline",
            "compliance-score-method",
            "compliance-coverage-method"
        ];

        for (const id of fields) {

            setText(id, "Not available");
        }

        setProgress(
            "compliance-score-progress",
            0
        );

        setProgress(
            "compliance-coverage-progress",
            0
        );

        setStatus(
            "Assessment Unavailable",
            "attention"
        );

        showTableMessage(
            "compliance-table-body",
            "Could not load a valid compliance report. " +
            "Verify the dashboard server and assessment.",
            5
        );

        showTableMessage(
            "compliance-severity-body",
            "Severity information unavailable.",
            5
        );

        showTableMessage(
            "compliance-category-body",
            "Category information unavailable.",
            5
        );

        showTableMessage(
            "compliance-recommendations-body",
            "Recommendations unavailable.",
            5
        );

        showTableMessage(
            "compliance-evidence-gaps-body",
            "Evidence information unavailable.",
            4
        );
    }


    // ==========================================
    // RENDER COMPLETE COMPLIANCE REPORT
    // ==========================================

    function render(report) {

        validateReport(report);

        renderSummary(report);

        renderControls(report.Checks);

        renderSeveritySummary(report);

        renderCategories(report);

        renderRecommendations(report);

        renderEvidenceGaps(report);

        renderOverallStatus(report.Summary);

        console.info(
            "Endpoint360 compliance report loaded.",
            {
                version: report.Version,
                controls: report.Summary.Total,
                evaluated: report.Summary.Evaluated,
                findings:
                    report.Summary.Fail +
                    report.Summary.Warning
            }
        );
    }


    // ==========================================
    // LOAD COMPLIANCE API
    // ==========================================

    async function loadCompliance() {

        setStatus(
            "Loading Assessment",
            "unknown"
        );

        try {

            const response = await fetch(API, {
                cache: "no-store"
            });

            if (!response.ok) {

                throw new Error(
                    "Compliance API returned HTTP " +
                    response.status
                );
            }

            const report = await response.json();

            render(report);

        } catch (error) {

            console.error(
                "Endpoint360 compliance loading failed:",
                error
            );

            renderUnavailable();
        }
    }


    // ==========================================
    // INITIALIZE DASHBOARD
    // ==========================================

    await loadCompliance();

});
