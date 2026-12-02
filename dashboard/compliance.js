
/*
 * Nanobricks Endpoint360
 * Compliance Dashboard v0.4.0
 *
 * Enterprise Analytics Edition
 *
 * Features:
 * - Compliance score and evidence coverage
 * - Compliance distribution donut chart
 * - Severity-wise bar chart
 * - Security category overview
 * - Prioritized recommendations
 * - Detailed compliance controls
 * - Evidence gaps
 * - Customer-friendly collection messages
 *
 * Read-only visualization.
 * No external JavaScript libraries required.
 */

"use strict";

document.addEventListener("DOMContentLoaded", async () => {

    // ==========================================
    // 1. CONFIGURATION
    // ==========================================

    const API = "/api/latest-compliance";

    const COLORS = {
        success: "#35a776",
        danger: "#dc5262",
        warning: "#e9a545",
        high: "#e77f47",
        blue: "#438dcc",
        purple: "#8062d5",
        restricted: "#9679d9",
        neutral: "#a2adb8",
        border: "#e3e7ef",
        text: "#20303d",
        muted: "#697789"
    };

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

    const SEVERITY_COLORS = {
        Critical: COLORS.danger,
        High: COLORS.high,
        Medium: COLORS.warning,
        Low: COLORS.blue
    };

    const PRIORITY_ORDER = {
        "Immediate": 0,
        "High": 1,
        "Medium": 2,
        "Low": 3,
        "Review": 4
    };


    // ==========================================
    // 2. GENERAL HELPERS
    // ==========================================

    const $ = (id) => document.getElementById(id);

    function isObject(value) {
        return value !== null &&
            typeof value === "object" &&
            !Array.isArray(value);
    }

    function makeElement(tag, className, content) {
        const element = document.createElement(tag);

        if (className) {
            element.className = className;
        }

        if (content !== undefined) {
            element.textContent = String(content);
        }

        return element;
    }

    function setText(id, value) {
        const target = $(id);

        if (target) {
            target.textContent = String(
                value ?? "Not available"
            );
        }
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
        return Number.isInteger(value) && value >= 0
            ? value
            : "Not available";
    }

    function setProgress(id, value) {
        const target = $(id);

        if (!target) return;

        const valid =
            typeof value === "number" &&
            Number.isFinite(value) &&
            value >= 0 &&
            value <= 100;

        target.style.width =
            (valid ? value : 0) + "%";

        if (valid) {
            target.setAttribute(
                "aria-valuenow",
                String(value)
            );

            target.removeAttribute("aria-valuetext");

        } else {
            target.removeAttribute("aria-valuenow");

            target.setAttribute(
                "aria-valuetext",
                "Not assessed"
            );
        }
    }


    // ==========================================
    // 3. STATUS INDICATORS
    // ==========================================

    function createStatusBadge(status) {
        const type = Object.hasOwn(
            STATUS_TYPES,
            status
        )
            ? STATUS_TYPES[status]
            : "unknown";

        return makeElement(
            "span",
            `status ${type}`,
            status
        );
    }

    function setStatus(message, type) {
        const target = $("compliance-status");

        if (!target) return;

        target.className = `status ${type}`;
        target.textContent = message;
    }

    function createSeverityBadge(severity) {
        const valid = SEVERITIES.includes(severity);

        const label = valid
            ? severity
            : "Unknown";

        const badge = makeElement(
            "span",
            valid
                ? `severity-badge severity-${severity.toLowerCase()}`
                : "status unknown",
            label
        );

        badge.style.whiteSpace = "nowrap";

        return badge;
    }

    function createPriorityBadge(priority) {
        const types = {
            Immediate: "failed",
            High: "attention",
            Medium: "attention",
            Low: "collected",
            "Verify Evidence": "restricted"
        };

        const type = Object.hasOwn(types, priority)
            ? types[priority]
            : "unknown";

        return makeElement(
            "span",
            `status ${type}`,
            priority ?? "Review"
        );
    }


    // ==========================================
    // 4. TABLE HELPERS
    // ==========================================

    function addCell(row, value) {
        const cell = makeElement(
            "td",
            "",
            value ?? "Not available"
        );

        row.appendChild(cell);

        return cell;
    }

    function addBadgeCell(row, badge) {
        const cell = document.createElement("td");

        cell.appendChild(badge);

        row.appendChild(cell);

        return cell;
    }

    function showTableMessage(id, message, columns) {
        const body = $(id);

        if (!body) return;

        body.replaceChildren();

        const row = document.createElement("tr");

        const cell = makeElement(
            "td",
            "empty-row",
            message
        );

        cell.colSpan = columns;

        row.appendChild(cell);

        body.appendChild(row);
    }


    // ==========================================
    // 5. FRIENDLY EVIDENCE MESSAGES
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
            "access is denied",
            "access was denied",
            "permissiondenied",
            "permission denied",
            "unauthorizedaccessexception",
            "administrator privileges",
            "proper privileges",
            "0x80041003"
        ];

        if (
            permissionErrors.some(
                (message) => text.includes(message)
            )
        ) {
            return (
                "Required permissions are unavailable. " +
                "Run an authorized administrator assessment " +
                "to verify this control."
            );
        }

        return evidence;
    }

    function addEvidenceCell(row, check) {
        const cell = addCell(
            row,
            friendlyEvidence(check)
        );

        // Preserve original diagnostics for troubleshooting.

        cell.title = String(
            check.Evidence ?? ""
        );

        return cell;
    }


    // ==========================================
    // 6. VALIDATE COMPLIANCE REPORT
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
                "Compliance summary unavailable."
            );
        }

        if (
            !Array.isArray(report.Checks) ||
            report.Checks.length === 0
        ) {
            throw new Error(
                "Compliance controls unavailable."
            );
        }

        const names = new Set();

        const counts = {
            Pass: 0,
            Fail: 0,
            Warning: 0,
            "Not Assessed": 0
        };

        for (const check of report.Checks) {

            if (
                !isObject(check) ||
                typeof check.Control !== "string" ||
                !check.Control.trim() ||
                !Object.hasOwn(
                    STATUS_TYPES,
                    check.Result
                )
            ) {
                throw new Error(
                    "Invalid compliance control."
                );
            }

            if (names.has(check.Control)) {
                throw new Error(
                    "Duplicate compliance control."
                );
            }

            names.add(check.Control);

            counts[check.Result] += 1;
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
    // 7. COMPLIANCE CALCULATIONS
    // ==========================================

    function calculateCoverage(summary) {
        return summary.Total > 0
            ? (summary.Evaluated / summary.Total) * 100
            : null;
    }

    function calculateScore(summary) {
        return summary.Evaluated > 0
            ? (summary.Pass / summary.Evaluated) * 100
            : null;
    }

    function getFindings(report) {

        return report.Checks
            .filter(
                (check) =>
                    check.Result === "Fail" ||
                    check.Result === "Warning"
            )
            .slice()
            .sort((a, b) => {

                const priorityA =
                    PRIORITY_ORDER[a.Priority] ?? 4;

                const priorityB =
                    PRIORITY_ORDER[b.Priority] ?? 4;

                const severityA =
                    SEVERITIES.includes(a.Severity)
                        ? SEVERITIES.indexOf(a.Severity)
                        : 4;

                const severityB =
                    SEVERITIES.includes(b.Severity)
                        ? SEVERITIES.indexOf(b.Severity)
                        : 4;

                return (
                    priorityA - priorityB ||
                    severityA - severityB ||
                    Number(b.Result === "Fail") -
                    Number(a.Result === "Fail")
                );
            });
    }

    function getSeveritySummary(checks) {

        return SEVERITIES.map((severity) => {

            const matching = checks.filter(
                (check) => check.Severity === severity
            );

            const failed = matching.filter(
                (check) => check.Result === "Fail"
            ).length;

            const warnings = matching.filter(
                (check) => check.Result === "Warning"
            ).length;

            const notAssessed = matching.filter(
                (check) => check.Result === "Not Assessed"
            ).length;

            return {
                severity,
                failed,
                warnings,
                notAssessed,
                findings: failed + warnings
            };
        });
    }


    // ==========================================
    // 8. OVERVIEW KPI CARDS
    // ==========================================

    function renderSummary(report) {

        const summary = report.Summary;

        const score = calculateScore(summary);

        const coverage = calculateCoverage(summary);

        const findings =
            summary.Fail + summary.Warning;

        const fields = {
            "compliance-score":
                formatPercentage(score),

            "compliance-evidence-coverage":
                formatPercentage(coverage, 2),

            "compliance-total":
                summary.Total,

            "compliance-evaluated":
                summary.Evaluated,

            "compliance-pass":
                summary.Pass,

            "compliance-fail":
                summary.Fail,

            "compliance-warning":
                summary.Warning,

            "compliance-not-assessed":
                summary.NotAssessed,

            "compliance-findings":
                findings,

            "compliance-review-status":
                summary.ReviewStatus ??
                "Review assessment results",

            "compliance-assessment-status":
                summary.Evaluated === 0
                    ? "Not Assessed"
                    : summary.NotAssessed > 0
                        ? "Partial"
                        : "Completed",

            "compliance-engine-version":
                report.Version,

            "compliance-baseline":
                report.Baseline,

            "compliance-score-method":
                summary.ScoreMethod ??
                "Passed controls / Evaluated controls * 100.",

            "compliance-coverage-method":
                summary.CoverageMethod ??
                "Evaluated controls / Total controls * 100."
        };

        Object.entries(fields).forEach(
            ([id, value]) => setText(id, value)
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
    // 9. KPI CARD COLOUR REFINEMENT
    // ==========================================

    function styleMetricCards() {

        const metrics = [
            {
                id: "compliance-score",
                color: COLORS.purple,
                textColor: "#6747bf"
            },
            {
                id: "compliance-evidence-coverage",
                color: COLORS.blue,
                textColor: "#2d73bc"
            },
            {
                id: "module-count",
                color: COLORS.success,
                textColor: COLORS.text
            },
            {
                id: "compliance-findings",
                color: COLORS.warning,
                textColor: COLORS.text
            },
            {
                id: "compliance-pass",
                color: COLORS.success,
                textColor: "#258a60"
            },
            {
                id: "compliance-fail",
                color: COLORS.danger,
                textColor: "#c43d50"
            },
            {
                id: "compliance-warning",
                color: COLORS.warning,
                textColor: "#986313"
            },
            {
                id: "compliance-not-assessed",
                color: COLORS.restricted,
                textColor: "#7859c2"
            }
        ];

        metrics.forEach((metric) => {

            const element = $(metric.id);

            if (!element) return;

            element.style.color = metric.textColor;

            const card = element.closest(".stat-card");

            if (card) {
                card.style.setProperty(
                    "--card-accent",
                    metric.color
                );
            }
        });
    }


    // ==========================================
    // 10. CHART MESSAGE
    // ==========================================

    function showChartMessage(id, message) {
        const container = $(id);

        if (!container) return;

        container.replaceChildren(
            makeElement(
                "p",
                "chart-empty",
                message
            )
        );
    }


    // ==========================================
    // 11. COMPLIANCE DISTRIBUTION DONUT
    // ==========================================

    function renderDistributionChart(report) {

        const container = $(
            "compliance-distribution-chart"
        );

        if (!container) return;

        container.replaceChildren();

        const summary = report.Summary;

        const segments = [
            {
                label: "Passed",
                value: summary.Pass,
                color: COLORS.success
            },
            {
                label: "Failed",
                value: summary.Fail,
                color: COLORS.danger
            },
            {
                label: "Warnings",
                value: summary.Warning,
                color: COLORS.warning
            },
            {
                label: "Not Assessed",
                value: summary.NotAssessed,
                color: COLORS.restricted
            }
        ];

        const total = segments.reduce(
            (sum, item) => sum + item.value,
            0
        );

        if (total <= 0) {
            showChartMessage(
                "compliance-distribution-chart",
                "No compliance controls available."
            );
            return;
        }

        const layout = makeElement(
            "div",
            "chart-layout"
        );

        const donut = makeElement(
            "div",
            "donut"
        );

        const center = makeElement(
            "div",
            "donut-center"
        );

        center.appendChild(
            makeElement("strong", "", total)
        );

        center.appendChild(
            makeElement("span", "", "Controls")
        );

        donut.appendChild(center);

        let position = 0;

        const stops = [];

        segments
            .filter((item) => item.value > 0)
            .forEach((item) => {

                const start = position;

                position +=
                    (item.value / total) * 100;

                stops.push(
                    `${item.color} ${start}% ${position}%`
                );
            });

        donut.style.background =
            `conic-gradient(${stops.join(", ")})`;

        donut.setAttribute("role", "img");

        donut.setAttribute(
            "aria-label",
            segments.map(
                (item) =>
                    `${item.label}: ${item.value}`
            ).join(", ")
        );

        const legend = makeElement(
            "div",
            "chart-legend"
        );

        segments.forEach((item) => {

            const row = makeElement(
                "div",
                "legend-row"
            );

            const dot = makeElement(
                "span",
                "legend-dot"
            );

            dot.style.background = item.color;

            row.appendChild(dot);

            row.appendChild(
                makeElement(
                    "span",
                    "",
                    item.label
                )
            );

            row.appendChild(
                makeElement(
                    "strong",
                    "",
                    item.value
                )
            );

            legend.appendChild(row);
        });

        layout.appendChild(donut);
        layout.appendChild(legend);

        container.appendChild(layout);
    }


    // ==========================================
    // 12. SVG HELPER
    // ==========================================

    function svgElement(tag, attributes, content) {

        const element = document.createElementNS(
            "http://www.w3.org/2000/svg",
            tag
        );

        Object.entries(attributes).forEach(
            ([name, value]) => {
                element.setAttribute(
                    name,
                    String(value)
                );
            }
        );

        if (content !== undefined) {
            element.textContent = String(content);
        }

        return element;
    }


    // ==========================================
    // 13. SEVERITY BAR CHART
    // ==========================================

    function renderSeverityChart(report) {

        const container = $(
            "compliance-severity-chart"
        );

        if (!container) return;

        container.replaceChildren();

        const data = getSeveritySummary(
            report.Checks
        );

        const total = report.Summary.Fail +
            report.Summary.Warning;

        const recognized = data.reduce(
            (sum, item) => sum + item.findings,
            0
        );

        if (recognized !== total) {
            showChartMessage(
                "compliance-severity-chart",
                "Some findings have unknown severity."
            );
            return;
        }

        const layout = makeElement(
            "div",
            "severity-chart-layout"
        );

        layout.style.width = "100%";

        layout.style.maxWidth = "520px";

        layout.style.padding = "8px 0";

        const svg = svgElement("svg", {
            viewBox: "0 0 420 200",
            width: "100%",
            role: "img",
            "aria-label": data.map(
                (item) =>
                    `${item.severity}: ${item.findings} findings`
            ).join(", ")
        });

        svg.style.display = "block";

        svg.style.maxHeight = "200px";

        svg.style.fontFamily = "Segoe UI, Arial, sans-serif";

        const plot = {
            left: 38,
            right: 410,
            top: 22,
            bottom: 166
        };

        const plotHeight =
            plot.bottom - plot.top;

        const maximum = Math.max(
            4,
            ...data.map(
                (item) => item.findings
            )
        );

        const step = Math.max(
            1,
            Math.ceil(maximum / 4)
        );

        const axisMaximum =
            step * 4;

        // Draw chart grid and Y-axis values.

        for (let index = 0; index <= 4; index++) {

            const value = index * step;

            const y =
                plot.bottom -
                (value / axisMaximum) * plotHeight;

            svg.appendChild(
                svgElement("line", {
                    x1: plot.left,
                    x2: plot.right,
                    y1: y,
                    y2: y,
                    stroke: COLORS.border,
                    "stroke-width": 1
                })
            );

            svg.appendChild(
                svgElement("text", {
                    x: 25,
                    y: y + 4,
                    "text-anchor": "end",
                    "font-size": 11,
                    fill: COLORS.muted
                }, value)
            );
        }

        // Draw colorful severity bars.

        const slotWidth =
            (plot.right - plot.left) / data.length;

        const barWidth = 42;

        data.forEach((item, index) => {

            const height =
                (item.findings / axisMaximum) *
                plotHeight;

            const center =
                plot.left +
                slotWidth * index +
                slotWidth / 2;

            const x = center - barWidth / 2;

            const y = plot.bottom - height;

            if (item.findings > 0) {

                const bar = svgElement("rect", {
                    x,
                    y,
                    width: barWidth,
                    height,
                    rx: 5,
                    fill: SEVERITY_COLORS[item.severity]
                });

                bar.appendChild(
                    svgElement(
                        "title",
                        {},
                        `${item.severity}: ${item.findings} findings`
                    )
                );

                svg.appendChild(bar);
            }

            svg.appendChild(
                svgElement("text", {
                    x: center,
                    y: y - 8,
                    "text-anchor": "middle",
                    "font-size": 13,
                    "font-weight": 650,
                    fill: COLORS.text
                }, item.findings)
            );

            svg.appendChild(
                svgElement("text", {
                    x: center,
                    y: 187,
                    "text-anchor": "middle",
                    "font-size": 11,
                    fill: COLORS.muted
                }, item.severity)
            );
        });

        layout.appendChild(svg);

        const caption = makeElement(
            "p",
            "small-label",
            `${total} failed or warning controls. ` +
            "Unassessed controls are excluded."
        );

        caption.style.margin = "4px 0 0";

        caption.style.textAlign = "center";

        layout.appendChild(caption);

        container.appendChild(layout);
    }


    // ==========================================
    // 14. DETAILED COMPLIANCE CONTROLS
    // ==========================================

    function renderControls(checks) {

        const body = $("compliance-table-body");

        if (!body) return;

        body.replaceChildren();

        checks.forEach((check) => {

            const row = document.createElement("tr");

            addCell(row, check.Control);

            addBadgeCell(
                row,
                createStatusBadge(check.Result)
            );

            addBadgeCell(
                row,
                createSeverityBadge(check.Severity)
            );

            addEvidenceCell(row, check);

            addCell(
                row,
                check.Recommendation
            );

            body.appendChild(row);
        });
    }


    // ==========================================
    // 15. SEVERITY SUMMARY TABLE
    // ==========================================

    function renderSeveritySummary(report) {

        const body = $("compliance-severity-body");

        if (!body) return;

        body.replaceChildren();

        getSeveritySummary(report.Checks)
            .forEach((item) => {

                const row =
                    document.createElement("tr");

                addBadgeCell(
                    row,
                    createSeverityBadge(item.severity)
                );

                addCell(row, item.failed);

                addCell(row, item.warnings);

                addCell(row, item.notAssessed);

                const findings = addCell(
                    row,
                    item.findings
                );

                findings.style.fontWeight = "650";

                if (item.findings > 0) {
                    findings.style.color =
                        SEVERITY_COLORS[item.severity];
                }

                body.appendChild(row);
            });
    }


    // ==========================================
    // 16. CATEGORY PROGRESS DISPLAY
    // ==========================================

    function addPercentageCell(row, value, color) {

        const cell = document.createElement("td");

        const valid =
            typeof value === "number" &&
            Number.isFinite(value) &&
            value >= 0 &&
            value <= 100;

        const label = makeElement(
            "span",
            "",
            formatPercentage(value, 1)
        );

        label.style.fontWeight = "600";

        label.style.whiteSpace = "nowrap";

        cell.appendChild(label);

        if (valid) {

            const track = makeElement(
                "div",
                "compliance-progress-track"
            );

            track.style.height = "5px";

            track.style.margin = "6px 0 0";

            track.style.minWidth = "65px";

            const fill = makeElement(
                "div",
                "compliance-progress-fill"
            );

            fill.style.width = value + "%";

            fill.style.background = color;

            track.appendChild(fill);

            cell.appendChild(track);
        }

        row.appendChild(cell);

        return cell;
    }


    // ==========================================
    // 17. SECURITY CATEGORY OVERVIEW
    // ==========================================

    function renderCategories(report) {

        const body = $("compliance-category-body");

        if (!body) return;

        body.replaceChildren();

        // Build category results from individual controls.

        const categories = new Map();

        report.Checks.forEach((check) => {

            const name =
                typeof check.Category === "string" &&
                check.Category.trim()
                    ? check.Category
                    : "Uncategorized";

            if (!categories.has(name)) {
                categories.set(name, {
                    total: 0,
                    passed: 0,
                    notAssessed: 0
                });
            }

            const category = categories.get(name);

            category.total += 1;

            if (check.Result === "Pass") {
                category.passed += 1;
            }

            if (check.Result === "Not Assessed") {
                category.notAssessed += 1;
            }
        });

        for (const [name, item] of categories) {

            const evaluated =
                item.total - item.notAssessed;

            const score = evaluated > 0
                ? (item.passed / evaluated) * 100
                : null;

            const coverage =
                (evaluated / item.total) * 100;

            const row = document.createElement("tr");

            addCell(row, name);

            addCell(
                row,
                formatCount(item.total)
            );

            addCell(
                row,
                formatCount(item.passed)
            );

            addPercentageCell(
                row,
                score,
                COLORS.purple
            );

            addPercentageCell(
                row,
                coverage,
                COLORS.blue
            );

            body.appendChild(row);
        }
    }


    // ==========================================
    // 18. PRIORITIZED RECOMMENDATIONS
    // ==========================================

    function renderRecommendations(report) {

        const body = $(
            "compliance-recommendations-body"
        );

        if (!body) return;

        body.replaceChildren();

        const findings = getFindings(report);

        if (!findings.length) {

            showTableMessage(
                "compliance-recommendations-body",
                "No failed or warning controls identified.",
                5
            );

            return;
        }

        findings.forEach((check) => {

            const row = document.createElement("tr");

            addBadgeCell(
                row,
                createPriorityBadge(
                    check.Priority ?? "Review"
                )
            );

            addCell(row, check.Control);

            addBadgeCell(
                row,
                createStatusBadge(check.Result)
            );

            addBadgeCell(
                row,
                createSeverityBadge(check.Severity)
            );

            addCell(
                row,
                check.Recommendation
            );

            body.appendChild(row);
        });
    }


    // ==========================================
    // 19. EVIDENCE GAPS
    // ==========================================

    function renderEvidenceGaps(report) {

        const body = $(
            "compliance-evidence-gaps-body"
        );

        if (!body) return;

        body.replaceChildren();

        const gaps = report.Checks.filter(
            (check) =>
                check.Result === "Not Assessed"
        );

        if (!gaps.length) {

            showTableMessage(
                "compliance-evidence-gaps-body",
                "No missing control evidence.",
                4
            );

            return;
        }

        gaps.forEach((check) => {

            const row = document.createElement("tr");

            addCell(row, check.Control);

            addBadgeCell(
                row,
                createSeverityBadge(check.Severity)
            );

            addEvidenceCell(row, check);

            addCell(
                row,
                check.Recommendation
            );

            body.appendChild(row);
        });
    }


    // ==========================================
    // 20. OVERALL COMPLIANCE STATUS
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
    // 21. UNAVAILABLE REPORT HANDLING
    // ==========================================


    function renderUnavailable() {

        const exportButton = $("download-compliance");

        if (exportButton) {
            exportButton.disabled = true;
            exportButton.onclick = null;
        }


        const fields = [
            "compliance-score",
            "compliance-evidence-coverage",
            "compliance-total",
            "compliance-evaluated",
            "compliance-pass",
            "compliance-fail",
            "compliance-warning",
            "compliance-not-assessed",
            "compliance-findings",
            "compliance-review-status",
            "compliance-assessment-status",
            "compliance-engine-version",
            "compliance-baseline",
            "compliance-score-method",
            "compliance-coverage-method"
        ];

        fields.forEach(
            (id) => setText(id, "Not available")
        );

        setProgress(
            "compliance-score-progress",
            null
        );

        setProgress(
            "compliance-coverage-progress",
            null
        );

        setStatus(
            "Assessment Unavailable",
            "attention"
        );

        showChartMessage(
            "compliance-distribution-chart",
            "Compliance distribution unavailable."
        );

        showChartMessage(
            "compliance-severity-chart",
            "Severity information unavailable."
        );

        showTableMessage(
            "compliance-table-body",
            "Could not load a valid compliance report.",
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
    // 22. COMPLETE COMPLIANCE RENDERING
    // ==========================================

    function render(report) {


        validateReport(report);

        const exportButton = $("download-compliance");

        if (exportButton) {

            exportButton.disabled = false;

            exportButton.onclick = () => {

                const content = JSON.stringify(
                    report,
                    null,
                    2
                );

                const blob = new Blob(
                    [content],
                    {type: "application/json"}
                );

                const url = URL.createObjectURL(blob);

                const link = document.createElement("a");

                const computer = String(
                    report.ComputerName || "Endpoint"
                ).replace(/[^a-zA-Z0-9_-]/g, "_");

                link.href = url;

                link.download =
                    `${computer}-Endpoint360-Compliance.json`;

                document.body.append(link);

                link.click();
                link.remove();

                setTimeout(
                    () => URL.revokeObjectURL(url),
                    1000
                );
            };
        }


        renderSummary(report);

        styleMetricCards();

        renderDistributionChart(report);

        renderSeverityChart(report);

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

        console.info(
            "Endpoint360 compliance analytics initialized."
        );
    }


    // ==========================================
    // 23. LOAD COMPLIANCE API
    // ==========================================

    async function loadCompliance() {

        setStatus(
            "Loading Assessment",
            "unknown"
        );

        try {

            const response = await fetch(
                API,
                {
                    cache: "no-store"
                }
            );

            if (!response.ok) {

                throw new Error(
                    `Compliance API returned HTTP ${response.status}`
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
    // 24. APPLICATION INITIALIZATION
    // ==========================================

    await loadCompliance();

});
