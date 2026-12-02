
/*
 * Nanobricks Endpoint360
 * Interactive Dashboard JavaScript v0.4.0
 *
 * Enterprise Workspace Edition
 *
 * Features:
 * - Individual workspace navigation
 * - Offline SVG navigation icons
 * - Persistent application header
 * - Browser history synchronization
 * - Assessment overview and charts
 * - Device inventory
 * - Windows security evidence
 * - Installed software and available updates
 * - Windows Update assessment
 * - Security recommendations
 * - JSON report export
 *
 * Assessment mode: READ ONLY
 * No external JavaScript libraries required.
 */

"use strict";

document.addEventListener("DOMContentLoaded", () => {

    // ==========================================
    // APPLICATION CONFIGURATION
    // ==========================================

    const API_URL = "/api/latest-report";

    const COLORS = {
        success: "#35a776",
        danger: "#dc5262",
        warning: "#e9a545",
        blue: "#438dcc",
        purple: "#8062d5",
        restricted: "#9679d9",
        neutral: "#a2adb8"
    };

    const WORKSPACES = {
        overview: "Overview",
        device: "Device Inventory",
        security: "Security & Compliance",
        "windows-updates": "Windows Updates",
        software: "Software Inventory",
        recommendations: "Recommendations",
        reports: "Assessment Reports"
    };

    let currentReport = null;

    let installedApplications = [];

    let securityControls = [];

    let windowsHistoryEntries = [];

    let windowsHistoryAvailable = false;


    // ==========================================
    // GENERAL HELPERS
    // ==========================================

    const $ = (id) => document.getElementById(id);


    function object(value) {

        return (
            value &&
            typeof value === "object" &&
            !Array.isArray(value)
        ) ? value : {};

    }


    function array(value) {

        return Array.isArray(value) ? value : [];

    }


    function firstDefined(...values) {

        return values.find(
            (value) =>
                value !== undefined &&
                value !== null
        );

    }


    function display(value, fallback = "Not available") {

        if (
            value === undefined ||
            value === null ||
            value === ""
        ) {
            return fallback;
        }

        if (typeof value === "boolean") {

            return value ? "Yes" : "No";

        }

        if (typeof value === "object") {

            return fallback;

        }

        return String(value);

    }


    function setText(id, value, fallback = "Not available") {

        const element = $(id);

        if (element) {

            element.textContent = display(
                value,
                fallback
            );

        }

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


    function clear(element) {

        if (element) {

            element.replaceChildren();

        }

    }


    function formatDate(value) {

        if (!value) return "Not available";

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {

            return String(value);

        }

        return date.toLocaleString();

    }


    function humanName(name) {

        const names = {
            Defender: "Microsoft Defender",
            Firewall: "Windows Firewall",
            TPM: "TPM",
            SecureBoot: "Secure Boot",
            BitLocker: "BitLocker",
            UAC: "User Account Control",
            RemoteDesktop: "Remote Desktop",
            SMBConfiguration: "SMB Configuration"
        };

        if (Object.hasOwn(names, name)) {

            return names[name];

        }

        return String(name)
            .replace(/([a-z])([A-Z])/g, "$1 $2")
            .replace(/([A-Z])([A-Z][a-z])/g, "$1 $2");

    }


    // ==========================================
    // TABLE HELPERS
    // ==========================================

    function emptyTable(id, columns, message) {

        const body = $(id);

        if (!body) return;

        clear(body);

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


    function addCell(row, value) {

        const cell = makeElement(
            "td",
            "",
            display(value)
        );

        row.appendChild(cell);

        return cell;

    }


    function addStatusCell(row, label, type) {

        const cell = document.createElement("td");

        const badge = makeElement(
            "span",
            `status ${type}`,
            label
        );

        cell.appendChild(badge);

        row.appendChild(cell);

        return cell;

    }


    function setBadge(id, label, type) {

        const element = $(id);

        if (!element) return;

        element.className = `status ${type}`;

        element.textContent = label;

    }


    // ==========================================
    // ASSESSMENT MODULE HELPERS
    // ==========================================

    function getModule(report, name) {

        return object(
            object(report.Modules)[name]
        );

    }


    function isCompleted(module) {

        return (
            String(module.Status || "")
                .toLowerCase() === "completed"
        );

    }


    function getModuleData(report, name) {

        const module = getModule(report, name);

        if (!isCompleted(module)) {

            return {};

        }

        return object(module.Data);

    }


    // ==========================================
    // SOFTWARE DATA HELPERS
    // ==========================================

    function getInstalledItems(data) {

        const source = object(
            data.InstalledSoftware
        );

        return array(firstDefined(

            source.Applications,
            source.Software,
            source.Items,
            source.Results,
            source.Packages,
            source.InstalledApplications,
            data.Applications

        )).filter(
            (item) =>
                item &&
                typeof item === "object" &&
                !Array.isArray(item)
        );

    }


    function getUpdateItems(data) {

        const source = object(
            data.AvailableUpdates
        );

        return array(firstDefined(

            source.Updates,
            source.Applications,
            source.Items,
            source.Results,
            source.Packages,
            data.Updates

        )).filter(
            (item) =>
                item &&
                typeof item === "object" &&
                !Array.isArray(item)
        );

    }


    function countFrom(source, items, ...names) {

        for (const name of names) {

            const value = source[name];

            if (
                value !== undefined &&
                value !== null &&
                value !== "" &&
                typeof value !== "boolean" &&
                Number.isInteger(Number(value)) &&
                Number(value) >= 0
            ) {

                return Number(value);

            }

        }

        return items.length;

    }


    function collectionAvailable(source, items) {

        const status = String(
            source.Status ||
            source.CollectionStatus ||
            source.AssessmentStatus ||
            ""
        ).toLowerCase();

        if (
            status === "collected" ||
            status === "completed" ||
            status === "success"
        ) {

            return true;

        }

        if (status) {

            return false;

        }

        // Compatibility with older reports.

        return (
            items.length > 0 ||
            Number.isInteger(source.Count) ||
            Number.isInteger(source.TotalCount)
        );

    }


    // ==========================================
    // SECURITY STATUS NORMALIZATION
    // ==========================================

    function getStatus(control) {

        const data = object(control.value);

        const raw = String(firstDefined(

            data.Status,
            data.CollectionStatus,
            data.AssessmentStatus,
            "Unknown"

        )).toLowerCase();


        if (
            raw.includes("denied") ||
            raw.includes("restricted") ||
            raw.includes("privilege")
        ) {

            return {
                label: "Restricted",
                type: "restricted",
                category: "restricted"
            };

        }


        if (
            raw === "collected" ||
            raw === "completed" ||
            raw === "success"
        ) {

            return {
                label: "Collected",
                type: "collected",
                category: "collected"
            };

        }


        if (
            raw === "failed" ||
            raw === "error" ||
            raw === "timeout"
        ) {

            return {
                label: "Collection Failed",
                type: "failed",
                category: "other"
            };

        }


        return {

            label: display(
                firstDefined(
                    data.Status,
                    data.CollectionStatus
                ),
                "Unknown"
            ),

            type: "unknown",

            category: "other"

        };

    }


    function normalizeSecurity(data) {

        const security = object(data.Security);

        return Object.entries(security).map(
            ([name, value]) => ({

                name,

                value,

                status: getStatus({ value })

            })
        );

    }


    // ==========================================
    // OFFLINE SVG NAVIGATION ICONS
    // ==========================================

    const NAV_ICONS = {

        overview: `
            <rect x="3" y="3" width="7" height="7" rx="1"/>
            <rect x="14" y="3" width="7" height="7" rx="1"/>
            <rect x="3" y="14" width="7" height="7" rx="1"/>
            <rect x="14" y="14" width="7" height="7" rx="1"/>
        `,

        device: `
            <rect x="3" y="3" width="18" height="13" rx="2"/>
            <path d="M8 21h8M12 16v5"/>
        `,

        security: `
            <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11"/>
            <path d="m9 12 2 2 4-4"/>
        `,

        "windows-updates": `
            <path d="M20 7v5h-5"/>
            <path d="M20 12a8 8 0 1 0-2 6"/>
        `,

        software: `
            <rect x="3" y="3" width="18" height="18" rx="2"/>
            <path d="M3 9h18M9 9v12"/>
        `,

        recommendations: `
            <path d="M10.3 3.9 2.5 18a2 2 0 0 0 1.7 3h15.6a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>
            <path d="M12 9v4M12 17h.01"/>
        `,

        reports: `
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/>
            <path d="M14 2v6h6M8 13h8M8 17h8"/>
        `

    };


    function createNavigationIcon(id) {

        if (!Object.hasOwn(NAV_ICONS, id)) {

            return "";

        }

        // Only predefined SVG markup is used.
        // No assessment evidence is inserted as HTML.

        return `
            <svg
                xmlns="http://www.w3.org/2000/svg"
                width="22"
                height="22"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.6"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
            >
                ${NAV_ICONS[id]}
            </svg>
        `;

    }


    // ==========================================
    // ENTERPRISE WORKSPACE NAVIGATION
    // ==========================================

    function setupNavigation() {

        const links = Array.from(
            document.querySelectorAll(
                ".sidebar-nav .nav-item"
            )
        );

        const sections = Array.from(
            document.querySelectorAll(
                ".main-content > .dashboard-section"
            )
        );

        const header = document.querySelector(
            ".main-content > .topbar"
        );

        if (!sections.length) return;


        // Keep the application header visible
        // while scrolling through a workspace.

        if (header) {

            header.style.position = "sticky";

            header.style.top = "0";

            header.style.zIndex = "15";

        }


        function validWorkspace(id) {

            return sections.some(
                (section) => section.id === id
            );

        }


        function showWorkspace(id, resetScroll = true) {

            const selected = validWorkspace(id)
                ? id
                : "overview";


            // Display only the selected workspace.

            sections.forEach((section) => {

                const active = section.id === selected;

                section.hidden = !active;

                section.style.display = active
                    ? ""
                    : "none";

            });


            // Update the active sidebar navigation item.

            links.forEach((link) => {

                const active =
                    link.getAttribute("href") ===
                    `#${selected}`;

                link.classList.toggle(
                    "active",
                    active
                );

                if (active) {

                    link.setAttribute(
                        "aria-current",
                        "page"
                    );

                } else {

                    link.removeAttribute(
                        "aria-current"
                    );

                }

            });


            // Update the application header.

            const title =
                WORKSPACES[selected] || "Overview";

            setText(
                "workspace-title",
                title.toUpperCase()
            );

            document.title =
                `${title} | Nanobricks Endpoint360`;


            // Each workspace starts at the top.

            if (resetScroll) {

                window.scrollTo({
                    top: 0,
                    left: 0,
                    behavior: "instant"
                });

            }

        }


        // Replace basic Unicode sidebar icons
        // with lightweight SVG icons.

        links.forEach((link) => {

            const href =
                link.getAttribute("href") || "";

            const id = href.startsWith("#")
                ? href.slice(1)
                : "";

            const icon = link.querySelector(
                ".nav-icon"
            );

            const markup = createNavigationIcon(id);

            if (icon && markup) {

                icon.innerHTML = markup;

                icon.style.display = "inline-flex";

                icon.style.alignItems = "center";

                icon.style.justifyContent = "center";

            }

        });


        // Handle internal workspace navigation.
        // Also supports future workspace shortcut links.

        document.addEventListener("click", (event) => {

            if (
                event.defaultPrevented ||
                event.ctrlKey ||
                event.metaKey ||
                event.shiftKey ||
                event.altKey ||
                event.button !== 0
            ) {

                return;

            }

            if (!(event.target instanceof Element)) {

                return;

            }

            const link = event.target.closest(
                'a[href^="#"]'
            );

            if (!link) return;

            const href =
                link.getAttribute("href") || "";

            const id = href.slice(1);

            if (!validWorkspace(id)) return;

            event.preventDefault();


            if (window.location.hash !== `#${id}`) {

                window.history.pushState(
                    null,
                    "",
                    `#${id}`
                );

            }

            showWorkspace(id);

        });


        // Support browser Back and Forward navigation.

        let lastRestoredURL = window.location.href;

        function restoreWorkspace() {

            const url = window.location.href;

            const id =
                window.location.hash.slice(1);

            const selected = validWorkspace(id)
                ? id
                : "overview";

            if (!validWorkspace(id)) {

                window.history.replaceState(
                    null,
                    "",
                    "#overview"
                );

            }

            showWorkspace(
                selected,
                url !== lastRestoredURL
            );

            lastRestoredURL = window.location.href;

        }


        window.addEventListener(
            "popstate",
            restoreWorkspace
        );

        window.addEventListener(
            "hashchange",
            restoreWorkspace
        );


        // Select the correct workspace on startup.

        const initial =
            window.location.hash.slice(1);

        const initialWorkspace =
            validWorkspace(initial)
                ? initial
                : "overview";

        if (!validWorkspace(initial)) {

            window.history.replaceState(
                null,
                "",
                "#overview"
            );

        }

        showWorkspace(initialWorkspace);

        lastRestoredURL = window.location.href;

        console.info(
            "Endpoint360 enterprise navigation initialized."
        );

    }


    // ==========================================
    // DONUT CHART ENGINE
    // ==========================================

    function makeDonut(
        id,
        segments,
        centerValue,
        centerLabel
    ) {

        const container = $(id);

        if (!container) return;

        clear(container);


        // Accept only valid, non-negative chart values.

        const validSegments = segments.filter(
            (segment) =>
                Number.isFinite(segment.value) &&
                segment.value >= 0
        );

        const total = validSegments.reduce(
            (sum, segment) => sum + segment.value,
            0
        );


        if (total <= 0) {

            container.appendChild(

                makeElement(
                    "p",
                    "chart-empty",
                    "No assessed results available"
                )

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

            makeElement(
                "strong",
                "",
                centerValue
            )

        );


        center.appendChild(

            makeElement(
                "span",
                "",
                centerLabel
            )

        );

        donut.appendChild(center);


        let position = 0;

        const stops = [];


        validSegments
            .filter((segment) => segment.value > 0)
            .forEach((segment) => {

                const start = position;

                position +=
                    (segment.value / total) * 100;

                stops.push(
                    `${segment.color} ${start}% ${position}%`
                );

            });


        donut.style.background =
            `conic-gradient(${stops.join(", ")})`;


        donut.setAttribute(
            "role",
            "img"
        );


        donut.setAttribute(

            "aria-label",

            validSegments.map(
                (segment) =>
                    `${segment.label}: ${segment.value}`
            ).join(", ")

        );


        const legend = makeElement(
            "div",
            "chart-legend"
        );


        validSegments.forEach((segment) => {

            const row = makeElement(
                "div",
                "legend-row"
            );

            const dot = makeElement(
                "span",
                "legend-dot"
            );

            dot.style.background = segment.color;

            row.appendChild(dot);

            row.appendChild(

                makeElement(
                    "span",
                    "",
                    segment.label
                )

            );

            row.appendChild(

                makeElement(
                    "strong",
                    "",
                    segment.value
                )

            );

            legend.appendChild(row);

        });


        layout.appendChild(donut);

        layout.appendChild(legend);

        container.appendChild(layout);

    }


    // ==========================================
    // OVERVIEW WORKSPACE
    // ==========================================

    function renderOverview(report) {

        const summary = object(report.Summary);

        const modules = object(report.Modules);


        const total = Number(

            firstDefined(
                summary.TotalModules,
                Object.keys(modules).length
            )

        );


        const completed = Number(

            firstDefined(
                summary.CompletedModules,

                Object.values(modules)
                    .filter(isCompleted).length
            )

        );


        const failed = Number(

            firstDefined(
                summary.FailedModules,
                total - completed
            )

        );


        const softwareModule = getModule(
            report,
            "Software Assessment"
        );


        const software = getModuleData(
            report,
            "Software Assessment"
        );


        const installed = object(
            software.InstalledSoftware
        );


        const updates = object(
            software.AvailableUpdates
        );


        const appItems = getInstalledItems(
            software
        );


        const updateItems = getUpdateItems(
            software
        );


        const securityModule = getModule(
            report,
            "Windows Security"
        );


        setText(
            "module-count",
            `${completed} / ${total}`
        );


        setText(

            "application-count",

            isCompleted(softwareModule) &&
            collectionAvailable(installed, appItems)

                ? countFrom(
                    installed,
                    appItems,
                    "Count",
                    "TotalCount"
                )

                : "Not assessed"

        );


        setText(

            "update-count",

            isCompleted(softwareModule) &&
            collectionAvailable(updates, updateItems)

                ? countFrom(
                    updates,
                    updateItems,
                    "Count",
                    "TotalCount"
                )

                : "Not assessed"

        );


        const restricted = securityControls.filter(

            (control) =>
                control.status.category === "restricted"

        ).length;


        setText(

            "restricted-count",

            isCompleted(securityModule) &&
            securityControls.length > 0

                ? restricted
                : "Not assessed"

        );


        // Module execution donut chart.

        makeDonut(

            "module-chart",

            [

                {
                    label: "Completed",
                    value: completed,
                    color: COLORS.success
                },

                {
                    label: "Failed",
                    value: failed,
                    color: COLORS.danger
                },

                {
                    label: "Other",
                    value: Math.max(
                        0,
                        total - completed - failed
                    ),
                    color: COLORS.neutral
                }

            ],

            `${completed}/${total}`,

            "Modules"

        );


        // Windows security visibility donut chart.

        const collected = securityControls.filter(

            (control) =>
                control.status.category === "collected"

        ).length;


        const other =
            securityControls.length -
            collected -
            restricted;


        makeDonut(

            "security-chart",

            [

                {
                    label: "Collected",
                    value: collected,
                    color: COLORS.success
                },

                {
                    label: "Restricted",
                    value: restricted,
                    color: COLORS.restricted
                },

                {
                    label: "Other / Unknown",
                    value: other,
                    color: COLORS.neutral
                }

            ],

            securityControls.length,

            "Checks"

        );

    }


    // ==========================================
    // DEVICE INVENTORY WORKSPACE
    // ==========================================

    function renderDevice(report) {

        const module = getModule(
            report,
            "System Inventory"
        );


        const data = getModuleData(
            report,
            "System Inventory"
        );


        if (!isCompleted(module)) {

            [

                "computer-name",
                "operating-system",
                "processor",
                "ram",
                "drive-count",
                "assessment-time"

            ].forEach(
                (id) => setText(id, "Not assessed")
            );


            emptyTable(

                "storage-table-body",

                4,

                "System inventory was not completed"

            );

            return;

        }


        const os = object(
            data.OperatingSystem
        );


        const hardware = object(
            data.Hardware
        );


        const storage = array(
            data.Storage
        ).filter(
            (item) =>
                item &&
                typeof item === "object"
        );


        setText(

            "computer-name",

            firstDefined(
                data.ComputerName,
                report.ComputerName
            )

        );


        setText(

            "operating-system",

            firstDefined(
                os.Caption,
                os.Name,
                os.Version
            )

        );


        setText(

            "processor",

            firstDefined(
                hardware.Processor,
                hardware.CPU
            )

        );


        const ram = firstDefined(

            hardware.RAM_GB,
            hardware.RamGB,
            hardware.MemoryGB

        );


        setText(

            "ram",

            ram === undefined
                ? undefined
                : `${ram} GB`

        );


        setText(
            "drive-count",
            storage.length
        );


        setText(

            "assessment-time",

            formatDate(

                firstDefined(
                    report.AssessmentCompleted,
                    data.AssessmentTimeUTC
                )

            )

        );


        const body = $(
            "storage-table-body"
        );

        if (!body) return;

        clear(body);


        if (!storage.length) {

            emptyTable(

                "storage-table-body",

                4,

                "No storage records available"

            );

            return;

        }


        storage.forEach((drive) => {

            const row = document.createElement("tr");


            addCell(

                row,

                firstDefined(
                    drive.Drive,
                    drive.DeviceID,
                    drive.Name
                )

            );


            const total = firstDefined(
                drive.Total_GB,
                drive.TotalGB,
                drive.SizeGB
            );


            const used = firstDefined(
                drive.Used_GB,
                drive.UsedGB
            );


            const free = firstDefined(
                drive.Free_GB,
                drive.FreeGB
            );


            addCell(

                row,

                total === undefined
                    ? "Unknown"
                    : `${total} GB`

            );


            addCell(

                row,

                used === undefined
                    ? "Unknown"
                    : `${used} GB`

            );


            addCell(

                row,

                free === undefined
                    ? "Unknown"
                    : `${free} GB`

            );


            body.appendChild(row);

        });

    }


    // ==========================================
    // WINDOWS SECURITY EVIDENCE
    // ==========================================

    function renderSecurity() {

        const filter = $("security-filter");

        const selected = filter
            ? filter.value
            : "all";


        const visible = securityControls.filter(

            (control) =>
                selected === "all" ||
                control.status.category === selected

        );


        const body = $("security-table-body");

        if (!body) return;

        clear(body);


        if (!visible.length) {

            emptyTable(

                "security-table-body",

                3,

                securityControls.length

                    ? "No security checks match this filter"

                    : "No security assessment data available"

            );

            return;

        }


        visible.forEach((control) => {

            const row = document.createElement("tr");


            addCell(

                row,

                humanName(control.name)

            );


            addStatusCell(

                row,

                control.status.label,

                control.status.type

            );


            const cell = document.createElement("td");

            const details =
                document.createElement("details");


            const summary = makeElement(

                "summary",

                "",

                control.status.category === "restricted"

                    ? "View collection details"

                    : "View collected evidence"

            );


            const pre = makeElement(

                "pre",

                "",

                JSON.stringify(
                    control.value,
                    null,
                    2
                )

            );


            details.appendChild(summary);

            details.appendChild(pre);

            cell.appendChild(details);

            row.appendChild(cell);

            body.appendChild(row);

        });

    }


    // ==========================================
    // SOFTWARE INVENTORY WORKSPACE
    // ==========================================

    function renderSoftware() {

        const input = $("software-search");


        const query = input

            ? input.value.trim().toLowerCase()

            : "";


        const visible = installedApplications.filter(

            (app) => {

                const searchText = [

                    app.Name,

                    app.Version,

                    app.Publisher

                ].map(

                    (value) => display(value, "")

                ).join(" ").toLowerCase();


                return searchText.includes(query);

            }

        );


        const body = $("software-table-body");

        if (!body) return;

        clear(body);


        if (!visible.length) {

            emptyTable(

                "software-table-body",

                3,

                installedApplications.length

                    ? "No applications match your search"

                    : "No installed application records available"

            );

            return;

        }


        visible

            .slice()

            .sort(

                (a, b) =>
                    display(a.Name, "").localeCompare(
                        display(b.Name, "")
                    )

            )

            .forEach((app) => {

                const row =
                    document.createElement("tr");


                addCell(row, app.Name);

                addCell(row, app.Version);

                addCell(row, app.Publisher);


                body.appendChild(row);

            });

    }


    // ==========================================
    // AVAILABLE SOFTWARE UPDATES
    // ==========================================

    function renderUpdates(report) {

        const module = getModule(
            report,
            "Software Assessment"
        );


        const data = getModuleData(
            report,
            "Software Assessment"
        );


        const source = object(
            data.AvailableUpdates
        );


        const updates = getUpdateItems(data);


        const body = $("updates-table-body");

        if (!body) return;

        clear(body);


        if (
            !isCompleted(module) ||
            !collectionAvailable(source, updates)
        ) {

            emptyTable(

                "updates-table-body",

                4,

                "Software update assessment unavailable"

            );

            return;

        }


        if (!updates.length) {

            emptyTable(

                "updates-table-body",

                4,

                "No update records returned by the assessment"

            );

            return;

        }


        updates.forEach((update) => {

            const row = document.createElement("tr");


            addCell(

                row,

                firstDefined(

                    update.Name,
                    update.Application,
                    update.PackageName

                )

            );


            addCell(

                row,

                firstDefined(

                    update.InstalledVersion,
                    update.Version,
                    update.CurrentVersion

                )

            );


            addCell(

                row,

                firstDefined(

                    update.AvailableVersion,
                    update.LatestVersion,
                    update.NewVersion

                )

            );


            addStatusCell(

                row,

                "Review Update",

                "attention"

            );


            body.appendChild(row);

        });

    }


    // ==========================================
    // WINDOWS UPDATE HELPERS
    // ==========================================

    function windowsTextList(value) {

        return array(value)

            .map(
                (item) => String(item)
            )

            .filter(
                (item) => item.length > 0
            )

            .join(", ");

    }


    // ==========================================
    // WINDOWS UPDATE HISTORY
    // ==========================================

    function renderWindowsHistory() {

        const body = $("windows-history-table");

        if (!body) return;

        clear(body);


        if (!windowsHistoryAvailable) {

            emptyTable(

                "windows-history-table",

                4,

                "Windows Update history could not be collected"

            );

            return;

        }


        const filter = $("windows-history-filter");


        const selected = filter

            ? filter.value

            : "all";


        const visible = windowsHistoryEntries.filter(

            (entry) => {

                const result = String(
                    entry.Result || "Unknown"
                );


                if (selected === "all") {

                    return true;

                }


                if (selected === "other") {

                    return (

                        result !== "Succeeded" &&

                        result !== "Failed"

                    );

                }


                return result === selected;

            }

        );


        if (!visible.length) {

            emptyTable(

                "windows-history-table",

                4,

                windowsHistoryEntries.length

                    ? "No history entries match this filter"

                    : "No recent update history entries available"

            );

            return;

        }


        visible.forEach((entry) => {

            const row = document.createElement("tr");


            addCell(row, entry.Title);

            addCell(row, formatDate(entry.Date));

            addCell(row, entry.Operation);


            const result = String(
                entry.Result || "Unknown"
            );


            const type =

                result === "Succeeded"

                    ? "collected"

                    : result === "Failed"

                        ? "failed"

                        : "attention";


            addStatusCell(
                row,
                result,
                type
            );


            body.appendChild(row);

        });

    }


    // ==========================================
    // WINDOWS UPDATE WORKSPACE
    // ==========================================

    function renderWindowsUpdates(report) {

        const module = getModule(
            report,
            "Windows Updates"
        );


        const data = getModuleData(
            report,
            "Windows Updates"
        );


        const pending = object(
            data.PendingUpdates
        );


        const history = object(
            data.UpdateHistory
        );


        const restart = object(
            data.RestartRequired
        );


        const moduleReady = isCompleted(module);


        const pendingReady =

            moduleReady &&

            pending.Status === "Collected";


        const historyReady =

            moduleReady &&

            history.Status === "Collected";


        const restartReady =

            moduleReady &&

            (

                restart.Status === "Collected" ||

                restart.Status === "Partial"

            );


        const pendingItems = array(
            pending.Updates
        ).filter(
            (item) =>
                item &&
                typeof item === "object"
        );


        const indicators = array(
            restart.Indicators
        );


        const checked = array(
            restart.CheckedIndicators
        );


        const errors = array(
            restart.Errors
        );


        // Collection status.

        const allCollected =

            pendingReady &&

            historyReady &&

            restart.Status === "Collected";


        setBadge(

            "windows-update-status",

            !moduleReady

                ? "Assessment Unavailable"

                : allCollected

                    ? "Assessment Available"

                    : "Partial Evidence",

            !moduleReady

                ? "unknown"

                : allCollected

                    ? "collected"

                    : "attention"

        );


        setText(

            "windows-pending-count",

            pendingReady
                ? pending.Count
                : "Not assessed"

        );


        setText(

            "windows-history-count",

            historyReady
                ? history.Count
                : "Not assessed"

        );


        setText(

            "windows-last-success",

            historyReady &&
            history.LastSuccessfulInstallation

                ? formatDate(
                    history.LastSuccessfulInstallation
                )

                : "Not available"

        );


        // Restart requirement.
        // A partial check cannot reliably establish
        // that no restart is required.

        let restartValue = null;


        if (restartReady) {

            if (restart.Required === true) {

                restartValue = true;

            } else if (

                restart.Required === false &&

                restart.Status === "Collected"

            ) {

                restartValue = false;

            }

        }


        const restartLabel =

            restartValue === true

                ? "Yes"

                : restartValue === false

                    ? "No"

                    : "Unknown";


        setText(
            "windows-restart-value",
            restartLabel
        );


        setText(
            "windows-restart-detail",
            restartLabel
        );


        setText(

            "windows-indicator-count",

            restartReady
                ? indicators.length
                : "Not assessed"

        );


        setText(

            "windows-checked-count",

            restartReady
                ? checked.length
                : "Not assessed"

        );


        setBadge(

            "windows-restart-status",

            restartValue === true

                ? "Restart Indicated"

                : restartValue === false

                    ? "No Restart Indicated"

                    : "Unknown",

            restartValue === true

                ? "attention"

                : restartValue === false

                    ? "collected"

                    : "unknown"

        );


        // ======================================
        // Pending Windows Updates table
        // ======================================

        const pendingBody = $(
            "windows-pending-table"
        );


        if (pendingBody) {

            clear(pendingBody);


            if (!pendingReady) {

                emptyTable(

                    "windows-pending-table",

                    5,

                    display(

                        pending.Error ||
                        data.CollectionError,

                        "Pending update assessment unavailable"

                    )

                );

            } else if (!pendingItems.length) {

                emptyTable(

                    "windows-pending-table",

                    5,

                    "No pending update records returned"

                );

            } else {

                pendingItems.forEach((update) => {

                    const row =
                        document.createElement("tr");


                    addCell(
                        row,
                        update.Title
                    );


                    addCell(

                        row,

                        windowsTextList(
                            update.KBArticles
                        ) || "Not specified"

                    );


                    addCell(

                        row,

                        display(
                            update.Severity,
                            "Not specified"
                        )

                    );


                    addCell(

                        row,

                        display(
                            update.IsDownloaded,
                            "Unknown"
                        )

                    );


                    addStatusCell(

                        row,

                        update.RebootRequired === true

                            ? "Yes"

                            : update.RebootRequired === false

                                ? "No"

                                : "Unknown",

                        update.RebootRequired === true

                            ? "attention"

                            : "unknown"

                    );


                    pendingBody.appendChild(row);

                });

            }

        }


        // ======================================
        // Restart indicators
        // ======================================

        const indicatorList = $(
            "windows-indicator-list"
        );


        if (indicatorList) {

            clear(indicatorList);


            if (!restartReady) {

                indicatorList.appendChild(

                    makeElement(

                        "p",

                        "small-label",

                        "Restart assessment unavailable"

                    )

                );

            } else if (!indicators.length) {

                indicatorList.appendChild(

                    makeElement(

                        "p",

                        "small-label",

                        restart.Status === "Partial"

                            ? "No indicators returned; assessment incomplete"

                            : "No restart indicators detected"

                    )

                );

            } else {

                indicators.forEach((indicator) => {

                    indicatorList.appendChild(

                        makeElement(

                            "span",

                            "windows-indicator-chip",

                            display(indicator)

                        )

                    );

                });

            }

        }


        // Restart collection errors.

        const errorList = $(
            "windows-restart-errors"
        );


        if (errorList) {

            clear(errorList);


            errors.forEach((error) => {

                const message =

                    typeof error === "object" &&
                    error !== null

                        ? JSON.stringify(error)

                        : String(error);


                errorList.appendChild(

                    makeElement(

                        "div",

                        "windows-error-item",

                        message

                    )

                );

            });

        }


        // Recent Windows Update history.

        windowsHistoryAvailable = historyReady;


        windowsHistoryEntries = historyReady

            ? array(history.Entries).filter(
                (item) =>
                    item &&
                    typeof item === "object"
            )

            : [];


        renderWindowsHistory();

    }


    // ==========================================
    // RECOMMENDATION CARD
    // ==========================================

    function addRecommendation(
        title,
        description,
        status
    ) {

        const list = $("recommendations-list");

        if (!list) return;


        const item = makeElement(
            "article",
            "recommendation"
        );


        const icon = makeElement(

            "div",

            "recommendation-icon",

            "!"

        );


        const content =
            document.createElement("div");


        content.appendChild(

            makeElement(
                "h4",
                "",
                title
            )

        );


        content.appendChild(

            makeElement(
                "p",
                "",
                description
            )

        );


        content.appendChild(

            makeElement(

                "span",

                `status ${status}`,

                status === "restricted"

                    ? "Verification Required"

                    : "Review Recommended"

            )

        );


        item.appendChild(icon);

        item.appendChild(content);

        list.appendChild(item);

    }


    // ==========================================
    // DEVICE RECOMMENDATIONS
    // ==========================================

    function renderRecommendations(report) {

        const list = $("recommendations-list");

        if (!list) return;

        clear(list);


        const restricted = securityControls.filter(

            (control) =>
                control.status.category === "restricted"

        );


        restricted.forEach((control) => {

            addRecommendation(

                `Verify ${humanName(control.name)}`,

                "The assessment could not verify this " +
                "security control. Review the collection " +
                "details and rerun with approved " +
                "administrator privileges if appropriate.",

                "restricted"

            );

        });


        // Software updates.

        const softwareModule = getModule(
            report,
            "Software Assessment"
        );


        const software = getModuleData(
            report,
            "Software Assessment"
        );


        const updates = object(
            software.AvailableUpdates
        );


        const updateItems = getUpdateItems(
            software
        );


        const updateCount = countFrom(

            updates,

            updateItems,

            "Count",

            "TotalCount"

        );


        if (

            isCompleted(softwareModule) &&

            collectionAvailable(updates, updateItems) &&

            updateCount > 0

        ) {

            addRecommendation(

                `Review ${updateCount} available software update(s)`,

                "Confirm application compatibility and " +
                "verify the publisher or trusted package " +
                "source before updating. Endpoint360 " +
                "has not installed any updates.",

                "attention"

            );

        }


        // Windows updates.

        const windowsModule = getModule(
            report,
            "Windows Updates"
        );


        const windowsData = getModuleData(
            report,
            "Windows Updates"
        );


        const windowsPending = object(
            windowsData.PendingUpdates
        );


        const windowsRestart = object(
            windowsData.RestartRequired
        );


        if (

            isCompleted(windowsModule) &&

            windowsPending.Status === "Collected" &&

            Number(windowsPending.Count) > 0

        ) {

            addRecommendation(

                `Review ${windowsPending.Count} pending Windows update(s)`,

                "Review the pending operating system " +
                "updates, their applicability and an " +
                "approved maintenance window before installation.",

                "attention"

            );

        }


        // Windows restart.

        if (

            isCompleted(windowsModule) &&

            (

                windowsRestart.Status === "Collected" ||

                windowsRestart.Status === "Partial"

            ) &&

            windowsRestart.Required === true

        ) {

            addRecommendation(

                "Review pending Windows restart",

                "Windows restart indicators were detected. " +
                "Confirm whether a restart is required and " +
                "schedule it through the approved change process.",

                "attention"

            );

        }


        // Failed Windows security evidence collection.

        const failed = securityControls.filter(

            (control) =>
                control.status.type === "failed"

        );


        failed.forEach((control) => {

            addRecommendation(

                `Investigate ${humanName(control.name)} collection`,

                "This check returned a collection failure. " +
                "Investigate the error before making " +
                "a security decision.",

                "attention"

            );

        });


        // Incomplete assessment modules.

        const modules = object(report.Modules);


        Object.entries(modules).forEach(
            ([name, module]) => {

                if (!isCompleted(object(module))) {

                    addRecommendation(

                        `Review ${name} assessment`,

                        "This assessment module did not " +
                        "complete successfully. Review its " +
                        "collection status before relying " +
                        "on the available evidence.",

                        "attention"

                    );

                }

            }
        );


        if (!list.children.length) {

            list.appendChild(

                makeElement(

                    "p",

                    "small-label",

                    "No follow-up recommendations were " +
                    "generated from the currently supported " +
                    "assessment checks. This does not " +
                    "establish compliance."

                )

            );

        }

    }


    // ==========================================
    // JSON REPORT DOWNLOAD
    // ==========================================

    function downloadJSON() {

        if (!currentReport) return;


        const content = JSON.stringify(

            currentReport,

            null,

            2

        );


        const blob = new Blob(

            [content],

            {
                type: "application/json"
            }

        );


        const url = URL.createObjectURL(blob);


        const link = document.createElement("a");


        const computer = String(

            currentReport.ComputerName || "Endpoint"

        ).replace(

            /[^a-zA-Z0-9_-]/g,

            "_"

        );


        link.href = url;


        link.download =
            `${computer}-Endpoint360-Assessment.json`;


        document.body.appendChild(link);


        link.click();


        link.remove();


        setTimeout(

            () => URL.revokeObjectURL(url),

            1000

        );

    }


    // ==========================================
    // DASHBOARD INTERACTIONS
    // ==========================================

    function setupInteractions() {

        const securityFilter = $(
            "security-filter"
        );


        if (securityFilter) {

            securityFilter.addEventListener(

                "change",

                renderSecurity

            );

        }


        const softwareSearch = $(
            "software-search"
        );


        if (softwareSearch) {

            softwareSearch.addEventListener(

                "input",

                renderSoftware

            );

        }


        const windowsHistoryFilter = $(
            "windows-history-filter"
        );


        if (windowsHistoryFilter) {

            windowsHistoryFilter.addEventListener(

                "change",

                renderWindowsHistory

            );

        }


        const download = $(
            "download-json"
        );


        if (download) {

            download.addEventListener(

                "click",

                downloadJSON

            );

        }

    }


    // ==========================================
    // ASSESSMENT REPORT VALIDATION
    // ==========================================

    function validateAssessment(report) {

        if (

            !report ||

            typeof report !== "object" ||

            Array.isArray(report)

        ) {

            throw new Error(
                "Invalid assessment report."
            );

        }


        if (
            report.Product !== "Nanobricks Endpoint360"
        ) {

            throw new Error(
                "Unexpected assessment product."
            );

        }


        if (

            typeof report.ComputerName !== "string" ||

            !report.ComputerName

        ) {

            throw new Error(
                "Assessment computer identity is missing."
            );

        }


        if (

            !report.Modules ||

            typeof report.Modules !== "object" ||

            Array.isArray(report.Modules)

        ) {

            throw new Error(
                "Assessment module evidence is missing."
            );

        }


        if (

            !report.Summary ||

            typeof report.Summary !== "object" ||

            Array.isArray(report.Summary)

        ) {

            throw new Error(
                "Assessment summary is unavailable."
            );

        }


        const summary = report.Summary;


        const counters = [

            summary.TotalModules,

            summary.CompletedModules,

            summary.FailedModules

        ];


        if (

            counters.some(

                (value) =>

                    !Number.isInteger(value) ||

                    value < 0

            )

        ) {

            throw new Error(
                "Invalid assessment module counters."
            );

        }


        if (

            summary.TotalModules <= 0 ||

            summary.CompletedModules +
            summary.FailedModules !==
            summary.TotalModules ||

            Object.keys(report.Modules).length !==
            summary.TotalModules

        ) {

            throw new Error(
                "Assessment counters are inconsistent."
            );

        }


        const completed = Object.values(
            report.Modules
        ).filter(
            (module) => isCompleted(object(module))
        ).length;


        if (
            completed !== summary.CompletedModules
        ) {

            throw new Error(
                "Assessment module status mismatch."
            );

        }


        if (

            summary.Status !== "Completed" &&

            summary.Status !== "Partial"

        ) {

            throw new Error(
                "No completed or partial assessment is available."
            );

        }


        if (

            completed === 0 ||

            (

                summary.Status === "Completed" &&

                completed !== summary.TotalModules

            ) ||

            (

                summary.Status === "Partial" &&

                completed >= summary.TotalModules

            )

        ) {

            throw new Error(
                "Assessment completion status is inconsistent."
            );

        }

    }


    // ==========================================
    // UNAVAILABLE ASSESSMENT HANDLING
    // ==========================================

    function renderUnavailable() {

        currentReport = null;

        installedApplications = [];

        securityControls = [];

        windowsHistoryEntries = [];

        windowsHistoryAvailable = false;


        setBadge(

            "data-status",

            "Assessment unavailable",

            "failed"

        );


        setBadge(

            "report-status",

            "Report unavailable",

            "failed"

        );


        setBadge(

            "windows-update-status",

            "Assessment unavailable",

            "unknown"

        );


        setBadge(

            "windows-restart-status",

            "Unknown",

            "unknown"

        );


        const fields = [

            "module-count",
            "application-count",
            "update-count",
            "restricted-count",
            "computer-name",
            "operating-system",
            "processor",
            "ram",
            "drive-count",
            "assessment-time",
            "windows-pending-count",
            "windows-history-count",
            "windows-last-success",
            "windows-restart-value",
            "windows-restart-detail",
            "windows-indicator-count",
            "windows-checked-count"

        ];


        fields.forEach(

            (id) => setText(
                id,
                "Not available"
            )

        );


        const message =

            "Could not load the latest saved assessment. " +
            "Verify that the dashboard server is running " +
            "and a valid assessment report is available.";


        [

            "module-chart",

            "security-chart"

        ].forEach((id) => {

            const container = $(id);

            if (!container) return;

            clear(container);

            container.appendChild(

                makeElement(

                    "p",

                    "chart-empty",

                    message

                )

            );

        });


        emptyTable(
            "storage-table-body",
            4,
            message
        );


        emptyTable(
            "security-table-body",
            3,
            message
        );


        emptyTable(
            "software-table-body",
            3,
            message
        );


        emptyTable(
            "updates-table-body",
            4,
            message
        );


        emptyTable(
            "windows-pending-table",
            5,
            message
        );


        emptyTable(
            "windows-history-table",
            4,
            message
        );


        const indicators = $(
            "windows-indicator-list"
        );


        if (indicators) {

            indicators.replaceChildren(

                makeElement(
                    "p",
                    "small-label",
                    "Restart evidence unavailable"
                )

            );

        }


        clear(
            $("windows-restart-errors")
        );


        const recommendations = $(
            "recommendations-list"
        );


        if (recommendations) {

            recommendations.replaceChildren(

                makeElement(
                    "p",
                    "small-label",
                    "Assessment recommendations unavailable."
                )

            );

        }


        const download = $(
            "download-json"
        );


        if (download) {

            download.disabled = true;

        }

    }


    // ==========================================
    // LOAD ASSESSMENT API
    // ==========================================

    async function loadAssessment() {

        setBadge(

            "data-status",

            "Loading assessment...",

            "attention"

        );


        try {

            const response = await fetch(

                API_URL,

                {
                    cache: "no-store"
                }

            );


            if (!response.ok) {

                throw new Error(

                    `Assessment API returned HTTP ${response.status}`

                );

            }


            const report = await response.json();


            validateAssessment(report);


            currentReport = report;


            // Windows security evidence.

            const securityModule = getModule(
                report,
                "Windows Security"
            );


            const security = getModuleData(
                report,
                "Windows Security"
            );


            securityControls =

                isCompleted(securityModule)

                    ? normalizeSecurity(security)

                    : [];


            // Installed software evidence.

            const softwareModule = getModule(
                report,
                "Software Assessment"
            );


            const software = getModuleData(
                report,
                "Software Assessment"
            );


            installedApplications =

                isCompleted(softwareModule)

                    ? getInstalledItems(software)

                    : [];


            // Render all workspaces.

            renderOverview(report);

            renderDevice(report);

            renderSecurity();

            renderSoftware();

            renderUpdates(report);

            renderWindowsUpdates(report);

            renderRecommendations(report);


            // Report completion status.

            const partial =
                report.Summary.Status === "Partial";


            setBadge(

                "data-status",

                partial

                    ? "Partial assessment loaded"

                    : "Latest saved assessment loaded",

                partial

                    ? "attention"

                    : "collected"

            );


            setBadge(

                "report-status",

                partial

                    ? "Partial Report Available"

                    : "Report Available",

                partial

                    ? "attention"

                    : "collected"

            );


            const download = $(
                "download-json"
            );


            if (download) {

                download.disabled = false;

            }


            console.info(

                "Nanobricks Endpoint360",

                "Assessment loaded:",

                report.ComputerName

            );


            console.info(

                "Endpoint360 assessment summary:",

                {

                    status: report.Summary.Status,

                    completedModules:
                        report.Summary.CompletedModules,

                    totalModules:
                        report.Summary.TotalModules,

                    failedModules:
                        report.Summary.FailedModules

                }

            );

        } catch (error) {

            console.error(

                "Endpoint360 report loading failed:",

                error

            );


            renderUnavailable();

        }

    }


    // ==========================================
    // APPLICATION INITIALIZATION
    // ==========================================

    setupNavigation();

    setupInteractions();

    loadAssessment();

});
