"use strict";

/* =========================================================
   AUTONOMOUS THREAT HUNTING SYSTEM
   DASHBOARD.JS - PART 1
========================================================= */

let severityChart = null;
let topIpsChart = null;
let liveThreatChart = null;

let liveThreatHistory = [];
let liveThreatLabels = [];
let liveThreatSeen = new Set();
let liveThreatFirstLoad = true;

let liveRefreshTimer = null;
let liveRefreshInProgress = false;

/* SAFE NUMBER */
function safeNumber(value) {
    const number = Number(value);
    return Number.isFinite(number) ? number : 0;
}

/* GET ELEMENT */
function getElement(id) {
    return document.getElementById(id);
}

/* SET TEXT */
function setText(id, value) {
    const element = getElement(id);
    if (element) element.textContent = value;
}

/* ESCAPE HTML */
function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = value ?? "";
    return div.innerHTML;
}

/* THEME */
function initializeTheme() {
    const themeToggle = getElement("themeToggle");
    const themeIcon = getElement("themeIcon");
    const themeText = getElement("themeText");

    function applyTheme(theme) {
        const dark = theme === "dark";

        document.body.classList.toggle("dark-mode", dark);

        if (themeIcon) {
            themeIcon.className = dark
                ? "fa-solid fa-sun"
                : "fa-solid fa-moon";
        }

        if (themeText) {
            themeText.textContent = dark
                ? "Light Mode"
                : "Dark Mode";
        }
    }

    applyTheme(localStorage.getItem("ath-theme") || "light");

    if (themeToggle && !themeToggle.dataset.themeReady) {
        themeToggle.dataset.themeReady = "true";

        themeToggle.addEventListener("click", function () {
            const dark = document.body.classList.contains("dark-mode");
            const newTheme = dark ? "light" : "dark";

            localStorage.setItem("ath-theme", newTheme);
            applyTheme(newTheme);
        });
    }
}

/* THREAT OVERVIEW */
function updateThreatOverview(data) {
    const critical = safeNumber(data.critical);
    const high = safeNumber(data.high);
    const medium = safeNumber(data.medium);
    const low = safeNumber(data.low);

    setText("tiCritical", critical);
    setText("tiHigh", high);
    setText("tiMedium", medium);
    setText("tiLow", low);

    updateSeverityBars(low, medium, high, critical);
}

/* SEVERITY BARS */
function updateSeverityBars(low, medium, high, critical) {
    const values = [low, medium, high, critical];
    const maximum = Math.max(...values, 0);

    ["Low", "Medium", "High", "Critical"].forEach(
        function (severity, index) {
            const value = safeNumber(values[index]);

            setText("severity" + severity, value);

            const bar = getElement("severity" + severity + "Bar");

            if (bar) {
                const percentage = maximum > 0
                    ? (value / maximum) * 100
                    : 0;

                bar.style.width =
                    Math.max(0, Math.min(100, percentage)) + "%";
            }
        }
    );

    if (severityChart) {
        severityChart.data.datasets[0].data = [
            critical, high, medium, low
        ];
        severityChart.update("none");
    }
}

/* SYSTEM METRICS */
function updateSystemMetrics(data) {
    setText("tiTotalThreats", safeNumber(data.total));
    setText("tiOpenThreats", safeNumber(data.open));
    setText("tiCorrelated", safeNumber(data.correlated));
    setText("tiLlmAnalyzed", safeNumber(data.llmAnalyzed));
    setText("tiMitreMapped", safeNumber(data.mitreMapped));
}

/* DETECTION CONFIDENCE */
function updateConfidence(value) {
    let confidence = safeNumber(value);
    confidence = Math.max(0, Math.min(100, confidence));

    setText("tiConfidence", Math.round(confidence) + "%");

    const ring = getElement("confidenceRing");

    if (ring) {
        ring.style.setProperty("--confidence", confidence + "%");
    }
}

/* SUSPICIOUS IPS */
function updateSuspiciousIps(items) {
    const tbody = getElement("suspiciousIpRows");
    if (!tbody) return;

    tbody.innerHTML = "";

    if (!Array.isArray(items) || items.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="3" class="ti-empty">
                    No suspicious IPs detected
                </td>
            </tr>`;
        return;
    }

    items.slice(0, 5).forEach(function (item) {
        const row = document.createElement("tr");

        const ip = item.ip ?? item.address ?? "-";
        const events = safeNumber(item.events ?? item.count);
        const risk = String(item.risk ?? "HIGH");

        const ipCell = document.createElement("td");
        const code = document.createElement("code");
        code.textContent = ip;
        ipCell.appendChild(code);

        const eventsCell = document.createElement("td");
        eventsCell.textContent = events;

        const riskCell = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = "risk-badge " + risk.toLowerCase();
        badge.textContent = risk;
        riskCell.appendChild(badge);

        row.append(ipCell, eventsCell, riskCell);
        tbody.appendChild(row);
    });

    if (topIpsChart) {
        topIpsChart.data.labels = items.slice(0, 5).map(
            item => item.ip ?? item.address ?? "-"
        );
        topIpsChart.data.datasets[0].data = items.slice(0, 5).map(
            item => safeNumber(item.events ?? item.count)
        );
        topIpsChart.update("none");
    }
}

/* AUTOMATED RESPONSE LIST */
function updateResponseList(items) {
    const container = getElement("responseList");
    if (!container) return;

    if (container.dataset.actionsReady === "true") {
        return;
    }

    container.innerHTML = "";

    if (!Array.isArray(items) || items.length === 0) {
        const empty = document.createElement("div");
        empty.className = "ti-empty";
        empty.textContent = "No recent alerts";
        container.appendChild(empty);
        return;
    }

    items.slice(0, 5).forEach(function (item) {
        const wrapper = document.createElement("div");
        wrapper.className = "response-item";

        const main = document.createElement("div");
        main.className = "response-main";

        const title = document.createElement("strong");
        title.textContent = item.title ?? "Threat detected";

        const time = document.createElement("small");
        time.textContent =
            item.time ?? item.created_at ?? "--:--:--";

        const severity = document.createElement("span");
        const severityValue = String(item.severity ?? "MEDIUM");

        severity.className =
            "severity-badge " + severityValue.toLowerCase();
        severity.textContent = severityValue;

        main.append(title, time);
        wrapper.append(main, severity);
        container.appendChild(wrapper);
    });
}

/* =========================================================
   LIVE THREAT CHART
========================================================= */

function createLiveThreatChart() {
    const canvas = getElement("liveThreatChart");

    if (!canvas || typeof Chart === "undefined" || liveThreatChart) {
        return;
    }

    liveThreatChart = new Chart(canvas.getContext("2d"), {
        type: "line",
        data: {
            labels: liveThreatLabels,
            datasets: [{
                label: "Threats",
                data: liveThreatHistory,
                borderWidth: 2,
                tension: 0.35,
                fill: true,
                pointRadius: 2,
                pointHoverRadius: 5
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: { duration: 300 },
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    grid: { display: false },
                    ticks: { maxTicksLimit: 8 }
                },
                y: {
                    beginAtZero: true,
                    ticks: { precision: 0 }
                }
            }
        }
    });
}

function addLiveThreatPoint(total, time = new Date()) {
    const label = time.toLocaleTimeString("en-IN", {
        timeZone: "Asia/Kolkata",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
    });

    liveThreatLabels.push(label);
    liveThreatHistory.push(safeNumber(total));

    while (liveThreatHistory.length > 20) {
        liveThreatHistory.shift();
        liveThreatLabels.shift();
    }
}

function renderLiveThreatChart() {
    if (liveThreatChart) {
        liveThreatChart.data.labels = liveThreatLabels;
        liveThreatChart.data.datasets[0].data = liveThreatHistory;
        liveThreatChart.update("none");
    }

    const empty = getElement("liveThreatEmpty");

    if (empty) {
        empty.style.display =
            liveThreatHistory.length === 0 ? "block" : "none";
    }
}

/* =========================================================
   EXTRACT DASHBOARD DATA FROM PAGE
========================================================= */

function extractDashboardData(documentObject) {
    function readValue(id) {
        const element = documentObject.getElementById(id);
        if (!element) return 0;

        const value = parseFloat(
            String(element.textContent).replace(/[^\d.-]/g, "")
        );

        return Number.isFinite(value) ? value : 0;
    }

    const suspiciousIps = [];

    documentObject.querySelectorAll("#suspiciousIpRows tr").forEach(function (row) {
        const cells = row.querySelectorAll("td");
        if (cells.length < 2) return;

        const ip = cells[0].textContent.trim();
        if (!ip || /no suspicious ips/i.test(ip)) return;

        suspiciousIps.push({
            ip: ip,
            events: safeNumber(cells[1].textContent),
            risk: cells.length >= 3 ? cells[2].textContent.trim() : "Unknown"
        });
    });

    const responses = [];

    documentObject.querySelectorAll("#responseList .response-item").forEach(function (node) {
        responses.push({
            title: node.querySelector(".response-main strong")?.textContent.trim() || "Threat detected",
            time: node.querySelector(".response-main small")?.textContent.trim() || "--:--:--",
            severity: node.querySelector(".severity-badge")?.textContent.trim() || "MEDIUM"
        });
    });

    return {
        critical: readValue("tiCritical"),
        high: readValue("tiHigh"),
        medium: readValue("tiMedium"),
        low: readValue("tiLow"),
        total: readValue("tiTotalThreats"),
        open: readValue("tiOpenThreats"),
        correlated: readValue("tiCorrelated"),
        llmAnalyzed: readValue("tiLlmAnalyzed"),
        mitreMapped: readValue("tiMitreMapped"),
        confidence: readValue("tiConfidence"),
        suspiciousIps: suspiciousIps,
        responses: responses
    };
}

/* Refresh dashboard metrics */
async function refreshDashboardMetrics() {
    const response = await fetch(window.location.href, {
        method: "GET",
        credentials: "same-origin",
        headers: {
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "text/html"
        },
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error("Dashboard request failed: " + response.status);
    }

    const html = await response.text();
    const parsed = new DOMParser().parseFromString(html, "text/html");

    updateDashboard(extractDashboardData(parsed));
}

/* Add newly detected event */
function addLiveThreatEvent(event) {
    const detectedAt = event.detected_at || event.detected_at_utc || "";

    const key = [
        detectedAt,
        event.title || event.threat_type || "",
        event.source_ip || "",
        event.destination_ip || ""
    ].join("|");

    if (liveThreatSeen.has(key)) return false;

    liveThreatSeen.add(key);

    const date = detectedAt ? new Date(detectedAt) : new Date();

    const label = Number.isNaN(date.getTime())
        ? new Date().toLocaleTimeString("en-IN", {
            timeZone: "Asia/Kolkata"
        })
        : date.toLocaleTimeString("en-IN", {
            timeZone: "Asia/Kolkata",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit"
        });

    liveThreatLabels.push(label);
    liveThreatHistory.push(1);

    while (liveThreatHistory.length > 20) {
        liveThreatHistory.shift();
        liveThreatLabels.shift();
    }

    return true;
}

/* RENDER LIVE CHART */
function renderLiveThreatChart() {
    if (liveThreatChart) {
        liveThreatChart.data.labels = liveThreatLabels;
        liveThreatChart.data.datasets[0].data = liveThreatHistory;
        liveThreatChart.update("none");
    }

    const empty = getElement("liveThreatEmpty");

    if (empty) {
        empty.style.display =
            liveThreatHistory.length ? "none" : "block";
    }
}

/* LIVE STATUS */
function setLiveStatus(connected, message) {
    const status = getElement("liveThreatStatus");
    if (status) status.textContent = message;

    const dot = document.querySelector(".live-dot");

    if (dot) {
        dot.style.backgroundColor =
            connected ? "#22c55e" : "#ef4444";

        dot.style.boxShadow =
            connected ? "0 0 8px #22c55e" : "0 0 8px #ef4444";
    }
}

/* FETCH LIVE THREATS */
async function loadLiveThreatEvents() {
    const response = await fetch("/api/live/threats?limit=25", {
        method: "GET",
        credentials: "same-origin",
        headers: {
            "Accept": "application/json"
        },
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error(
            "Live threats API returned HTTP " + response.status
        );
    }

    const result = await response.json();

    if (!result.success || !Array.isArray(result.data)) {
        throw new Error(
            result.message || "Invalid live threats API response."
        );
    }

    const events = result.data.slice().reverse();

    if (liveThreatFirstLoad) {
        events.slice(-20).forEach(addLiveThreatEvent);
        liveThreatFirstLoad = false;
    } else {
        events.forEach(addLiveThreatEvent);
    }

    renderLiveThreatChart();

    const now = new Date().toLocaleTimeString("en-IN", {
        timeZone: "Asia/Kolkata",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
    });

    setLiveStatus(
        true,
        "Live monitoring connected · Last checked " + now + " IST"
    );
}

/* REFRESH LIVE DATA */
async function refreshLiveData() {
    if (liveRefreshInProgress) return;

    liveRefreshInProgress = true;

    try {
        await Promise.all([
            refreshDashboardMetrics(),
            loadLiveThreatEvents()
        ]);
    } catch (error) {
        console.error("Live dashboard refresh error:", error);

        setLiveStatus(
            false,
            "Live monitoring connection failed · " + error.message
        );
    } finally {
        liveRefreshInProgress = false;
    }
}

/* START LIVE MONITORING */
async function startLiveMonitoring() {
    stopLiveMonitoring();

    try {
        const response = await fetch("/api/live/start", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Accept": "application/json",
                "Content-Type": "application/json"
            },
            body: "{}"
        });

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(
                result.message || "Unable to start live monitoring."
            );
        }

        setLiveStatus(
            true,
            "Live monitor started · checking every 5 seconds"
        );

        await refreshLiveData();

        liveRefreshTimer = window.setInterval(
            refreshLiveData,
            5000
        );

    } catch (error) {
        console.error("Live monitor start error:", error);

        setLiveStatus(
            false,
            "Unable to start live monitoring · " + error.message
        );
    }
}

/* STOP LIVE MONITORING */
function stopLiveMonitoring() {
    if (liveRefreshTimer !== null) {
        clearInterval(liveRefreshTimer);
        liveRefreshTimer = null;
    }
}
/* =========================================================
   UPDATE DASHBOARD
========================================================= */

function updateDashboard(data) {
    updateThreatOverview(data);
    updateSystemMetrics(data);
    updateConfidence(data.confidence);
    updateSuspiciousIps(data.suspiciousIps);
    updateResponseList(data.responses);
}

/* =========================================================
   SECURITY DETAILS
========================================================= */

function getSecurityTitle(type) {
    const titles = {
        threat: "All Threats",
        open: "Open Threats",
        critical: "Critical Threats",
        failed: "Failed Login Attempts",
        login: "Failed Login Attempts",
        suspicious: "Suspicious Logins",
        brute_force: "Brute Force Attacks",
        port_scan: "Port Scan Activity",
        sql_injection: "SQL Injection Attempts",
        command_injection: "Command Injection Attempts",
        privilege_escalation: "Privilege Escalation",
        malware: "Malware Detections",
        suspicious_ip: "Suspicious IP Activity",
        threat_intelligence: "Threat Intelligence Matches"
    };

    return titles[type] || "Security Details";
}

async function openSecurityDetails(type) {
    const modalElement = getElement("securityDetailsModal");

    if (!modalElement) return;

    const title = getElement("securityDetailsTitle");
    const body = getElement("securityDetailsBody");

    if (title) {
        title.textContent = getSecurityTitle(type);
    }

    if (body) {
        body.innerHTML = `
            <tr>
                <td colspan="5" class="details-empty">
                    Loading security details...
                </td>
            </tr>`;
    }

    if (!window.bootstrap?.Modal) {
        console.error("Bootstrap Modal is not loaded.");
        return;
    }

    window.bootstrap.Modal
        .getOrCreateInstance(modalElement)
        .show();

    try {
        const response = await fetch(
            "/api/threats/details?type=" +
            encodeURIComponent(type),
            {
                method: "GET",
                credentials: "same-origin",
                headers: {
                    "Accept": "application/json"
                },
                cache: "no-store"
            }
        );

        if (!response.ok) {
            throw new Error("HTTP " + response.status);
        }

        const data = await response.json();
        renderSecurityDetails(data);

    } catch (error) {
        console.error("Security details error:", error);

        if (body) {
            body.innerHTML = `
                <tr>
                    <td colspan="5" class="details-empty">
                        Security detail data is currently unavailable.
                    </td>
                </tr>`;
        }
    }
}

function renderSecurityDetails(data) {
    const body = getElement("securityDetailsBody");

    if (!body) return;

    const items = Array.isArray(data)
        ? data
        : (Array.isArray(data.threats) ? data.threats : []);

    setText("detailTotal", items.length);

    setText(
        "detailOpen",
        items.filter(item =>
            String(item.status || "").toLowerCase() === "open"
        ).length
    );

    setText(
        "detailCritical",
        items.filter(item =>
            String(item.severity || "").toLowerCase() === "critical"
        ).length
    );

    body.innerHTML = "";

    if (items.length === 0) {
        body.innerHTML = `
            <tr>
                <td colspan="5" class="details-empty">
                    No security events found.
                </td>
            </tr>`;
        return;
    }

    items.forEach(function (item) {
        const row = document.createElement("tr");

        const values = [
            item.title ?? item.name ?? "Security Event",
            item.severity ?? "Unknown",
            item.source_ip ?? item.ip ?? item.source ?? "-",
            item.status ?? "-",
            item.created_at ?? item.created ?? "-"
        ];

        values.forEach(function (value) {
            const cell = document.createElement("td");
            cell.textContent = value ?? "-";
            row.appendChild(cell);
        });

        body.appendChild(row);
    });
}

/* =========================================================
   AUTHORIZED USERS
========================================================= */

async function loadAuthorizedUsers() {
    const table = getElement("authorizedUsersTable");
    const countElement = getElement("authorizedUserCount");

    if (!table) return;

    try {
        const response = await fetch(
            "/auth/authorized-users",
            {
                method: "GET",
                credentials: "same-origin",
                headers: {
                    "Accept": "application/json"
                },
                cache: "no-store"
            }
        );

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(
                result.message ||
                "Unable to load authorized users."
            );
        }

        const users = Array.isArray(result.users)
            ? result.users
            : [];

        if (countElement) {
            countElement.textContent = users.length;
        }

        table.innerHTML = "";

        if (users.length === 0) {
            table.innerHTML = `
                <tr>
                    <td colspan="4" class="text-center">
                        No authorized users found.
                    </td>
                </tr>`;
            return;
        }

        users.forEach(function (user) {
            const row = document.createElement("tr");

            const nameCell = document.createElement("td");
            nameCell.textContent =
                user.name || user.username || "User";

            const emailCell = document.createElement("td");
            emailCell.textContent = user.email || "-";

            const roleCell = document.createElement("td");
            roleCell.textContent = user.role || "User";

            const actionCell = document.createElement("td");

            const removeButton = document.createElement("button");
            removeButton.type = "button";
            removeButton.className = "btn btn-sm btn-danger";
            removeButton.textContent = "Remove";

            removeButton.addEventListener("click", function () {
                removeAuthorizedUser(user.email);
            });

            actionCell.appendChild(removeButton);

            row.append(
                nameCell,
                emailCell,
                roleCell,
                actionCell
            );

            table.appendChild(row);
        });

    } catch (error) {
        console.error("Authorized users error:", error);

        table.innerHTML = `
            <tr>
                <td colspan="4" class="text-center">
                    Unable to load authorized users.
                </td>
            </tr>`;
    }
}

/* REMOVE AUTHORIZED USER */

async function removeAuthorizedUser(email) {
    if (!email) return;

    const confirmed = window.confirm(
        "Are you sure you want to remove " + email + "?"
    );

    if (!confirmed) return;

    try {
        const response = await fetch(
            "/auth/authorized-users/" +
            encodeURIComponent(email),
            {
                method: "DELETE",
                credentials: "same-origin",
                headers: {
                    "Accept": "application/json"
                }
            }
        );

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(
                result.message || "Unable to remove user."
            );
        }

        alert("Authorized user removed successfully.");

        await loadAuthorizedUsers();

    } catch (error) {
        console.error("Remove user error:", error);
        alert(error.message);
    }
}
/* =========================================================
   SIDEBAR INITIALIZATION
========================================================= */

function initializeSidebar() {
    const sidebarToggle = getElement("sidebarToggle");
    const sidebar = getElement("sidebar");
    const overlay = getElement("sidebarOverlay");

    if (!sidebarToggle || !sidebar) return;

    function toggleSidebar() {
        sidebar.classList.toggle("active");

        if (overlay) {
            overlay.classList.toggle("active");
        }
    }

    sidebarToggle.addEventListener("click", toggleSidebar);

    if (overlay) {
        overlay.addEventListener("click", function () {
            sidebar.classList.remove("active");
            overlay.classList.remove("active");
        });
    }
}

/* =========================================================
   CLOCK
========================================================= */

function initializeClock() {
    const clock = getElement("dashboardClock");

    if (!clock) return;

    function updateClock() {
        clock.textContent = new Date().toLocaleString("en-IN", {
            timeZone: "Asia/Kolkata",
            dateStyle: "medium",
            timeStyle: "medium"
        });
    }

    updateClock();
    setInterval(updateClock, 1000);
}

/* =========================================================
   KEYBOARD ACCESS
========================================================= */

function initializeKeyboardAccess() {
    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
            const sidebar = getElement("sidebar");
            const overlay = getElement("sidebarOverlay");

            if (sidebar) sidebar.classList.remove("active");
            if (overlay) overlay.classList.remove("active");
        }
    });
}

/* =========================================================
   SMOOTH NAVIGATION
========================================================= */

function initializeSmoothNavigation() {
    document.querySelectorAll('a[href^="#"]').forEach(function (link) {
        link.addEventListener("click", function (event) {
            const targetId = this.getAttribute("href");

            if (!targetId || targetId === "#") return;

            const target = document.querySelector(targetId);

            if (target) {
                event.preventDefault();

                target.scrollIntoView({
                    behavior: "smooth",
                    block: "start"
                });
            }
        });
    });
}

/* =========================================================
   CHART INITIALIZATION
========================================================= */

function initializeCharts() {
    if (typeof Chart === "undefined") {
        console.warn("Chart.js is not loaded.");
        return;
    }

    const severityCanvas = getElement("severityChart");

    if (severityCanvas && !severityChart) {
        severityChart = new Chart(
            severityCanvas.getContext("2d"),
            {
                type: "doughnut",
                data: {
                    labels: [
                        "Critical",
                        "High",
                        "Medium",
                        "Low"
                    ],
                    datasets: [{
                        data: [0, 0, 0, 0],
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: "70%",
                    plugins: {
                        legend: {
                            position: "bottom"
                        }
                    }
                }
            }
        );
    }

    const topIpCanvas = getElement("topIpsChart");

    if (topIpCanvas && !topIpsChart) {
        const rows = Array.from(
            document.querySelectorAll("#suspiciousIpRows tr")
        );

        const labels = [];
        const values = [];

        rows.forEach(function (row) {
            const cells = row.querySelectorAll("td");

            if (cells.length >= 2) {
                labels.push(cells[0].textContent.trim());
                values.push(safeNumber(cells[1].textContent));
            }
        });

        topIpsChart = new Chart(
            topIpCanvas.getContext("2d"),
            {
                type: "bar",
                data: {
                    labels: labels,
                    datasets: [{
                        label: "Events",
                        data: values,
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            display: false
                        }
                    },
                    scales: {
                        y: {
                            beginAtZero: true,
                            ticks: {
                                precision: 0
                            }
                        }
                    }
                }
            }
        );
    }

    createLiveThreatChart();
}

/* =========================================================
   LIVE MONITORING INITIALIZATION
========================================================= */

function initializeLiveMonitoring() {
    const refreshButton = getElement("refreshDashboard");

    if (refreshButton && !refreshButton.dataset.refreshReady) {
        refreshButton.dataset.refreshReady = "true";

        refreshButton.addEventListener("click", function () {
            refreshLiveData();
        });
    }

    startLiveMonitoring();
}
/* =========================================================
   API ENDPOINTS
========================================================= */

const API = {
    recent: "/api/threats/recent?limit=20",

    details: function (id) {
        return "/api/threats/" + encodeURIComponent(id);
    },

    status: function (id) {
        return "/api/threats/" +
            encodeURIComponent(id) +
            "/status";
    }
};

/* =========================================================
   LOAD RECENT THREATS
========================================================= */

async function loadRecentThreats() {
    const container = getElement("recentThreatsList");

    if (!container) return;

    try {
        const response = await fetch(API.recent, {
            method: "GET",
            credentials: "same-origin",
            headers: {
                "Accept": "application/json"
            },
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Unable to load threats.");
        }

        const result = await response.json();

        if (!result.success) {
            throw new Error(result.message || "Threat loading failed.");
        }

        const threats = Array.isArray(result.data)
            ? result.data
            : [];

        renderRecentThreats(threats);

    } catch (error) {
        console.error("Recent threats error:", error);

        container.innerHTML = `
            <div class="empty-threats">
                Unable to load recent threats.
            </div>
        `;
    }
}

/* =========================================================
   RENDER RECENT THREATS
========================================================= */

function renderRecentThreats(threats) {
    const container = getElement("recentThreatsList");

    if (!container) return;

    container.innerHTML = "";

    if (!Array.isArray(threats) || threats.length === 0) {
        container.innerHTML = `
            <div class="empty-threats">
                <i class="fas fa-shield-alt"></i>
                <h4>No Recent Threats</h4>
                <p>No security threats are currently available.</p>
            </div>
        `;
        return;
    }

    threats.forEach(function (threat) {
        const card = document.createElement("div");

        card.className = "threat-card";
        card.dataset.threatId = threat.id;

        const heading = document.createElement("h4");
        heading.textContent =
            threat.title || threat.name || "Security Threat";

        const severity = document.createElement("span");

        severity.className =
            "severity-badge " +
            String(threat.severity || "medium").toLowerCase();

        severity.textContent = threat.severity || "Medium";

        const status = document.createElement("span");
        status.className = "threat-status";
        status.textContent = threat.status || "OPEN";

        const description = document.createElement("p");
        description.textContent =
            threat.description || "No description available.";

        const actions = document.createElement("div");
        actions.className = "threat-actions";

        const viewButton = document.createElement("button");
        viewButton.type = "button";
        viewButton.textContent = "View";
        viewButton.addEventListener("click", function () {
            viewThreat(threat.id);
        });

        const investigateButton = document.createElement("button");
        investigateButton.type = "button";
        investigateButton.textContent = "Investigate";
        investigateButton.addEventListener("click", function () {
            updateThreatStatus(threat.id, "INVESTIGATING");
        });

        const acknowledgeButton = document.createElement("button");
        acknowledgeButton.type = "button";
        acknowledgeButton.textContent = "Acknowledge";
        acknowledgeButton.addEventListener("click", function () {
            updateThreatStatus(threat.id, "ACKNOWLEDGED");
        });

        const resolveButton = document.createElement("button");
        resolveButton.type = "button";
        resolveButton.textContent = "Resolve";
        resolveButton.addEventListener("click", function () {
            updateThreatStatus(threat.id, "RESOLVED");
        });

        actions.append(
            viewButton,
            investigateButton,
            acknowledgeButton,
            resolveButton
        );

        card.append(
            heading,
            severity,
            status,
            description,
            actions
        );

        container.appendChild(card);
    });
}

/* =========================================================
   VIEW THREAT DETAILS
========================================================= */

async function viewThreat(id) {
    if (!id) return;

    try {
        const response = await fetch(API.details(id), {
            method: "GET",
            credentials: "same-origin",
            headers: {
                "Accept": "application/json"
            },
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Unable to retrieve threat details.");
        }

        const result = await response.json();

        if (!result.success) {
            throw new Error(result.message || "Threat not found.");
        }

        const threat = result.data;
        const modal = getElement("threatDetailsModal");

        if (!modal) {
            alert(
                "Threat: " +
                (threat.title || threat.name || "Security Threat") +
                "\nSeverity: " + (threat.severity || "Unknown") +
                "\nStatus: " + (threat.status || "Unknown")
            );
            return;
        }

        setText(
            "threatDetailsTitle",
            threat.title || threat.name || "Threat Details"
        );

        setText("threatDetailsSeverity", threat.severity || "Unknown");
        setText("threatDetailsStatus", threat.status || "Unknown");
        setText(
            "threatDetailsDescription",
            threat.description || "No description"
        );
        setText(
            "threatDetailsSourceIP",
            threat.source_ip || "Not available"
        );
        setText(
            "threatDetailsDetected",
            threat.created_at || "Not available"
        );

        if (window.bootstrap?.Modal) {
            window.bootstrap.Modal
                .getOrCreateInstance(modal)
                .show();
        }

    } catch (error) {
        console.error("View threat error:", error);
        alert(error.message || "Unable to view threat.");
    }
}

/* =========================================================
   UPDATE THREAT STATUS
========================================================= */

async function updateThreatStatus(id, status) {
    if (!id || !status) return;

    const allowedStatuses = [
        "INVESTIGATING",
        "ACKNOWLEDGED",
        "RESOLVED"
    ];

    if (!allowedStatuses.includes(status)) {
        alert("Invalid threat status.");
        return;
    }

    const confirmation = confirm(
        "Are you sure you want to change this threat status to " +
        status + "?"
    );

    if (!confirmation) return;

    try {
        const response = await fetch(API.status(id), {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json"
            },
            body: JSON.stringify({
                status: status
            })
        });

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(
                result.message || "Unable to update threat status."
            );
        }

        alert("Threat status updated to " + status + ".");

        await loadRecentThreats();
        await refreshLiveData();

    } catch (error) {
        console.error("Threat status update error:", error);

        alert(
            error.message ||
            "Unable to update threat status."
        );
    }
}

/* =========================================================
   MANUAL DASHBOARD REFRESH
========================================================= */

function manualDashboardRefresh() {
    refreshLiveData();
    loadRecentThreats();
}
/* =========================================================
   CLEAR THREATS FROM DASHBOARD
========================================================= */

async function clearThreatsFromDashboard() {
    const confirmed = confirm(
        "Do you want to clear the threat alerts from this dashboard?"
    );

    if (!confirmed) return;

    const container = getElement("recentThreatsList");

    if (container) {
        container.innerHTML = `
            <div class="empty-threats">
                Threat list cleared from dashboard view.
            </div>
        `;
    }

    /*
      This only clears the visible dashboard list.
      It does NOT delete threat records from the database.
    */

    alert("Threat list cleared from dashboard view.");
}

/* =========================================================
   REFRESH BUTTON
========================================================= */

function initializeRefreshButton() {
    const button =
        getElement("refreshDashboard") ||
        getElement("refreshBtn");

    if (!button || button.dataset.refreshReady === "true") {
        return;
    }

    button.dataset.refreshReady = "true";

    button.addEventListener("click", async function () {
        const originalText = button.textContent;

        button.disabled = true;
        button.textContent = "Refreshing...";

        try {
            await Promise.all([
                refreshLiveData(),
                loadRecentThreats()
            ]);
        } finally {
            button.disabled = false;
            button.textContent = originalText;
        }
    });
}

/* =========================================================
   INITIALIZE DASHBOARD
========================================================= */

function initializeDashboard() {
    console.log("AUTONOMOUS THREAT HUNTING SYSTEM initialized.");

    initializeTheme();
    initializeSidebar();
    initializeClock();
    initializeKeyboardAccess();
    initializeSmoothNavigation();

    initializeCharts();

    loadRecentThreats();
    loadAuthorizedUsers();

    initializeRefreshButton();

    initializeLiveMonitoring();

    console.log("Dashboard initialization completed.");
}

/* =========================================================
   CLEANUP
========================================================= */

window.addEventListener("beforeunload", function () {
    stopLiveMonitoring();
});

/* =========================================================
   START APPLICATION
========================================================= */

if (document.readyState === "loading") {
    document.addEventListener(
        "DOMContentLoaded",
        initializeDashboard
    );
} else {
    initializeDashboard();
}

/* =========================================================
   ATHS THREAT ALERTS - CONNECT TO REAL DATABASE API
========================================================= */

let athsThreatRecords = [];
let athsPinnedThreats = JSON.parse(
    localStorage.getItem("athsPinnedThreats") || "[]"
);
let athsShowPinnedOnly = false;

function athsElement(id) {
    return document.getElementById(id);
}

function athsEscape(value) {
    const element = document.createElement("span");
    element.textContent = value == null ? "" : String(value);
    return element.innerHTML;
}

function athsPriority(severity) {
    const value = String(severity || "").toUpperCase();

    if (value === "CRITICAL" || value === "HIGH") return "P1";
    if (value === "MEDIUM") return "P2";
    return "P3";
}

function athsDateValue(value) {
    if (!value) return null;

    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
}

function athsIsPinned(id) {
    return athsPinnedThreats.includes(String(id));
}

function athsSavePins() {
    localStorage.setItem(
        "athsPinnedThreats",
        JSON.stringify(athsPinnedThreats)
    );
}

function athsRenderThreats() {
    const rows = athsElement("athsAlertRows");
    const count = athsElement("athsAlertCount");

    if (!rows) {
        console.error("ATHS alert table body not found.");
        return;
    }

    const search = (
        athsElement("athsAlertSearch")?.value || ""
    ).trim().toLowerCase();

    const severity = (
        athsElement("athsSeverityFilter")?.value || ""
    ).toUpperCase();

    const status = (
        athsElement("athsStatusFilter")?.value || ""
    ).toUpperCase();

    const priority = (
        athsElement("athsPriorityFilter")?.value || ""
    ).toUpperCase();

    const dateFilter =
        athsElement("athsDateFilter")?.value || "7";

    const cutoff = dateFilter === "all"
        ? null
        : Date.now() - Number(dateFilter) * 86400000;

    const filtered = athsThreatRecords.filter(function (threat) {
        const title = String(threat.title || "").toLowerCase();
        const type = String(threat.threat_type || "").toLowerCase();
        const source = String(threat.source_ip || "").toLowerCase();
        const destination = String(threat.dest_ip || "").toLowerCase();

        const threatSeverity = String(
            threat.severity || "MEDIUM"
        ).toUpperCase();

        const threatStatus = String(
            threat.status || "OPEN"
        ).toUpperCase();

        const threatPriority = athsPriority(threatSeverity);

        const matchesSearch =
            !search ||
            title.includes(search) ||
            type.includes(search) ||
            source.includes(search) ||
            destination.includes(search);

        const matchesSeverity =
            !severity || severity === threatSeverity;

        const matchesStatus =
            !status || status === threatStatus;

        const matchesPriority =
            !priority || priority === threatPriority;

        const matchesPinned =
            !athsShowPinnedOnly || athsIsPinned(threat.id);

        const detectedDate = athsDateValue(threat.created_at);

        const matchesDate =
            cutoff === null ||
            (detectedDate && detectedDate.getTime() >= cutoff);

        return (
            matchesSearch &&
            matchesSeverity &&
            matchesStatus &&
            matchesPriority &&
            matchesPinned &&
            matchesDate
        );
    });

    rows.innerHTML = "";

    if (count) {
        count.textContent =
            filtered.length + " of " +
            athsThreatRecords.length + " alerts";
    }

    if (!filtered.length) {
        rows.innerHTML = `
            <tr>
                <td colspan="7" class="aths-alert-empty">
                    No matching threats found.
                </td>
            </tr>`;
        return;
    }

    filtered.forEach(function (threat) {
        const id = String(threat.id);
        const title = athsEscape(threat.title || "Threat Detected");
        const type = athsEscape(
            String(threat.threat_type || "Unknown")
                .replaceAll("_", " ")
        );

        const severityValue = String(
            threat.severity || "MEDIUM"
        ).toUpperCase();

        const statusValue = String(
            threat.status || "OPEN"
        ).toUpperCase();

        const priorityValue = athsPriority(severityValue);

        const pinned = athsIsPinned(id);

        const detected = athsDateValue(threat.created_at);

        const dateText = detected
            ? detected.toLocaleString("en-IN", {
                timeZone: "Asia/Kolkata"
            })
            : "Not available";

        const row = document.createElement("tr");

        row.innerHTML = `
            <td>#${athsEscape(id)}</td>

            <td>
                <span class="aths-alert-title">${title}</span>
                <span class="aths-alert-description">
                    ${athsEscape(threat.source_ip || "Source IP unavailable")}
                </span>
            </td>

            <td>${type}</td>

            <td>
                <span class="aths-alert-chip ${severityValue.toLowerCase()}">
                    ${athsEscape(severityValue)}
                </span>
            </td>

            <td>
                <span class="aths-alert-chip ${statusValue.toLowerCase()}">
                    ${athsEscape(statusValue)}
                </span>
            </td>

            <td>
                <span class="aths-alert-chip">
                    ${priorityValue}
                </span>
            </td>

            <td>
                <div class="aths-alert-actions">
                    <button class="aths-alert-action"
                        data-action="view" data-id="${athsEscape(id)}">
                        View
                    </button>

                    <button class="aths-alert-action"
                        data-action="investigate" data-id="${athsEscape(id)}">
                        Investigate
                    </button>

                    <button class="aths-alert-action"
                        data-action="acknowledge" data-id="${athsEscape(id)}">
                        Acknowledge
                    </button>

                    <button class="aths-alert-action"
                        data-action="resolve" data-id="${athsEscape(id)}">
                        Resolve
                    </button>

                    <button class="aths-alert-action"
                        data-action="pin" data-id="${athsEscape(id)}">
                        ${pinned ? "★ Unpin" : "☆ Pin"}
                    </button>
                </div>
            </td>
        `;

        rows.appendChild(row);
    });
}

/* LOAD REAL DATABASE THREATS */

async function athsLoadThreatAlerts() {
    const rows = athsElement("athsAlertRows");

    if (rows) {
        rows.innerHTML = `
            <tr>
                <td colspan="7" class="aths-alert-empty">
                    Loading threats from database...
                </td>
            </tr>`;
    }

    try {
        const response = await fetch("/api/threats", {
            method: "GET",
            credentials: "same-origin",
            headers: {
                "Accept": "application/json"
            },
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("HTTP " + response.status);
        }

        const result = await response.json();

        if (!result.success || !Array.isArray(result.data)) {
            throw new Error(
                result.message || "Invalid threat API response."
            );
        }

        athsThreatRecords = result.data;

        athsRenderThreats();

    } catch (error) {
        console.error("ATHS threat alerts error:", error);

        if (rows) {
            rows.innerHTML = `
                <tr>
                    <td colspan="7" class="aths-alert-empty">
                        Unable to load threats: ${athsEscape(error.message)}
                    </td>
                </tr>`;
        }

        const count = athsElement("athsAlertCount");
        if (count) count.textContent = "Alert loading failed";
    }
}

/* VIEW THREAT */

async function athsViewThreat(id) {
    try {
        const response = await fetch(
            "/api/threats/" + encodeURIComponent(id),
            {
                credentials: "same-origin",
                cache: "no-store"
            }
        );

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(result.message || "Threat not found.");
        }

        const threat = result.data;

        alert(
            "THREAT DETAILS\n\n" +
            "ID: " + threat.id + "\n" +
            "Title: " + threat.title + "\n" +
            "Type: " + threat.threat_type + "\n" +
            "Severity: " + threat.severity + "\n" +
            "Priority: " + athsPriority(threat.severity) + "\n" +
            "Status: " + threat.status + "\n" +
            "Source IP: " + (threat.source_ip || "Unavailable") + "\n" +
            "Detected: " + (threat.created_at || "Unavailable") + "\n" +
            "Confidence: " + (threat.confidence ?? 0) + "%"
        );

    } catch (error) {
        alert(error.message);
    }
}

/* UPDATE THREAT STATUS */

async function athsUpdateStatus(id, status) {
    const confirmed = confirm(
        "Change threat #" + id + " to " + status + "?"
    );

    if (!confirmed) return;

    try {
        const response = await fetch(
            "/api/threats/" + encodeURIComponent(id) + "/status",
            {
                method: "POST",
                credentials: "same-origin",
                headers: {
                    "Content-Type": "application/json",
                    "Accept": "application/json"
                },
                body: JSON.stringify({ status: status })
            }
        );

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(result.message || "Status update failed.");
        }

        alert("Threat status updated to " + status + ".");

        await athsLoadThreatAlerts();

    } catch (error) {
        console.error("Threat status update failed:", error);
        alert(error.message);
    }
}

/* PIN / UNPIN */

function athsTogglePin(id) {
    id = String(id);

    if (athsIsPinned(id)) {
        athsPinnedThreats = athsPinnedThreats.filter(
            item => item !== id
        );
    } else {
        athsPinnedThreats.push(id);
    }

    athsSavePins();
    athsRenderThreats();
}

/* TABLE ACTION EVENTS */

function athsInitializeAlertActions() {
    const rows = athsElement("athsAlertRows");
    if (!rows || rows.dataset.ready === "true") return;

    rows.dataset.ready = "true";

    rows.addEventListener("click", function (event) {
        const button = event.target.closest("button[data-action]");
        if (!button) return;

        const id = button.dataset.id;
        const action = button.dataset.action;

        if (action === "view") {
            athsViewThreat(id);
        } else if (action === "investigate") {
            athsUpdateStatus(id, "INVESTIGATING");
        } else if (action === "acknowledge") {
            athsUpdateStatus(id, "ACKNOWLEDGED");
        } else if (action === "resolve") {
            athsUpdateStatus(id, "RESOLVED");
        } else if (action === "pin") {
            athsTogglePin(id);
        }
    });
}

/* FILTER EVENTS */

function athsInitializeAlertFilters() {
    const filterIds = [
        "athsAlertSearch",
        "athsSeverityFilter",
        "athsStatusFilter",
        "athsPriorityFilter",
        "athsDateFilter"
    ];

    filterIds.forEach(function (id) {
        const element = athsElement(id);

        if (element && element.dataset.ready !== "true") {
            element.dataset.ready = "true";

            element.addEventListener(
                id === "athsAlertSearch" ? "input" : "change",
                athsRenderThreats
            );
        }
    });

    const pinned = athsElement("athsPinnedFilter");

    if (pinned && pinned.dataset.ready !== "true") {
        pinned.dataset.ready = "true";

        pinned.addEventListener("click", function () {
            athsShowPinnedOnly = !athsShowPinnedOnly;

            pinned.classList.toggle("active", athsShowPinnedOnly);
            pinned.setAttribute(
                "aria-pressed",
                String(athsShowPinnedOnly)
            );

            athsRenderThreats();
        });
    }

    const clear = athsElement("athsClearFilters");

    if (clear && clear.dataset.ready !== "true") {
        clear.dataset.ready = "true";

        clear.addEventListener("click", function () {
            filterIds.forEach(function (id) {
                const element = athsElement(id);
                if (element) {
                    element.value = id === "athsDateFilter" ? "7" : "";
                }
            });

            athsShowPinnedOnly = false;

            if (pinned) {
                pinned.classList.remove("active");
                pinned.setAttribute("aria-pressed", "false");
            }

            athsRenderThreats();
        });
    }
}

/* START ALERT MODULE */

function initializeATHSAlerts() {
    athsInitializeAlertActions();
    athsInitializeAlertFilters();
    athsLoadThreatAlerts();
}

if (document.readyState === "loading") {
    document.addEventListener(
        "DOMContentLoaded",
        initializeATHSAlerts
    );
} else {
    initializeATHSAlerts();
}

/* =========================================================
   LIVE THREAT ACTIVITY - LAST 20 UPDATES FIX
   Paste at the VERY BOTTOM of dashboard.js
========================================================= */

function createLiveThreatUpdatesContainer() {
    const panel = document.querySelector(".live-threat-panel");
    if (!panel) {
        console.error("Live threat panel not found.");
        return null;
    }

    let container = document.getElementById("liveThreatUpdates");

    if (!container) {
        container = document.createElement("div");
        container.id = "liveThreatUpdates";

        container.style.cssText = `
            margin-top: 18px;
            display: flex;
            flex-direction: column;
            gap: 10px;
            max-height: 420px;
            overflow-y: auto;
        `;

        const heading = document.createElement("h4");
        heading.textContent = "Latest Threat Events";
        heading.style.cssText = `
            margin: 10px 0;
            font-size: 15px;
            font-weight: 700;
        `;

        const chart = panel.querySelector(".live-chart-wrap");

        if (chart) {
            chart.insertAdjacentElement("afterend", heading);
            heading.insertAdjacentElement("afterend", container);
        } else {
            panel.append(heading, container);
        }
    }

    return container;
}

function renderLiveThreatUpdates(events) {
    const container = createLiveThreatUpdatesContainer();
    if (!container) return;

    container.innerHTML = "";

    if (!Array.isArray(events) || events.length === 0) {
        const empty = document.createElement("div");
        empty.textContent = "No threat activity detected yet.";
        empty.style.cssText = `
            padding: 18px;
            text-align: center;
            color: #888;
            border: 1px dashed #888;
            border-radius: 8px;
        `;
        container.appendChild(empty);
        return;
    }

    events.slice(0, 20).forEach(function (event) {
        const card = document.createElement("div");

        card.style.cssText = `
            padding: 12px;
            border: 1px solid #d1d5db;
            border-radius: 8px;
            background: var(--bs-body-bg, #fff);
            display: flex;
            flex-direction: column;
            gap: 6px;
        `;

        const title = document.createElement("strong");
        title.textContent =
            event.title || event.threat_type || "Threat Detected";

        const severity = String(
            event.severity || "MEDIUM"
        ).toUpperCase();

        const badge = document.createElement("span");
        badge.textContent = severity;
        badge.style.cssText = `
            display: inline-block;
            width: fit-content;
            padding: 3px 9px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: bold;
            color: white;
            background: ${
                severity === "CRITICAL" ? "#991b1b" :
                severity === "HIGH" ? "#dc2626" :
                severity === "MEDIUM" ? "#d97706" :
                "#16a34a"
            };
        `;

        const source = document.createElement("span");
        source.textContent =
            "Source IP: " + (event.source_ip || "Not available");

        const destination = document.createElement("span");
        destination.textContent =
            "Destination IP: " +
            (event.destination_ip || "Not available");

        const detected = document.createElement("small");
        const dateValue = event.detected_at || event.detected_at_utc;

        if (dateValue && !Number.isNaN(new Date(dateValue).getTime())) {
            detected.textContent =
                "Detected: " +
                new Date(dateValue).toLocaleString("en-IN", {
                    timeZone: "Asia/Kolkata"
                }) + " IST";
        } else {
            detected.textContent = "Detection time unavailable";
        }

        detected.style.color = "#888";

        card.append(title, badge, source, destination, detected);
        container.appendChild(card);
    });
}

/* Replace the existing live API loader */
async function loadLiveThreatEvents() {
    const response = await fetch("/api/live/threats?limit=25", {
        method: "GET",
        credentials: "same-origin",
        headers: {
            "Accept": "application/json"
        },
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error("Live threats API returned HTTP " + response.status);
    }

    const result = await response.json();

    if (!result.success || !Array.isArray(result.data)) {
        throw new Error(
            result.message || "Invalid live threats API response."
        );
    }

    // API returns newest events first.
    const events = result.data;

    // Update the last 20 event cards.
    renderLiveThreatUpdates(events);

    // Chart uses oldest-to-newest order.
    if (liveThreatFirstLoad) {
        events.slice(0, 20).reverse().forEach(addLiveThreatEvent);
        liveThreatFirstLoad = false;
    } else {
        events.slice().reverse().forEach(addLiveThreatEvent);
    }

    renderLiveThreatChart();

    const now = new Date().toLocaleTimeString("en-IN", {
        timeZone: "Asia/Kolkata",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
    });

    setLiveStatus(
        true,
        "Live monitoring connected · Last checked " + now + " IST"
    );
}

/* ==========================================
   LIVE THREAT GRAPH - FINAL FIX
========================================== */

async function ensureLiveThreatGraph() {

    // Load Chart.js if it is not already available
    if (typeof Chart === "undefined") {
        await new Promise((resolve, reject) => {
            const script = document.createElement("script");

            script.src =
                "https://cdn.jsdelivr.net/npm/chart.js";

            script.onload = resolve;
            script.onerror = () =>
                reject(new Error("Chart.js could not load"));

            document.head.appendChild(script);
        });
    }

    let canvas = document.getElementById("liveThreatChart");

    // Create canvas if missing
    if (!canvas) {
        const panel = document.querySelector(".live-threat-panel");
        if (!panel) {
            throw new Error("Live threat panel not found");
        }

        let wrap = panel.querySelector(".live-chart-wrap");

        if (!wrap) {
            wrap = document.createElement("div");
            wrap.className = "live-chart-wrap";
            panel.prepend(wrap);
        }

        canvas = document.createElement("canvas");
        canvas.id = "liveThreatChart";
        wrap.appendChild(canvas);
    }

    // Ensure chart container has height
    const wrap = canvas.parentElement;
    wrap.style.position = "relative";
    wrap.style.height = "300px";
    wrap.style.width = "100%";

    if (liveThreatChart) {
        liveThreatChart.destroy();
        liveThreatChart = null;
    }

    liveThreatChart = new Chart(canvas.getContext("2d"), {
        type: "line",

        data: {
            labels: [],
            datasets: [{
                label: "Detected Threats",
                data: [],
                borderColor: "#3b82f6",
                backgroundColor: "rgba(59,130,246,0.15)",
                borderWidth: 3,
                fill: true,
                tension: 0.35,
                pointRadius: 4,
                pointBackgroundColor: "#3b82f6"
            }]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            animation: {
                duration: 300
            },

            plugins: {
                legend: {
                    display: true,
                    position: "top"
                }
            },

            scales: {
                x: {
                    title: {
                        display: true,
                        text: "Detection Time"
                    }
                },

                y: {
                    beginAtZero: true,
                    title: {
                        display: true,
                        text: "Number of Threats"
                    },
                    ticks: {
                        precision: 0
                    }
                }
            }
        }
    });
}

/* UPDATE GRAPH FROM LIVE API */

async function loadLiveThreatEvents() {

    const response = await fetch(
        "/api/live/threats?limit=25",
        {
            method: "GET",
            credentials: "same-origin",
            cache: "no-store",
            headers: {
                "Accept": "application/json"
            }
        }
    );

    if (!response.ok) {
        throw new Error(
            "Live API error: " + response.status
        );
    }

    const result = await response.json();

    if (!result.success || !Array.isArray(result.data)) {
        throw new Error("Invalid live threat data");
    }

    const events = result.data.slice().reverse();

    // Update latest threat cards
    if (typeof renderLiveThreatUpdates === "function") {
        renderLiveThreatUpdates(result.data);
    }

    // Prepare graph data
    const labels = [];
    const values = [];

    events.slice(-20).forEach(event => {

        const date = new Date(
            event.detected_at ||
            event.detected_at_utc ||
            Date.now()
        );

        labels.push(
            date.toLocaleTimeString("en-IN", {
                timeZone: "Asia/Kolkata",
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit"
            })
        );

        values.push(1);
    });

    // Display zero when no threats are detected
    if (labels.length === 0) {
        labels.push(
            new Date().toLocaleTimeString("en-IN", {
                timeZone: "Asia/Kolkata"
            })
        );

        values.push(0);
    }

    if (liveThreatChart) {
        liveThreatChart.data.labels = labels;
        liveThreatChart.data.datasets[0].data = values;
        liveThreatChart.update();
    }

    const empty = document.getElementById("liveThreatEmpty");

    if (empty) {
        empty.style.display = "none";
    }

    const now = new Date().toLocaleTimeString("en-IN", {
        timeZone: "Asia/Kolkata",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
    });

    setLiveStatus(
        true,
        "Live monitoring connected · Last checked " + now + " IST"
    );
}

/* INITIALIZE GRAPH */

document.addEventListener("DOMContentLoaded", async function () {

    try {
        await ensureLiveThreatGraph();
        await refreshLiveData();

    } catch (error) {
        console.error("Live graph error:", error);

        setLiveStatus(
            false,
            "Graph error: " + error.message
        );
    }

});


/* END LIVE THREAT ACTIVITY FIX */

/* END ATHS ALERT MODULE */

/* =========================================================
   END OF DASHBOARD.JS
========================================================= */