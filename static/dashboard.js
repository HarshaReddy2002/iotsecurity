
async function updateDashboard() {
    try {
        const response = await fetch("/api/status", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Dashboard API request failed");
        }

        const data = await response.json();

        // GENERAL HELPERS
        const setText = (id, value) => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value ?? 0;
            }
        };

        const formatTime = value => {
            if (!value) return "Unknown";

            const date = new Date(value);

            return Number.isNaN(date.getTime())
                ? String(value)
                : date.toLocaleString();
        };

        const safeSeverity = value => {
            const allowed = ["critical", "high", "medium", "low"];
            const severity = String(value || "low").toLowerCase();

            return allowed.includes(severity) ? severity : "low";
        };

        // DASHBOARD STATISTICS
        setText("device-count", data.device_count);
        setText("normal-count", data.normal_count);
        setText("alert-count", data.alert_count);
        setText("critical-count", data.critical_count);

        // INCIDENT STATISTICS
        const incidents = data.incidents || [];
        const counts = data.incident_counts || {};

        setText(
            "incident-count",
            data.open_incident_count ?? 0
        );

        setText("high-count", counts.high ?? 0);
        setText("medium-count", counts.medium ?? 0);
        setText("low-count", counts.low ?? 0);

        // MESSAGE NOTIFICATION
        setText(
            "message-count",
            data.unread_incident_count ??
            data.open_incident_count ??
            0
        );

        setText(
            "incident-total",
            incidents.length + " INCIDENTS"
        );

        // TEMPERATURE
        const temperature = document.getElementById("temperature");

        if (temperature) {
            temperature.textContent =
                data.temperature !== null &&
                data.temperature !== undefined
                    ? Number(data.temperature).toFixed(2) + " °C"
                    : "Waiting for data";
        }

        // DEVICE STATUS
        const devices = data.devices || {};

        const deviceElements = {
            "IOT-DOOR-001": "door-status",
            "IOT-CCTV-001": "cctv-status",
            "IOT-MOTION-001": "motion-status",
            "IOT-TEMP-001": "temperature-status",
            "IOT-SMOKE-001": "smoke-status",
            "IOT-HELP-001": "emergency-status"
        };

        const deviceCards = {
            "IOT-DOOR-001": "card-door",
            "IOT-CCTV-001": "card-cctv",
            "IOT-MOTION-001": "card-motion",
            "IOT-TEMP-001": "card-temperature",
            "IOT-SMOKE-001": "card-smoke",
            "IOT-HELP-001": "card-emergency"
        };

        Object.entries(deviceElements).forEach(
            ([deviceId, elementId]) => {

                const element = document.getElementById(elementId);
                if (!element) return;

                const device = devices[deviceId];
                const card = document.getElementById(
                    deviceCards[deviceId]
                );

                element.className = "device-status";

                if (card) {
                    card.classList.remove(
                        "security-warning",
                        "security-danger",
                        "offline"
                    );
                }

                if (!device || !device.online) {
                    element.textContent = "Offline";
                    element.classList.add("offline");

                    if (card) {
                        card.classList.add("offline");
                    }

                    return;
                }

                const status = String(
                    device.status || "unknown"
                );

                element.textContent = status
                    .replaceAll("_", " ")
                    .toUpperCase();

                if (device.simulated) {
                    element.textContent += " (SIMULATED)";
                }

                const unsafeStates = [
                    "alert",
                    "warning",
                    "smoke_detected",
                    "unlocked",
                    "movement_detected",
                    "emergency",
                    "critical"
                ];

                if (unsafeStates.includes(status.toLowerCase())) {
                    element.classList.add("warning");
                } else {
                    element.classList.add("online");
                }
            }
        );

        // SECURITY MESSAGE CENTRE
        const incidentContainer =
            document.getElementById("incident-list");

        if (incidentContainer) {
            incidentContainer.replaceChildren();

            if (incidents.length === 0) {
                const empty = document.createElement("div");

                empty.className = "security-empty";
                empty.textContent =
                    "No security incidents currently recorded.";

                incidentContainer.appendChild(empty);

            } else {
                incidents.forEach(incident => {

                    const severity = safeSeverity(
                        incident.severity
                    );

                    const card = document.createElement("div");

                    card.className =
                        "incident-card severity-" + severity;

                    const borderColor =
                        severity === "critical" ||
                        severity === "high"
                            ? "#e34b4b"
                            : severity === "medium"
                                ? "#e99b25"
                                : "#5687d8";

                    card.style.cssText = `
                        background:#172a40;
                        border:1px solid #29445f;
                        border-left:5px solid ${borderColor};
                        border-radius:10px;
                        padding:20px;
                        margin-bottom:15px;
                        color:#ffffff;
                    `;

                    // INCIDENT TITLE
                    const heading = document.createElement("h3");

                    heading.textContent =
                        incident.attack_type || "Security incident";

                    heading.style.marginBottom = "12px";

                    // SEVERITY BADGE
                    const badge = document.createElement("span");

                    badge.textContent = severity.toUpperCase();

                    const badgeColor =
                        severity === "critical" ||
                        severity === "high"
                            ? "#6b252b"
                            : severity === "medium"
                                ? "#654719"
                                : "#243e65";

                    badge.style.cssText = `
                        display:inline-block;
                        padding:6px 12px;
                        border-radius:20px;
                        font-size:11px;
                        font-weight:bold;
                        margin-bottom:12px;
                        background:${badgeColor};
                        color:white;
                    `;

                    // INCIDENT DETAILS
                    const details = document.createElement("div");

                    details.style.cssText = `
                        font-size:12px;
                        line-height:1.9;
                        color:#b8cce5;
                    `;

                    const fields = [
                        "Source IP: " +
                            (incident.source_ip || "Unknown"),

                        "Destination IP: " +
                            (incident.destination_ip || "Unknown"),

                        "Affected device: " +
                            (incident.device_name || "Unknown device"),

                        "First detected: " +
                            formatTime(incident.timestamp),

                        "Last detected: " +
                            formatTime(incident.last_seen),

                        "Occurrences: " +
                            (incident.occurrence_count || 1),

                        "Status: " +
                            (incident.status || "open").toUpperCase()
                    ];

                    fields.forEach(value => {
                        const line = document.createElement("p");
                        line.textContent = value;
                        details.appendChild(line);
                    });

                    // EVIDENCE
                    const evidence = document.createElement("p");

                    evidence.textContent =
                        "Evidence: " +
                        (incident.evidence || "No additional evidence");

                    evidence.style.cssText = `
                        font-size:11px;
                        color:#9fb3cc;
                        margin-top:10px;
                        overflow-wrap:anywhere;
                    `;

                    // RECOMMENDED ACTION
                    const recommendation =
                        document.createElement("div");

                    recommendation.style.cssText = `
                        background:#203852;
                        padding:13px;
                        border-radius:8px;
                        margin-top:13px;
                        font-size:12px;
                        line-height:1.7;
                        color:#dce9f8;
                    `;

                    const recommendationTitle =
                        document.createElement("strong");

                    recommendationTitle.textContent =
                        "Recommended action";

                    recommendationTitle.style.display = "block";
                    recommendationTitle.style.marginBottom = "6px";

                    const recommendationText =
                        document.createElement("p");

                    recommendationText.textContent =
                        incident.recommendation ||
                        "Investigate this incident and verify the activity.";

                    recommendation.append(
                        recommendationTitle,
                        recommendationText
                    );

                    // INCIDENT ACTION BUTTONS
                    const actions = document.createElement("div");

                    actions.style.cssText = `
                        display:flex;
                        gap:10px;
                        flex-wrap:wrap;
                        margin-top:15px;
                    `;

                    const createActionButton = (
                        label,
                        newStatus,
                        background
                    ) => {
                        const button = document.createElement("button");

                        button.type = "button";
                        button.textContent = label;

                        button.style.cssText = `
                            padding:9px 14px;
                            border:0;
                            border-radius:6px;
                            background:${background};
                            color:white;
                            cursor:pointer;
                            font-size:11px;
                        `;

                        button.addEventListener("click", async () => {
                            button.disabled = true;
                            button.textContent = "Updating...";

                            try {
                                const result = await fetch(
                                    `/api/incidents/${incident.id}/status`,
                                    {
                                        method: "POST",
                                        headers: {
                                            "Content-Type": "application/json"
                                        },
                                        body: JSON.stringify({
                                            status: newStatus
                                        })
                                    }
                                );

                                const responseData = await result.json();

                                if (!result.ok ||
                                    !responseData.success) {
                                    throw new Error(
                                        responseData.error ||
                                        "Unable to update incident"
                                    );
                                }

                                await updateDashboard();

                            } catch (error) {
                                console.error(error);

                                button.disabled = false;
                                button.textContent = label;

                                alert(
                                    "Could not update incident: " +
                                    error.message
                                );
                            }
                        });

                        return button;
                    };

                    if (incident.status === "open") {
                        actions.appendChild(
                            createActionButton(
                                "Acknowledge",
                                "acknowledged",
                                "#bd8427"
                            )
                        );
                    }

                    if (incident.status !== "resolved") {
                        actions.appendChild(
                            createActionButton(
                                "Resolve Incident",
                                "resolved",
                                "#16845b"
                            )
                        );
                    }

                    // BUILD INCIDENT CARD
                    card.append(
                        heading,
                        badge,
                        details,
                        evidence,
                        recommendation,
                        actions
                    );

                    incidentContainer.appendChild(card);
                });
            }
        }

        // SURICATA SECURITY ALERTS
        const alertContainer =
            document.getElementById("security-alert-list");

        if (alertContainer) {
            alertContainer.replaceChildren();

            const alerts = data.security_alerts || [];

            if (alerts.length === 0) {
                const message = document.createElement("div");

                message.className = "security-empty";
                message.textContent =
                    "No Suricata alert records currently available.";

                alertContainer.appendChild(message);

            } else {
                alerts.forEach(alert => {
                    const card = document.createElement("div");

                    card.className = "security-alert";

                    const details = document.createElement("div");

                    const title = document.createElement("strong");

                    title.textContent =
                        alert.signature || "Unknown alert";

                    const category = document.createElement("p");

                    category.textContent =
                        "Category: " +
                        (alert.category || "Unknown");

                    const source = document.createElement("p");

                    source.textContent =
                        "Source: " +
                        (alert.source_ip || "Unknown") +
                        " → Destination: " +
                        (alert.destination_ip || "Unknown");

                    const timestamp = document.createElement("small");

                    timestamp.textContent =
                        "Time: " + formatTime(alert.timestamp);

                    const severity = document.createElement("span");

                    severity.className = "severity";

                    severity.textContent =
                        "Severity " +
                        (alert.severity ?? "Unknown");

                    details.append(
                        title,
                        category,
                        source,
                        timestamp
                    );

                    card.append(details, severity);

                    alertContainer.appendChild(card);
                });
            }
        }

        // ZEEK NETWORK STATISTICS
        const zeek = data.zeek || {};

        setText(
            "zeek-connection-count",
            zeek.connection_count
        );

        setText(
            "zeek-http-count",
            zeek.http_event_count
        );

        // RECENT IOT EVENTS
        const eventTable =
            document.getElementById("event-table");

        if (eventTable) {
            eventTable.replaceChildren();

            const events = data.recent_events || [];

            if (events.length === 0) {
                const row = document.createElement("tr");
                const cell = document.createElement("td");

                cell.colSpan = 4;
                cell.textContent =
                    "No recent IoT events available.";

                row.appendChild(cell);
                eventTable.appendChild(row);

            } else {
                events.forEach(event => {
                    const row = document.createElement("tr");

                    const deviceCell = document.createElement("td");

                    deviceCell.textContent =
                        event.device_name ||
                        event.device_id ||
                        "Unknown device";

                    const valueCell = document.createElement("td");

                    if (
                        event.temperature !== undefined &&
                        event.temperature !== null
                    ) {
                        valueCell.textContent =
                            Number(event.temperature).toFixed(2) +
                            " °C";
                    } else {
                        valueCell.textContent =
                            event.value !== undefined
                                ? String(event.value)
                                : event.status || "N/A";
                    }

                    const statusCell = document.createElement("td");

                    statusCell.textContent =
                        event.status || "N/A";

                    const timestampCell =
                        document.createElement("td");

                    timestampCell.textContent =
                        formatTime(
                            event.received_at ||
                            event.timestamp
                        );

                    row.append(
                        deviceCell,
                        valueCell,
                        statusCell,
                        timestampCell
                    );

                    eventTable.appendChild(row);
                });
            }
        }

        // LAST UPDATED
        const lastUpdated =
            document.getElementById("last-updated");

        if (lastUpdated) {
            lastUpdated.textContent =
                "Last updated: " +
                (data.last_updated ||
                    new Date().toLocaleString());
        }

    } catch (error) {
        console.error("Dashboard update error:", error);

        const lastUpdated =
            document.getElementById("last-updated");

        if (lastUpdated) {
            lastUpdated.textContent =
                "Unable to retrieve dashboard data.";
        }
    }
}

// INITIAL DASHBOARD LOAD
updateDashboard();

// AUTOMATIC REFRESH EVERY FIVE SECONDS
setInterval(updateDashboard, 5000);

