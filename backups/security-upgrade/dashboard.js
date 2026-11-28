
async function updateDashboard() {
    try {
        const response = await fetch("/api/status", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Dashboard API request failed");
        }

        const data = await response.json();

        // DASHBOARD STATISTICS
        const setText = (id, value) => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value ?? 0;
            }
        };

        setText("device-count", data.device_count);
        setText("normal-count", data.normal_count);
        setText("alert-count", data.alert_count);
        setText("critical-count", data.critical_count);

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

        Object.entries(deviceElements).forEach(([deviceId, elementId]) => {
            const element = document.getElementById(elementId);
            if (!element) return;

            const device = devices[deviceId];

            element.className = "device-status";

            if (!device || !device.online) {
                element.textContent = "Offline";
                element.classList.add("offline");
                return;
            }

            const status = String(device.status || "unknown");

            element.textContent = status.replaceAll("_", " ").toUpperCase();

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
        });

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
                        "Category: " + (alert.category || "Unknown");

                    const source = document.createElement("p");
                    source.textContent =
                        "Source: " + (alert.source_ip || "Unknown") +
                        " → Destination: " +
                        (alert.destination_ip || "Unknown");

                    const timestamp = document.createElement("small");
                    timestamp.textContent =
                        "Time: " + (alert.timestamp || "Unknown");

                    const severity = document.createElement("span");
                    severity.className = "severity";
                    severity.textContent =
                        "Severity " + (alert.severity ?? "Unknown");

                    details.append(title, category, source, timestamp);
                    card.append(details, severity);

                    alertContainer.appendChild(card);
                });
            }
        }

        // ZEEK NETWORK STATISTICS
        const zeek = data.zeek || {};

        setText("zeek-connection-count", zeek.connection_count);
        setText("zeek-http-count", zeek.http_event_count);

        // RECENT IOT EVENTS
        const eventTable = document.getElementById("event-table");

        if (eventTable) {
            eventTable.replaceChildren();

            const events = data.recent_events || [];

            if (events.length === 0) {
                const row = document.createElement("tr");
                const cell = document.createElement("td");

                cell.colSpan = 4;
                cell.textContent = "No recent IoT events available.";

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
                            Number(event.temperature).toFixed(2) + " °C";
                    } else {
                        valueCell.textContent =
                            event.value !== undefined
                                ? String(event.value)
                                : event.status || "N/A";
                    }

                    const statusCell = document.createElement("td");
                    statusCell.textContent = event.status || "N/A";

                    const timestampCell = document.createElement("td");
                    timestampCell.textContent =
                        event.received_at ||
                        event.timestamp ||
                        "N/A";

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
        const lastUpdated = document.getElementById("last-updated");

        if (lastUpdated) {
            lastUpdated.textContent =
                "Last updated: " +
                (data.last_updated || new Date().toLocaleString());
        }

    } catch (error) {
        console.error("Dashboard update error:", error);

        const lastUpdated = document.getElementById("last-updated");

        if (lastUpdated) {
            lastUpdated.textContent =
                "Unable to retrieve dashboard data.";
        }
    }
}

// INITIAL LOAD
updateDashboard();

// AUTOMATIC REFRESH EVERY FIVE SECONDS
setInterval(updateDashboard, 5000);
