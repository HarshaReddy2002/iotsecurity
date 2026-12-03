
let dashboardUpdateInFlight = false;
const dashboardRefreshDelay = 2000;
let messageCentreOpenedThisPageLoad = false;

async function updateDashboard() {
    if (dashboardUpdateInFlight) return;
    dashboardUpdateInFlight = true;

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

        const setFeedStatus = (id, message) => {
            const element = document.getElementById(id);
            if (!element) return;

            const detail = String(message || "Feed status unavailable");
            element.title = detail;
            element.classList.toggle(
                "feed-error",
                /not found|not readable|unavailable/i.test(detail)
            );
            element.textContent = /not found/i.test(detail)
                ? "Log not found"
                : /not readable/i.test(detail)
                    ? "No read access"
                    : /unavailable/i.test(detail)
                        ? "Feed unavailable"
                        : "Log connected";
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
        const sources = data.source_status || {};
        setFeedStatus("suricata-feed-status", sources.suricata);
        setFeedStatus("zeek-feed-status", sources.zeek);
        setFeedStatus("iot-feed-status", sources.iot);

        setText(
            "incident-count",
            data.open_incident_count ?? 0
        );

        setText("high-count", counts.high ?? 0);
        setText("medium-count", counts.medium ?? 0);
        setText("low-count", counts.low ?? 0);

        // Count new incidents until the Message Centre is opened. Keep the
        // read watermark in this browser so it survives navigation/reloads.
        const messageReadKey = "smartcare-message-read-through";
        const latestIncidentId = incidents.reduce(
            (latest, incident) => Math.max(latest, Number(incident.id) || 0),
            0
        );
        let readThrough = 0;
        try {
            readThrough = Number(localStorage.getItem(messageReadKey)) || 0;
        } catch (error) {
            // Continue with a session-only count if browser storage is disabled.
        }
        const isMessageCentre = window.location.pathname.replace(/\/$/, "") === "/incidents";
        const threatReadKey = "smartcare-threat-read-through";
        const securityThreats = data.security_threats || [];
        const threatTimestamp = threat => {
            const value = Date.parse(threat.timestamp || "");
            return Number.isFinite(value) ? value : 0;
        };
        const latestThreatTimestamp = securityThreats.reduce(
            (latest, threat) => Math.max(latest, threatTimestamp(threat)),
            0
        );
        let threatReadThrough = 0;
        try {
            threatReadThrough = Number(localStorage.getItem(threatReadKey)) || 0;
        } catch (error) {
            // Keep the in-page read state when browser storage is unavailable.
        }
        if (isMessageCentre && !messageCentreOpenedThisPageLoad) {
            messageCentreOpenedThisPageLoad = true;
            readThrough = latestIncidentId;
            threatReadThrough = latestThreatTimestamp;
            try {
                localStorage.setItem(messageReadKey, String(readThrough));
                localStorage.setItem(threatReadKey, String(threatReadThrough));
            } catch (error) {
                // The open page still shows zero even when storage is unavailable.
            }
        }
        setText(
            "message-count",
            incidents.filter(incident => (Number(incident.id) || 0) > readThrough).length
        );
        const unreadThreats = securityThreats.filter(
            threat => threatTimestamp(threat) > threatReadThrough
        );
        const unreadAttackIncidents = incidents.filter(incident => {
            const attackType = String(incident.attack_type || "").toLowerCase();
            const severity = String(incident.severity || "").toLowerCase();
            return (
                (Number(incident.id) || 0) > readThrough &&
                incident.status !== "resolved" &&
                ["critical", "high", "medium", "low"].includes(severity) &&
                !attackType.startsWith("simulated security test") &&
                attackType !== "zeek traffic capture warning"
            );
        });

        setText(
            "incident-total",
            incidents.length + (incidents.length === 1 ? " message" : " messages")
        );

        // TEMPERATURE
        const temperature = document.getElementById("temperature");

        if (temperature) {
            temperature.textContent = data.temperature !== null &&
                data.temperature !== undefined
                ? Number(data.temperature).toFixed(1)
                : "--";

        }
        const temperatureNote = document.getElementById("temperature-note");
        if (temperatureNote) {
            temperatureNote.textContent = data.temperature_simulated
                ? "Estimated temperature; no live reading received"
                : "Live reading from the sensor";
        }

        const temperatureValue = Number(data.temperature);
        const temperatureState = document.getElementById("temperature-state");
        const comfortPill = document.querySelector(".comfort-pill");
        const temperatureScale = document.getElementById("temperature-scale-fill");
        if (Number.isFinite(temperatureValue)) {
            const comfortLabel = temperatureValue < 18
                ? "A little cool"
                : temperatureValue > 26 ? "A little warm" : "Comfortable range";
            if (temperatureState) temperatureState.textContent = comfortLabel;
            if (comfortPill) {
                comfortPill.textContent = temperatureValue < 18
                    ? "COOL"
                    : temperatureValue > 26 ? "WARM" : "COMFORT";
                comfortPill.classList.toggle("comfort-cool", temperatureValue < 18);
                comfortPill.classList.toggle("comfort-warm", temperatureValue > 26);
            }
            if (temperatureScale) {
                const position = Math.max(0, Math.min(100, (temperatureValue - 10) * 3.5));
                temperatureScale.style.width = `${position}%`;
            }
        }

        // DEVICE STATUS
        const devices = data.devices || {};
        const deviceCount = Object.keys(devices).length;
        const allDeviceIPs = new Set(
            Object.values(devices).flatMap(device => device.ip_addresses || [])
        );
        const hasMappedUnreadThreat = unreadThreats.some(
            threat => allDeviceIPs.has(threat.destination_ip)
        );
        const hasMappedUnreadIncident = Object.values(devices).some(device => (
            device.security_status === "attack" &&
            (Number(device.security_incident && device.security_incident.id) || 0) > readThrough
        ));
        const hasAnyUnreadSecurityAlert =
            unreadThreats.length > 0 || unreadAttackIncidents.length > 0;
        const globalUnreadThreat = hasAnyUnreadSecurityAlert &&
            !hasMappedUnreadThreat && !hasMappedUnreadIncident;

        setText(
            "device-summary",
            `${deviceCount} of ${deviceCount} devices online`
        );
        setText(
            "hero-mode",
            "Status and alerts refresh every 2 seconds"
        );
        setText(
            "monitor-label",
            "Continuous monitoring"
        );

        const deviceElements = {
            "IOT-DOOR-001": "door-status",
            "IOT-CCTV-001": "cctv-status",
            "IOT-MOTION-001": "motion-status",
            "IOT-TEMP-001": "temperature-status",
            "IOT-SMOKE-001": "smoke-status",
            "IOT-HELP-001": "emergency-status"
        };

        const deviceStateElements = {
            "IOT-DOOR-001": "door-reading",
            "IOT-CCTV-001": "cctv-reading",
            "IOT-MOTION-001": "motion-reading",
            "IOT-SMOKE-001": "smoke-reading",
            "IOT-HELP-001": "emergency-reading"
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

                const stateElementId = deviceStateElements[deviceId];
                const stateElement = stateElementId
                    ? document.getElementById(stateElementId)
                    : null;

                const device = devices[deviceId];
                const card = document.getElementById(
                    deviceCards[deviceId]
                );

                element.className = "device-status";

                if (card) {
                    card.classList.remove(
                        "security-warning",
                        "attack-danger",
                        "device-warning",
                        "offline"
                    );
                }

                const deviceIPs = new Set(device ? device.ip_addresses || [] : []);
                const hasUnreadThreatForDevice = unreadThreats.some(
                    threat => deviceIPs.has(threat.destination_ip)
                );
                if (card) {
                    card.classList.toggle(
                        "unread-attack",
                        hasUnreadThreatForDevice || globalUnreadThreat
                    );
                    const icon = card.querySelector(".device-icon");
                    if (icon) {
                        const hasUnreadThreat = hasUnreadThreatForDevice || globalUnreadThreat;
                        icon.setAttribute("role", "img");
                        icon.setAttribute(
                            "aria-label",
                            hasUnreadThreat
                                ? "New security alert. Open Message Centre to review."
                                : "Device icon"
                        );
                        icon.title = hasUnreadThreat
                            ? "New security alert. Open Message Centre to review."
                            : "";
                    }
                }

                const securityIncidentId = Number(
                    device && device.security_incident
                        ? device.security_incident.id
                        : 0
                ) || 0;
                const hasUnreadSecurityAlert = Boolean(
                    device &&
                    device.security_status === "attack" &&
                    securityIncidentId > readThrough
                );

                if (hasUnreadSecurityAlert) {
                    element.textContent = "Alert detected";
                    element.classList.add("attack");
                    if (stateElement) {
                        stateElement.textContent = "Open the Message Centre for guidance";
                    }

                    if (card) {
                        card.classList.add("attack-danger");
                    }

                    return;
                }

                if (!device || !device.online) {
                    element.textContent = "Offline";
                    element.classList.add("offline");
                    if (stateElement) {
                        stateElement.textContent = "No recent sensor update";
                    }

                    if (card) {
                        card.classList.add("offline");
                    }

                    return;
                }

                const status = String(
                    device.status || "unknown"
                );

                element.textContent = "Online";
                if (stateElement) {
                    stateElement.textContent = device.has_live_event
                        ? status.replaceAll("_", " ").replace(/\b\w/g, letter => letter.toUpperCase())
                        : "No recent reading";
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

                if (!device.has_live_event) {
                    element.classList.add("pending");
                } else if (unsafeStates.includes(status.toLowerCase())) {
                    element.classList.add("warning");
                    element.textContent = "Needs attention";
                    if (card) card.classList.add("device-warning");
                } else {
                    element.classList.add("online");
                }
            }
        );

        // SECURITY MESSAGE CENTRE — plain-language incident guidance
        const incidentContainer =
            document.getElementById("incident-list");

        if (incidentContainer) {
            incidentContainer.replaceChildren();

            if (incidents.length === 0) {
                const empty = document.createElement("div");

                empty.className = "security-empty";
                empty.textContent =
                    "You’re all clear. There are no security messages to review.";

                incidentContainer.appendChild(empty);

            } else {
                const getIncidentGuide = incident => {
                    const type = String(incident.attack_type || "")
                        .toLowerCase();

                    if (/brute.?force|credential theft|password/.test(type)) {
                        return {
                            title: "Repeated sign-in attempts",
                            explanation: "Someone or something tried many password combinations. This alert does not confirm that an account was accessed.",
                            steps: [
                                "If you do not recognise this activity, change the affected password from a trusted device.",
                                "Turn on two-step verification and use a different password for each account.",
                                "Review recent sign-ins and sign out any device you do not recognise."
                            ]
                        };
                    }

                    if (/ransomware/.test(type)) {
                        return {
                            title: "Possible file-locking attack",
                            explanation: "This type of attack can lock files and spread to other devices. Treat the alert as urgent.",
                            steps: [
                                "Disconnect the affected device from Wi-Fi or its network cable to limit spread.",
                                "Do not connect backup drives or pay a demand. Avoid deleting files or trying random fixes.",
                                "Contact your device provider or a trusted computer support professional."
                            ]
                        };
                    }

                    if (/malware|trojan|backdoor|shellcode/.test(type)) {
                        return {
                            title: "Possible harmful software",
                            explanation: "A warning suggests unwanted software may be present. The alert alone does not prove the device is infected.",
                            steps: [
                                "Disconnect the affected device from the internet if it is behaving unusually.",
                                "Do not use it to access email, banking, or other important accounts.",
                                "Run a trusted security scan or contact the device maker for help. Change important passwords from another device."
                            ]
                        };
                    }

                    if (/port scan|network scan|syn scan/.test(type)) {
                        return {
                            title: "Someone checked your network for open connections",
                            explanation: "A scan can be a search for reachable devices. It does not by itself mean anyone got into them.",
                            steps: [
                                "Make sure your router and smart devices have the latest updates.",
                                "Turn off remote access and services you do not use.",
                                "If this keeps happening or a device behaves strangely, contact your internet provider or device support."
                            ]
                        };
                    }

                    if (/ddos|dos attack|denial.of.service/.test(type)) {
                        return {
                            title: "A service may be receiving too much traffic",
                            explanation: "This can make your internet or a smart device slow or temporarily unavailable.",
                            steps: [
                                "Check whether more than one device is affected and whether your internet provider reports an outage.",
                                "Update your router and smart devices when they are stable.",
                                "If the disruption continues, contact your internet provider and share this alert."
                            ]
                        };
                    }

                    if (/sql injection/.test(type)) {
                        return {
                            title: "A web service received suspicious input",
                            explanation: "The alert may indicate an attempt to make a website or device mishandle data. It does not confirm that the attempt worked.",
                            steps: [
                                "Do not enter payment or personal details into the affected service until it is checked.",
                                "Install updates for the device or app that provides the service.",
                                "Contact the service provider if you see errors, unexpected changes, or repeated alerts."
                            ]
                        };
                    }

                    if (/path traversal|directory traversal/.test(type)) {
                        return {
                            title: "A web request tried to reach a private file",
                            explanation: "The alert may be a request to look beyond a normal web page. It does not mean a file was reached or changed.",
                            steps: [
                                "Do not follow unfamiliar links or download files from the affected service.",
                                "Install updates for the website, app, or device that received the request.",
                                "If private files or settings appear to have changed, disconnect the service and contact its provider."
                            ]
                        };
                    }

                    if (/dns tunneling|suspicious dns/.test(type)) {
                        return {
                            title: "A device made an unusual internet request",
                            explanation: "Some harmful software uses unusual requests to communicate. This alert needs checking and is not proof of a breach.",
                            steps: [
                                "Avoid opening unfamiliar links or installing anything prompted by the device.",
                                "Update the device and its companion app using the official provider.",
                                "If the alert returns, contact your internet or device provider."
                            ]
                        };
                    }

                    if (/data exfiltration|exfiltration/.test(type)) {
                        return {
                            title: "Unusual data may have left a device",
                            explanation: "The alert suggests a device may have sent more information than expected. It needs review to confirm what happened.",
                            steps: [
                                "Disconnect the device from the internet if you do not recognise the activity.",
                                "From a different trusted device, change passwords for accounts used by it.",
                                "Contact the device maker or your internet provider for help checking the device."
                            ]
                        };
                    }

                    if (/arp spoof|mitm|man.in.the.middle/.test(type)) {
                        return {
                            title: "A device may be impersonating another on your Wi-Fi",
                            explanation: "This can put information sent over the local network at risk. The alert does not tell us whether data was read.",
                            steps: [
                                "Avoid banking or entering passwords on this Wi-Fi until it has been checked.",
                                "Update your router and change its Wi-Fi password from a trusted device.",
                                "Reconnect only your own devices and contact your internet provider if the alert returns."
                            ]
                        };
                    }

                    if (/unauthorized access|exploit attempt|remote code execution/.test(type)) {
                        return {
                            title: "An attempt was made to access a device",
                            explanation: "A security rule noticed activity that may be trying to use a weakness. The alert does not confirm that access succeeded.",
                            steps: [
                                "Install available updates for the device and your router.",
                                "Turn off remote access if you do not need it and review any recent account sign-ins.",
                                "If the device changes settings or behaves unexpectedly, disconnect it and contact its provider."
                            ]
                        };
                    }

                    return {
                        title: "Unusual activity was detected",
                        explanation: "A security alert noticed activity that may need attention. Some alerts are harmless, so this is not proof that a device was breached.",
                        steps: [
                            "Check whether the device or account was being used at this time.",
                            "Install updates from the official device or app provider.",
                            "If you do not recognise the activity or it happens again, contact device support."
                        ]
                    };
                };

                incidents.forEach(incident => {
                    const severity = safeSeverity(incident.severity);
                    const guide = getIncidentGuide(incident);
                    const card = document.createElement("article");
                    card.className = `friendly-incident severity-${severity}`;

                    const header = document.createElement("div");
                    header.className = "friendly-incident-header";

                    const headingGroup = document.createElement("div");
                    const heading = document.createElement("h3");
                    heading.textContent = guide.title;
                    const detected = document.createElement("p");
                    detected.className = "incident-detected";
                    detected.textContent = `Detected ${formatTime(incident.timestamp)}`;
                    headingGroup.append(heading, detected);

                    const badge = document.createElement("span");
                    badge.className = `incident-priority priority-${severity}`;
                    badge.textContent = severity === "critical" || severity === "high"
                        ? "Urgent"
                        : severity === "medium" ? "Please review" : "For your information";
                    header.append(headingGroup, badge);

                    const explanation = document.createElement("p");
                    explanation.className = "incident-explanation";
                    explanation.textContent = guide.explanation;

                    const affected = document.createElement("p");
                    affected.className = "incident-affected";
                    const deviceName = incident.device_name &&
                        incident.device_name !== "Unknown device"
                        ? incident.device_name
                        : "Your smart home network";
                    affected.textContent = `Affected area: ${deviceName}`;

                    const stepsTitle = document.createElement("h4");
                    stepsTitle.textContent = "What you can do";
                    const steps = document.createElement("ol");
                    steps.className = "incident-steps";
                    guide.steps.forEach(step => {
                        const item = document.createElement("li");
                        item.textContent = step;
                        steps.appendChild(item);
                    });

                    const content = document.createElement("div");
                    content.className = "incident-guidance";
                    content.append(stepsTitle, steps);

                    const footer = document.createElement("div");
                    footer.className = "friendly-incident-footer";
                    const statusText = document.createElement("span");
                    statusText.className = "incident-progress";
                    statusText.textContent = incident.status === "resolved"
                        ? "Marked as resolved"
                        : incident.status === "acknowledged"
                            ? "You’ve marked this for review"
                            : "Needs your attention";
                    footer.appendChild(statusText);

                    const createActionButton = (label, newStatus, extraClass) => {
                        const button = document.createElement("button");
                        button.type = "button";
                        button.className = `incident-action ${extraClass}`;
                        button.textContent = label;
                        button.addEventListener("click", async () => {
                            button.disabled = true;
                            button.textContent = "Saving…";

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
                                    throw new Error(responseData.error || "Unable to save this change");
                                }

                                await updateDashboard();

                            } catch (error) {
                                console.error(error);

                                button.disabled = false;
                                button.textContent = label;

                                alert("Could not save this change: " + error.message);
                            }
                        });
                        return button;
                    };

                    if (incident.status === "open") {
                        footer.appendChild(createActionButton("Mark as seen", "acknowledged", "button-secondary"));
                    }

                    if (incident.status !== "resolved") {
                        footer.appendChild(createActionButton("Mark as resolved", "resolved", "button-primary"));
                    }

                    card.append(header, explanation, affected, content, footer);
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

        const connectionTable = document.getElementById("connection-table");
        if (connectionTable) {
            connectionTable.replaceChildren();
            const connections = zeek.connections || [];
            if (connections.length === 0) {
                const row = document.createElement("tr");
                const cell = document.createElement("td");
                cell.colSpan = 7;
                cell.textContent = "No recent Zeek connections were found.";
                row.appendChild(cell);
                connectionTable.appendChild(row);
            } else {
                connections.forEach(connection => {
                    const row = document.createElement("tr");
                    [
                        formatTime(connection.timestamp),
                        connection.source_ip || "Unknown",
                        connection.destination_ip || "Unknown",
                        connection.destination_port || "-",
                        connection.protocol || "Unknown",
                        connection.service || "Unknown",
                        connection.state || "Unknown"
                    ].forEach(value => {
                        const cell = document.createElement("td");
                        cell.textContent = String(value);
                        row.appendChild(cell);
                    });
                    connectionTable.appendChild(row);
                });
            }
        }

        const noticeContainer = document.getElementById("zeek-notices");
        if (noticeContainer) {
            noticeContainer.replaceChildren();
            const notices = zeek.notices || [];
            if (notices.length === 0) {
                const empty = document.createElement("div");
                empty.className = "security-empty";
                empty.textContent = "No recent Zeek notices were found.";
                noticeContainer.appendChild(empty);
            } else {
                notices.forEach(notice => {
                    const card = document.createElement("div");
                    card.className = "security-alert";
                    const detail = document.createElement("div");
                    const title = document.createElement("strong");
                    title.textContent = notice.note || notice.msg || "Network notice";
                    const message = document.createElement("p");
                    message.textContent = notice.msg || notice.sub || "Review this network notice.";
                    const timestamp = document.createElement("small");
                    const time = Number(notice.ts);
                    timestamp.textContent = "Time: " + formatTime(
                        Number.isFinite(time) ? new Date(time * 1000).toISOString() : notice.ts
                    );
                    detail.append(title, message, timestamp);
                    card.appendChild(detail);
                    noticeContainer.appendChild(card);
                });
            }
        }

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
    } finally {
        dashboardUpdateInFlight = false;
        if (!document.hidden) {
            window.setTimeout(updateDashboard, dashboardRefreshDelay);
        }
    }
}

document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !dashboardUpdateInFlight) {
        updateDashboard();
    }
});

document.addEventListener("click", event => {
    const profilePanel = document.getElementById("profile-popover");
    const profileToggle = event.target.closest("[data-profile-toggle]");
    if (!profilePanel) return;

    if (profileToggle) {
        const willOpen = profilePanel.hidden;
        profilePanel.hidden = !willOpen;
        profileToggle.setAttribute("aria-expanded", String(willOpen));
        return;
    }

    if (!profilePanel.contains(event.target)) {
        profilePanel.hidden = true;
        const toggle = document.querySelector("[data-profile-toggle]");
        if (toggle) toggle.setAttribute("aria-expanded", "false");
    }
});

document.addEventListener("keydown", event => {
    if (event.key !== "Escape") return;
    const profilePanel = document.getElementById("profile-popover");
    const profileToggle = document.querySelector("[data-profile-toggle]");
    if (profilePanel) profilePanel.hidden = true;
    if (profileToggle) profileToggle.setAttribute("aria-expanded", "false");
});

// Start immediate, then refresh every two seconds while the page is visible.
updateDashboard();

