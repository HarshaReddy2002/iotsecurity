
import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "security", "data", "incidents.db")

THREAT_RULES = {
    "critical": [
        "ransomware",
        "remote code execution",
        "known malicious payload"
    ],
    "high": [
        "trojan",
        "malware",
        "botnet",
        "command and control",
        "c2 communication",
        "backdoor",
        "brute force",
        "credential theft",
        "dos attack",
        "ddos",
        "sql injection",
        "shellcode"
    ],
    "medium": [
        "port scan",
        "network scan",
        "suspicious dns",
        "dns tunneling",
        "data exfiltration",
        "arp spoof",
        "mitm",
        "unauthorized access",
        "exploit attempt",
        "path traversal",
        "directory traversal"
    ]
}


@contextmanager
def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialise_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE,
                timestamp TEXT,
                last_seen TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                attack_type TEXT,
                severity TEXT,
                status TEXT DEFAULT 'open',
                device_name TEXT DEFAULT 'Unknown device',
                device_id TEXT,
                evidence TEXT,
                recommendation TEXT,
                occurrence_count INTEGER DEFAULT 1
            )
        """)


def classify_suricata_alert(alert):
    signature = str(alert.get("signature", "Unknown alert"))
    category = str(alert.get("category", "Unknown"))
    combined = (signature + " " + category).lower()

    if "possible kali linux hostname" in combined:
        return {
            "attack_type": "Kali DHCP identification",
            "severity": "info",
            "recommendation": (
                "Confirm whether the Kali VM is authorised "
                "on your lab network."
            )
        }

    if "apt user-agent" in combined or "package management" in combined:
        return {
            "attack_type": "Operating system package activity",
            "severity": "info",
            "recommendation": (
                "This appears consistent with Ubuntu package management. "
                "Check the destination if the activity is unexpected."
            )
        }

    if "excessive header repetition" in combined:
        return {
            "attack_type": "Unusual HTTP response headers",
            "severity": "low",
            "recommendation": (
                "Inspect HTTP responses and application logs. "
                "Check whether normal dashboard/API responses trigger "
                "this warning before changing server settings."
            )
        }

    if "possible tcp syn port scan" in combined:
        return {
            "attack_type": "Possible TCP SYN Port Scan",
            "severity": "medium",
            "recommendation": (
                "A TCP SYN port scan was detected by Suricata. "
                "Review the source IP, destination IP and scanned ports. "
                "Confirm whether the scan was authorised. This detection "
                "does not by itself prove a successful intrusion."
            )
        }

    for severity, keywords in THREAT_RULES.items():
        for keyword in keywords:
            if keyword in combined:
                return {
                    "attack_type": signature,
                    "severity": severity,
                    "recommendation": (
                        "Investigate the source and destination addresses. "
                        "Review Suricata and host logs. Verify the activity "
                        "before blocking traffic or isolating a device."
                    )
                }

    numeric_severity = str(alert.get("severity", ""))

    if numeric_severity == "1":
        level = "medium"
    elif numeric_severity == "2":
        level = "low"
    else:
        level = "info"

    return {
        "attack_type": signature,
        "severity": level,
        "recommendation": (
            "Review the detection signature, category and related network "
            "traffic. This event has not been classified as a confirmed attack."
        )
    }


def make_fingerprint(source, destination, attack_type, unique_key=None):
    raw = "|".join([
        str(source),
        str(destination),
        str(attack_type),
        str(unique_key or "")
    ])

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def event_unique_key(event, timestamp):
    data = {
        "timestamp": str(timestamp),
        "event": event
    }

    canonical = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        default=str
    )

    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_scan_time_bucket(timestamp):
    """
    Return a stable five-minute time bucket for grouping scan alerts.
    """

    try:
        normalised = str(timestamp).replace("Z", "+00:00")

        if normalised.endswith("+0000"):
            normalised = normalised[:-5] + "+00:00"

        parsed = datetime.fromisoformat(normalised)

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        bucket = int(parsed.timestamp()) // 300 * 300

        return datetime.fromtimestamp(
            bucket,
            tz=timezone.utc
        ).isoformat()

    except (ValueError, TypeError, OverflowError):
        return str(timestamp)[:16]


def save_incident(
    timestamp,
    source,
    destination,
    attack_type,
    severity,
    evidence,
    recommendation,
    unique_key=None
):
    fingerprint = make_fingerprint(
        source,
        destination,
        attack_type,
        unique_key
    )

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO incidents (
                fingerprint,
                timestamp,
                last_seen,
                source_ip,
                destination_ip,
                attack_type,
                severity,
                device_name,
                device_id,
                evidence,
                recommendation
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(fingerprint) DO NOTHING
        """, (
            fingerprint,
            timestamp,
            timestamp,
            source,
            destination,
            attack_type,
            severity,
            "Unknown device",
            None,
            evidence,
            recommendation
        ))


def process_iot_test_events(iot_events):
    """
    Process explicitly labelled simulated security test events.
    They are not evidence of a confirmed attack.
    """

    for event in (iot_events or []):
        if not isinstance(event, dict):
            continue

        device_type = str(event.get("device_type", "")).lower()
        test_name = event.get("test_name")

        if device_type != "security_test" and not test_name:
            continue

        timestamp = (
            event.get("created_at")
            or event.get("timestamp")
            or event.get("received_at")
        )

        if not timestamp:
            continue

        source = str(
            event.get("source_ip")
            or event.get("source")
            or "Kali security lab"
        )

        destination = str(
            event.get("destination_ip")
            or "192.168.131.10"
        )

        test_description = str(
            test_name
            or event.get("status")
            or "Security test"
        )

        save_incident(
            timestamp,
            source,
            destination,
            "Simulated Security Test: " + test_description,
            "low",
            json.dumps(event),
            (
                "CONTROLLED TEST EVENT: This event was explicitly "
                "marked as a simulated security test. It does not "
                "confirm an actual intrusion or identify a compromised "
                "smart-house device."
            ),
            unique_key=event_unique_key(event, timestamp)
        )


def process_security_events(suricata_alerts, zeek_data, iot_events=None):
    initialise_database()

    scan_groups = {}

    # Process Suricata alerts.
    for alert in reversed(suricata_alerts or []):
        if not isinstance(alert, dict):
            continue

        classification = classify_suricata_alert(alert)

        if classification["severity"] == "info":
            continue

        timestamp = alert.get("timestamp")

        if not timestamp:
            continue

        source = str(alert.get("source_ip", "Unknown"))
        destination = str(alert.get("destination_ip", "Unknown"))

        # Group custom Nmap SYN scan alerts.
        if classification["attack_type"] == "Possible TCP SYN Port Scan":
            bucket = get_scan_time_bucket(timestamp)

            group_key = (
                source,
                destination,
                bucket
            )

            if group_key not in scan_groups:
                scan_groups[group_key] = {
                    "timestamp": timestamp,
                    "source": source,
                    "destination": destination,
                    "bucket": bucket,
                    "alerts": [],
                    "ports": set()
                }

            group = scan_groups[group_key]
            group["alerts"].append(alert)

            port = alert.get("destination_port")
            if port is not None:
                group["ports"].add(str(port))

            if str(timestamp) < str(group["timestamp"]):
                group["timestamp"] = timestamp

            continue

        # Process all other Suricata alerts normally.
        save_incident(
            timestamp,
            source,
            destination,
            classification["attack_type"],
            classification["severity"],
            json.dumps(alert),
            classification["recommendation"],
            unique_key=event_unique_key(alert, timestamp)
        )

    # Save one incident for each grouped Nmap scan.
    for group in scan_groups.values():
        ports = sorted(group["ports"])

        evidence = {
            "detection": "LOCAL Possible TCP SYN Port Scan",
            "source_ip": group["source"],
            "destination_ip": group["destination"],
            "time_bucket": group["bucket"],
            "alert_count": len(group["alerts"]),
            "destination_ports": ports,
            "alerts": group["alerts"]
        }

        unique_key = (
            "nmap-syn-scan:"
            + group["source"]
            + ":"
            + group["destination"]
            + ":"
            + group["bucket"]
        )

        save_incident(
            group["timestamp"],
            group["source"],
            group["destination"],
            "Possible TCP SYN Port Scan",
            "medium",
            json.dumps(evidence),
            (
                "A TCP SYN port scan was detected by Suricata. "
                "Review the source IP, destination IP and scanned ports. "
                "Confirm whether the scan was authorised. This detection "
                "does not by itself prove a successful intrusion."
            ),
            unique_key=unique_key
        )

    # Process Zeek monitoring notices.
    for notice in (zeek_data or {}).get("notices", []):
        if not isinstance(notice, dict):
            continue

        note = str(notice.get("note", ""))

        if "CaptureLoss" not in note:
            continue

        timestamp = notice.get("ts")

        if timestamp is None:
            continue

        save_incident(
            str(timestamp),
            "Unknown",
            "Unknown",
            "Zeek traffic capture warning",
            "low",
            json.dumps(notice),
            (
                "Check the network interface, packet capture settings "
                "and traffic volume. This is a monitoring-quality "
                "warning, not evidence of an attack."
            ),
            unique_key=event_unique_key(notice, timestamp)
        )

    # Process controlled Kali test events.
    process_iot_test_events(iot_events)

    return get_incidents()


def get_incidents(limit=None):
    initialise_database()

    query = """
        SELECT *
        FROM incidents
        ORDER BY timestamp DESC, id DESC
    """
    parameters = ()
    if limit is not None:
        query += " LIMIT ?"
        parameters = (max(0, int(limit)),)

    with get_connection() as connection:
        rows = connection.execute(query, parameters).fetchall()

    return [dict(row) for row in rows]


def update_incident_status(incident_id, status):
    allowed_statuses = {
        "open",
        "acknowledged",
        "resolved"
    }

    if status not in allowed_statuses:
        return False

    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE incidents
            SET status = ?
            WHERE id = ?
        """, (status, incident_id))

        return cursor.rowcount > 0
