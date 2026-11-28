
from flask import Flask, render_template, jsonify, request
import json
import os
from datetime import datetime

from suricata_reader import get_suricata_alerts
from zeek_reader import get_zeek_data

from security.incident_engine import (
    process_security_events,
    get_incidents,
    update_incident_status
)

app = Flask(__name__)

IOT_LOG = os.path.expanduser("~/iot-lab/iot_events.log")

DEVICE_NAMES = {
    "IOT-DOOR-001": "Smart Front Door",
    "IOT-CCTV-001": "CCTV Camera",
    "IOT-MOTION-001": "Motion Sensor",
    "IOT-TEMP-001": "Temperature Sensor",
    "IOT-SMOKE-001": "Smoke Detector",
    "IOT-HELP-001": "Emergency Assistance"
}


def read_last_lines(path, max_lines=5000):
    try:
        with open(path, "rb") as file:
            file.seek(0, os.SEEK_END)
            position = file.tell()
            data = b""
            block_size = 8192

            while position > 0 and data.count(b"\n") <= max_lines:
                size = min(block_size, position)
                position -= size
                file.seek(position)
                data = file.read(size) + data

        return data.splitlines()[-max_lines:]

    except OSError as error:
        print(f"IoT log error: {error}")
        return []


def read_iot_events():
    events = []

    for line in read_last_lines(IOT_LOG):
        try:
            event = json.loads(line)

            if isinstance(event, dict):
                events.append(event)

        except (json.JSONDecodeError, UnicodeDecodeError):
            continue

    return events


def get_event_value(event):
    """Return the first available sensor reading."""
    value = event.get("temperature")

    if value is None:
        value = event.get("value")

    return value


def is_temperature_event(event):
    device_id = str(event.get("device_id", "")).upper()

    return (
        device_id == "IOT-TEMP-001"
        or "temperature" in event
    )


def is_security_test_event(event):
    device_id = str(event.get("device_id", "")).upper()

    return (
        event.get("device_type") == "security_test"
        or device_id.startswith("KALI-")
        or bool(event.get("test_name"))
    )


def get_recent_events(events):
    normal_recent = [
        event for event in reversed(events)
        if not is_security_test_event(event)
    ][:10]

    security_test_recent = [
        event for event in reversed(events)
        if is_security_test_event(event)
    ][:10]

    combined = normal_recent + security_test_recent

    combined.sort(
        key=lambda event: str(
            event.get("received_at")
            or event.get("timestamp")
            or event.get("created_at")
            or ""
        ),
        reverse=True
    )

    return combined


def get_latest_device_states(events):
    latest = {}

    for event in events:
        device_id = event.get("device_id")

        if not device_id and "temperature" in event:
            device_id = "IOT-TEMP-001"

        if device_id:
            latest[device_id] = event

    devices = {}

    for device_id, name in DEVICE_NAMES.items():
        event = latest.get(device_id)

        devices[device_id] = {
            "device_id": device_id,
            "name": name,
            "online": event is not None,
            "status": (
                event.get("status", "unknown")
                if event else "waiting_for_data"
            ),
            "value": (
                get_event_value(event)
                if event else None
            ),
            "timestamp": (
                event.get("timestamp")
                or event.get("received_at")
                or event.get("created_at")
                if event else None
            ),
            "simulated": (
                event.get("simulated", False)
                if event else False
            ),
            "latest_event": event,
            "security_status": "normal"
        }

    return devices


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/status")
def api_status():
    events = read_iot_events()
    devices = get_latest_device_states(events)

    temperature = None
    latest_event = None

    # Find the latest temperature sensor reading.
    for event in reversed(events):
        if is_temperature_event(event):
            reading = get_event_value(event)

            if reading is not None:
                temperature = reading
                latest_event = event
                break

    try:
        suricata_alerts = get_suricata_alerts()
    except Exception as error:
        print("Suricata error:", error)
        suricata_alerts = []

    try:
        zeek_data = get_zeek_data()
    except Exception as error:
        print("Zeek error:", error)
        zeek_data = {
            "connections": [],
            "connection_count": 0,
            "notices": [],
            "http_event_count": 0
        }

    try:
        # Pass IoT events into the incident engine as well.
        incidents = process_security_events(
            suricata_alerts,
            zeek_data,
            events
        )
    except Exception as error:
        print("Incident engine error:", error)
        incidents = []

    open_incidents = [
        incident for incident in incidents
        if incident["status"] == "open"
    ]

    incident_counts = {
        "critical": sum(
            1 for item in open_incidents
            if item["severity"] == "critical"
        ),
        "high": sum(
            1 for item in open_incidents
            if item["severity"] == "high"
        ),
        "medium": sum(
            1 for item in open_incidents
            if item["severity"] == "medium"
        ),
        "low": sum(
            1 for item in open_incidents
            if item["severity"] == "low"
        )
    }

    online_count = sum(
        1 for device in devices.values()
        if device["online"]
    )

    normal_count = sum(
        1 for device in devices.values()
        if device["online"] and device["status"] in [
            "locked",
            "active",
            "no_movement",
            "clear",
            "ready",
            "normal"
        ]
    )

    return jsonify({
        "device_count": len(DEVICE_NAMES),
        "online_count": online_count,
        "normal_count": normal_count,
        "alert_count": len(suricata_alerts),
        "critical_count": incident_counts["critical"],
        "temperature": temperature,
        "latest_event": latest_event,
        "devices": devices,
        "recent_events": get_recent_events(events),
        "security_alerts": suricata_alerts,
        "zeek": zeek_data,
        "incidents": incidents,
        "open_incident_count": len(open_incidents),
        "incident_counts": incident_counts,
        "last_updated": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    })


@app.route("/api/security")
def security_status():
    try:
        return jsonify({
            "suricata": get_suricata_alerts(),
            "zeek": get_zeek_data(),
            "incidents": get_incidents()
        })
    except Exception as error:
        return jsonify({"error": str(error)}), 500


@app.route("/api/incidents")
def incidents_status():
    return jsonify({
        "incidents": get_incidents()
    })


@app.route("/api/incidents/<int:incident_id>/status", methods=["POST"])
def change_incident_status(incident_id):
    data = request.get_json(silent=True) or {}
    status = data.get("status", "")

    if not update_incident_status(incident_id, status):
        return jsonify({
            "success": False,
            "error": "Invalid status or incident not found"
        }), 400

    return jsonify({
        "success": True,
        "incident_id": incident_id,
        "status": status
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
