
from flask import Flask, render_template, jsonify
import json
import os
from datetime import datetime

from suricata_reader import get_suricata_alerts
from zeek_reader import get_zeek_data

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
                event.get("temperature", event.get("value"))
                if event else None
            ),
            "timestamp": (
                event.get("timestamp", event.get("received_at"))
                if event else None
            ),
            "simulated": (
                event.get("simulated", False)
                if event else False
            ),
            "latest_event": event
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

    for event in reversed(events):
        if "temperature" in event:
            temperature = event.get("temperature")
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
        "critical_count": sum(
            1 for alert in suricata_alerts
            if str(alert.get("severity")) == "1"
        ),
        "temperature": temperature,
        "latest_event": latest_event,
        "devices": devices,
        "recent_events": events[-10:][::-1],
        "security_alerts": suricata_alerts,
        "zeek": zeek_data,
        "last_updated": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    })


@app.route("/api/security")
def security_status():
    try:
        return jsonify({
            "suricata": get_suricata_alerts(),
            "zeek": get_zeek_data()
        })
    except Exception as error:
        return jsonify({"error": str(error)}), 500


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
