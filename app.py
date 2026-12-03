
from flask import (
    Flask,
    render_template,
    jsonify,
    request,
    redirect,
    url_for,
    session
)
from functools import wraps
import json
import math
import os
import secrets
import threading
from datetime import datetime, timedelta
from werkzeug.security import check_password_hash, generate_password_hash

from suricata_reader import get_suricata_alerts, get_feed_status as get_suricata_feed_status
from zeek_reader import get_zeek_data

from security.incident_engine import (
    process_security_events,
    get_incidents,
    update_incident_status,
    classify_suricata_alert
)

app = Flask(__name__)
app.secret_key = os.environ.get("SMARTCARE_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8)
)

ADMIN_USERNAME = os.environ.get("SMARTCARE_ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.environ.get("SMARTCARE_ADMIN_PASSWORD_HASH") or generate_password_hash("admin")
ADMIN_PROFILE = {
    "name": os.environ.get("SMARTCARE_ADMIN_NAME", "SMARTCARE Administrator"),
    "phone": os.environ.get("SMARTCARE_ADMIN_PHONE", "+44 7700 900123"),
    "email": os.environ.get("SMARTCARE_ADMIN_EMAIL", "admin@smartcare.local")
}

_incident_lock = threading.Lock()
_last_incident_source_signature = None

IOT_LOG = os.path.expanduser(
    os.environ.get("IOT_EVENTS_LOG", "~/iot-lab/iot_events.log")
)
IOT_EVENTS_READ_LIMIT = int(os.environ.get("IOT_EVENTS_READ_LIMIT", "1000"))

DEVICE_NAMES = {
    "IOT-DOOR-001": "Smart Front Door",
    "IOT-CCTV-001": "CCTV Camera",
    "IOT-MOTION-001": "Motion Sensor",
    "IOT-TEMP-001": "Temperature Sensor",
    "IOT-SMOKE-001": "Smoke Detector",
    "IOT-HELP-001": "Emergency Assistance"
}

DEFAULT_DEVICE_STATES = {
    "IOT-DOOR-001": "locked",
    "IOT-CCTV-001": "active",
    "IOT-MOTION-001": "no_movement",
    "IOT-TEMP-001": "normal",
    "IOT-SMOKE-001": "clear",
    "IOT-HELP-001": "ready"
}

try:
    DEVICE_IPS = json.loads(os.environ.get("IOT_DEVICE_IPS", "{}"))
    if not isinstance(DEVICE_IPS, dict):
        DEVICE_IPS = {}
except json.JSONDecodeError:
    DEVICE_IPS = {}

PAGES = {
    "overview": ("Overview", "A clear view of device health and security activity."),
    "security": ("Security monitoring", "Review intrusion detection alerts from Suricata."),
    "incidents": ("Message centre", "Plain-language explanations and practical steps for security alerts."),
    "network": ("Network monitoring", "See recent connection and web activity."),
    "events": ("Recent events", "Review the latest readings received from IoT devices.")
}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("authenticated") is not True:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("authenticated") is True:
        return redirect(url_for("dashboard"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if (
            username == ADMIN_USERNAME
            and check_password_hash(ADMIN_PASSWORD_HASH, password)
        ):
            session.clear()
            session.permanent = True
            session["authenticated"] = True
            session["username"] = ADMIN_USERNAME
            return redirect(url_for("dashboard"))
        error = "Username or password is incorrect."

    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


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

    except FileNotFoundError:
        return []
    except OSError as error:
        print(f"IoT log error: {error}")
        return []


def read_iot_events():
    events = []

    for line in read_last_lines(IOT_LOG, max_lines=IOT_EVENTS_READ_LIMIT):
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
    estimated_temperature = round(
        21.5 + math.sin(datetime.now().timestamp() / 45) * 0.4,
        1
    )

    for device_id, name in DEVICE_NAMES.items():
        event = latest.get(device_id)
        event_value = get_event_value(event) if event else None
        simulated = (
            event is None
            or event.get("simulated", False)
            or (device_id == "IOT-TEMP-001" and event_value is None)
        )
        estimated_value = (
            estimated_temperature
            if device_id == "IOT-TEMP-001" else None
        )
        if device_id == "IOT-TEMP-001" and event_value is None:
            event_value = estimated_value

        devices[device_id] = {
            "device_id": device_id,
            "name": name,
            "online": True,
            "status": (
                event.get("status") or DEFAULT_DEVICE_STATES[device_id]
                if event else DEFAULT_DEVICE_STATES[device_id]
            ),
            "value": event_value if event else estimated_value,
            "timestamp": (
                event.get("timestamp")
                or event.get("received_at")
                or event.get("created_at")
                if event else datetime.now().isoformat()
            ),
            "simulated": simulated,
            "has_live_event": bool(
                event and not event.get("simulated", False)
            ),
            "latest_event": event,
            "security_status": "normal"
        }

    return devices


def get_device_addresses(device_id, event):
    addresses = set()
    event = event or {}

    for key in (
        "ip", "ip_address", "address", "local_ip",
        "private_ip", "network_ip"
    ):
        value = event.get(key)
        if value:
            addresses.add(str(value).strip())

    configured = DEVICE_IPS.get(device_id, [])
    if isinstance(configured, str):
        configured = [configured]

    if isinstance(configured, list):
        addresses.update(
            str(value).strip()
            for value in configured
            if value
        )

    return addresses


def link_incidents_to_devices(incidents, devices):
    """Attach known device IDs/names to alerts using explicit target data or IPs."""
    linked = {device_id: [] for device_id in devices}

    for incident in incidents:
        try:
            evidence = json.loads(incident.get("evidence") or "{}")
        except (json.JSONDecodeError, TypeError):
            evidence = {}

        if not isinstance(evidence, dict):
            evidence = {}

        target_ids = {
            str(value).strip()
            for value in (
                incident.get("device_id"),
                evidence.get("target_device_id"),
                evidence.get("affected_device_id"),
                evidence.get("device_id")
            )
            if value
        }
        target_names = {
            str(value).strip().casefold()
            for value in (
                incident.get("device_name"),
                evidence.get("target_device_name"),
                evidence.get("device_name")
            )
            if value and str(value).strip().casefold() != "unknown device"
        }
        target_ips = {
            str(value).strip()
            for value in (
                incident.get("destination_ip"),
                evidence.get("destination_ip"),
                evidence.get("dest_ip"),
                evidence.get("target_ip"),
                evidence.get("device_ip")
            )
            if value and str(value).strip().casefold() != "unknown"
        }

        for device_id, device in devices.items():
            latest_event = device.get("latest_event") or {}
            addresses = get_device_addresses(device_id, latest_event)
            matches = (
                device_id in target_ids
                or device["name"].casefold() in target_names
                or bool(addresses.intersection(target_ips))
            )
            if matches:
                incident["device_id"] = device_id
                incident["device_name"] = device["name"]
                linked[device_id].append(incident)

    return linked


def get_source_signature():
    paths = [
        IOT_LOG,
        os.environ.get("SURICATA_EVE_FILE", "/var/log/suricata/eve.json"),
        os.path.join(
            os.environ.get("ZEEK_LOG_DIR", "/opt/zeek/logs/current"),
            "conn.log"
        ),
        os.path.join(
            os.environ.get("ZEEK_LOG_DIR", "/opt/zeek/logs/current"),
            "notice.log"
        ),
        os.path.join(
            os.environ.get("ZEEK_LOG_DIR", "/opt/zeek/logs/current"),
            "http.log"
        )
    ]
    signature = []

    for path in paths:
        try:
            stat = os.stat(path)
            signature.append((stat.st_mtime_ns, stat.st_size))
        except OSError:
            signature.append(None)

    return tuple(signature)


def load_incidents_if_sources_changed(suricata_alerts, zeek_data, events):
    global _last_incident_source_signature
    signature = get_source_signature()

    with _incident_lock:
        if signature != _last_incident_source_signature:
            process_security_events(suricata_alerts, zeek_data, events)
            _last_incident_source_signature = signature

        return get_incidents()


@app.route("/", defaults={"page": "overview"})
@app.route("/<page>")
@login_required
def dashboard(page):
    if page not in PAGES:
        from flask import abort
        abort(404)

    title, description = PAGES[page]
    return render_template(
        "dashboard.html",
        page=page,
        page_title=title,
        page_description=description,
        profile=ADMIN_PROFILE,
        admin_username=ADMIN_USERNAME
    )


@app.route("/api/status")
@login_required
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

    temperature_simulated = devices["IOT-TEMP-001"]["simulated"]
    if temperature is None:
        temperature = devices["IOT-TEMP-001"]["value"]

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
        incidents = load_incidents_if_sources_changed(
            suricata_alerts,
            zeek_data,
            events
        )
    except Exception as error:
        print("Incident engine error:", error)
        incidents = []

    for device_id, device in devices.items():
        device["ip_addresses"] = sorted(
            get_device_addresses(device_id, device.get("latest_event"))
        )

    security_threats = []
    for alert in suricata_alerts:
        if not isinstance(alert, dict):
            continue
        classification = classify_suricata_alert(alert)
        if classification["severity"] == "info":
            continue
        security_threats.append({
            "timestamp": alert.get("timestamp"),
            "source_ip": alert.get("source_ip", "Unknown"),
            "destination_ip": alert.get("destination_ip", "Unknown"),
            "signature": alert.get("signature", "Unknown alert"),
            "severity": classification["severity"]
        })

    linked_incidents = link_incidents_to_devices(incidents, devices)
    for device_id, device in devices.items():
        related_incident = next((
            incident for incident in linked_incidents[device_id]
            if incident.get("status") != "resolved"
            and str(incident.get("severity", "")).lower()
                in {"critical", "high", "medium", "low"}
            and not str(incident.get("attack_type", "")).lower().startswith(
                "simulated security test"
            )
            and incident.get("attack_type") != "Zeek traffic capture warning"
        ), None)
        device["security_status"] = (
            "attack" if related_incident else "normal"
        )
        device["security_incident"] = related_incident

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
        if device["security_status"] != "attack"
        and device["online"] and device["status"] in [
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
        "temperature_simulated": temperature_simulated,
        "latest_event": latest_event,
        "devices": devices,
        "source_status": {
            "iot": (
                f"IoT event log connected: {IOT_LOG}"
                if os.path.isfile(IOT_LOG)
                else f"IoT event log not found: {IOT_LOG}"
            ),
            "suricata": get_suricata_feed_status(),
            "zeek": zeek_data.get("feed_status", "Zeek feed unavailable")
        },
        "recent_events": get_recent_events(events),
        "security_alerts": suricata_alerts,
        "security_threats": security_threats,
        "zeek": zeek_data,
        "incidents": incidents,
        "open_incident_count": len(open_incidents),
        "incident_counts": incident_counts,
        "last_updated": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    })


@app.route("/api/security")
@login_required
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
@login_required
def incidents_status():
    return jsonify({
        "incidents": get_incidents()
    })


@app.route("/api/incidents/<int:incident_id>/status", methods=["POST"])
@login_required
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
        debug=False,
        threaded=True
    )
