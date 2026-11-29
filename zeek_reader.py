import json
import os
from datetime import datetime, timezone

ZEEK_DIR = os.environ.get("ZEEK_LOG_DIR", "/opt/zeek/logs/current")


def read_last_lines(path, limit=15):
    try:
        with open(path, "rb") as file:
            file.seek(0, os.SEEK_END)
            position = file.tell()
            data = b""
            block_size = 8192

            while position > 0 and data.count(b"\n") <= limit:
                size = min(block_size, position)
                position -= size
                file.seek(position)
                data = file.read(size) + data

        return data.splitlines()[-limit:]

    except FileNotFoundError:
        return []
    except OSError as error:
        print(f"Zeek log error ({path}): {error}")
        return []


def get_zeek_fields(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as file:
            for line in file:
                if line.startswith("#fields"):
                    return line.rstrip("\r\n").split("\t")[1:]
                if line and not line.startswith("#"):
                    break
    except OSError:
        return []

    return []


def get_log_format(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as file:
            for line in file:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                return "JSON" if stripped.startswith("{") else "TSV"
    except OSError:
        return "missing"

    return "empty"


def read_zeek_log(filename, limit=15):
    path = os.path.join(ZEEK_DIR, filename)
    lines = read_last_lines(path, limit + 30)
    data_lines = [
        line.decode("utf-8", errors="replace").rstrip("\r\n")
        for line in lines
        if line.strip() and not line.startswith(b"#")
    ]

    if not data_lines:
        return []

    records = []
    if data_lines[-1].lstrip().startswith("{"):
        for line in data_lines:
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    records.append(record)
            except json.JSONDecodeError:
                continue
    else:
        fields = get_zeek_fields(path)
        if not fields:
            return []

        for line in data_lines:
            values = line.split("\t")
            if len(values) == len(fields):
                records.append(dict(zip(fields, values)))

    return records[-limit:][::-1]


def format_timestamp(value):
    try:
        return datetime.fromtimestamp(
            float(value), timezone.utc
        ).isoformat()
    except (ValueError, TypeError, OverflowError):
        return "Unknown"


def get_zeek_data():
    conn_path = os.path.join(ZEEK_DIR, "conn.log")
    notice_path = os.path.join(ZEEK_DIR, "notice.log")
    http_path = os.path.join(ZEEK_DIR, "http.log")
    connections = read_zeek_log("conn.log")
    notices = read_zeek_log("notice.log")
    http_events = read_zeek_log("http.log")

    recent_connections = []
    for event in connections:
        recent_connections.append({
            "timestamp": format_timestamp(event.get("ts")),
            "source_ip": event.get("id.orig_h", "Unknown"),
            "destination_ip": event.get("id.resp_h", "Unknown"),
            "destination_port": event.get("id.resp_p", "Unknown"),
            "protocol": event.get("proto", "Unknown"),
            "service": event.get("service", "Unknown"),
            "state": event.get("conn_state", "Unknown")
        })

    existing_logs = [
        path for path in (conn_path, notice_path, http_path)
        if os.path.isfile(path)
    ]
    if not existing_logs:
        feed_status = f"Zeek logs not found in {ZEEK_DIR}"
    else:
        log_format = get_log_format(conn_path)
        feed_status = (
            f"Zeek logs connected ({log_format})"
            if log_format in {"JSON", "TSV"}
            else f"Zeek logs found, but conn.log is {log_format}"
        )

    return {
        "connections": recent_connections,
        "connection_count": len(connections),
        "notices": notices,
        "http_event_count": len(http_events),
        "http_events": http_events,
        "feed_status": feed_status,
        "log_directory": ZEEK_DIR
    }
