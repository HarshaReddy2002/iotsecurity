
import json
import os
from datetime import datetime, timezone

ZEEK_DIR = "/opt/zeek/logs/current"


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

    except OSError as error:
        print(f"Zeek log error ({path}): {error}")
        return []


def read_zeek_log(filename, limit=15):
    path = os.path.join(ZEEK_DIR, filename)
    records = []

    for line in read_last_lines(path, limit):
        try:
            record = json.loads(line)
            if isinstance(record, dict):
                records.append(record)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue

    return records[::-1]


def get_zeek_data():
    connections = read_zeek_log("conn.log")
    notices = read_zeek_log("notice.log")
    http_events = read_zeek_log("http.log")

    recent_connections = []

    for event in connections:
        timestamp = event.get("ts")

        recent_connections.append({
            "timestamp": (
                datetime.fromtimestamp(
                    timestamp, timezone.utc
                ).isoformat()
                if isinstance(timestamp, (int, float))
                else "Unknown"
            ),
            "source_ip": event.get("id.orig_h", "Unknown"),
            "destination_ip": event.get("id.resp_h", "Unknown"),
            "destination_port": event.get("id.resp_p", "Unknown"),
            "protocol": event.get("proto", "Unknown"),
            "service": event.get("service", "Unknown"),
            "state": event.get("conn_state", "Unknown")
        })

    return {
        "connections": recent_connections,
        "connection_count": len(connections),
        "notices": notices,
        "http_event_count": len(http_events)
    }
