
import json
import os

EVE_FILE = os.environ.get("SURICATA_EVE_FILE", "/var/log/suricata/eve.json")


def get_feed_status():
    if not os.path.isfile(EVE_FILE):
        return f"Suricata EVE log not found: {EVE_FILE}"
    if not os.access(EVE_FILE, os.R_OK):
        return f"Suricata EVE log is not readable: {EVE_FILE}"
    return f"Suricata EVE log connected: {EVE_FILE}"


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
        print(f"Log read error ({path}): {error}")
        return []


def get_suricata_alerts(limit=20):
    alerts = []

    for line in read_last_lines(EVE_FILE, max_lines=1500):
        try:
            event = json.loads(line)

            if event.get("event_type") == "alert":
                alert = event.get("alert", {})

                alerts.append({
                    "timestamp": event.get("timestamp", "Unknown"),
                    "source_ip": event.get("src_ip", "Unknown"),
                    "destination_ip": event.get("dest_ip", "Unknown"),
                    "signature": alert.get("signature", "Unknown alert"),
                    "severity": alert.get("severity", "Unknown"),
                    "category": alert.get("category", "Unknown")
                })

        except (json.JSONDecodeError, UnicodeDecodeError):
            continue

    return alerts[-limit:][::-1]
