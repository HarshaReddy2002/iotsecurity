#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="${HOME}/iot-lab"
VENV_DIR="${PROJECT_DIR}/venv"
LOG_DIR="${LAB_DIR}/logs"
EVE_LOG="/var/log/suricata/eve.json"
ZEEK_DIR="/opt/zeek/logs/current"
ZEEKCTL="/opt/zeek/bin/zeekctl"
PIDS=()
IOT_SERVER_PID=""
IOT_SIMULATOR_PID=""
DASHBOARD_PID=""
IOT_RECEIVER_ALREADY_RUNNING=0

cleanup() {
    trap - EXIT INT TERM
    echo
    echo "Stopping SMARTCARE dashboard and IoT processes started by this launcher..."
    for pid in "${PIDS[@]}"; do
        kill "${pid}" 2>/dev/null || true
    done
    for pid in "${PIDS[@]}"; do
        wait "${pid}" 2>/dev/null || true
    done
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for required_file in \
    "${LAB_DIR}/iot_server.py" \
    "${LAB_DIR}/iot_device_simulator.py" \
    "${PROJECT_DIR}/app.py" \
    "${VENV_DIR}/bin/waitress-serve"; do
    if [[ ! -f "${required_file}" ]]; then
        echo "Required file not found: ${required_file}" >&2
        exit 1
    fi
done
if [[ ! -x "${VENV_DIR}/bin/waitress-serve" ]]; then
    echo "Waitress is not executable in ${VENV_DIR}. Activate the venv and install the project requirements first." >&2
    exit 1
fi
if [[ ! -x "${ZEEKCTL}" ]]; then
    echo "ZeekControl was not found at ${ZEEKCTL}. Install Zeek there or update ZEEKCTL in this launcher." >&2
    exit 1
fi

port_is_busy() {
    python3 - "$1" <<'PY'
import socket
import sys

sock = socket.socket()
try:
    sock.bind(("0.0.0.0", int(sys.argv[1])))
except OSError:
    sys.exit(0)
finally:
    sock.close()
sys.exit(1)
PY
}

if port_is_busy 5000; then
    echo "Port 5000 is already in use. If SMARTCARE is already running, open http://127.0.0.1:5000; otherwise stop the process using port 5000 and retry." >&2
    exit 1
fi

if port_is_busy 8080; then
    if pgrep -f '[i]ot_server.py' >/dev/null; then
        IOT_RECEIVER_ALREADY_RUNNING=1
        echo "IoT receiver is already running on port 8080; reusing it."
    else
        echo "Port 8080 is already in use, but iot_server.py was not found. Check the service using that port." >&2
        exit 1
    fi
fi

if ! systemctl is-active --quiet suricata; then
    echo "Starting Suricata (sudo may ask for your password)..."
    sudo systemctl start suricata
fi

echo "Checking Zeek configuration..."
sudo "${ZEEKCTL}" check
ZEEK_STATUS="$(sudo "${ZEEKCTL}" status 2>&1 || true)"
if ! grep -Eq 'zeek[[:space:]]+standalone[[:space:]]+localhost[[:space:]]+running' <<<"${ZEEK_STATUS}"; then
    echo "Zeek is not running; deploying it..."
    sudo "${ZEEKCTL}" deploy
    ZEEK_STATUS="$(sudo "${ZEEKCTL}" status 2>&1 || true)"
fi
if ! grep -Eq 'zeek[[:space:]]+standalone[[:space:]]+localhost[[:space:]]+running' <<<"${ZEEK_STATUS}"; then
    echo "Zeek did not start. The dashboard will launch in degraded mode; check: sudo ${ZEEKCTL} diag" >&2
else
    echo "Zeek is running and writing to ${ZEEK_DIR}."
fi
if ! systemctl is-active --quiet suricata; then
    echo "Suricata did not start. Check: sudo systemctl status suricata" >&2
    exit 1
fi

mkdir -p "${LOG_DIR}"
export IOT_EVENTS_LOG="${LAB_DIR}/iot_events.log"
export SURICATA_EVE_FILE="${EVE_LOG}"
export ZEEK_LOG_DIR="${ZEEK_DIR}"
export PYTHONUNBUFFERED=1

if [[ ! -r "${EVE_LOG}" ]]; then
    echo "Warning: ${EVE_LOG} is not readable; Suricata alerts may not appear."
fi

cd "${LAB_DIR}"
if [[ "${IOT_RECEIVER_ALREADY_RUNNING}" -eq 0 ]]; then
    python3 "${LAB_DIR}/iot_server.py" >>"${LOG_DIR}/iot_server.log" 2>&1 &
    IOT_SERVER_PID=$!
    PIDS+=("${IOT_SERVER_PID}")

    echo "Waiting for the IoT receiver on port 8080..."
    RECEIVER_READY=0
    for _ in {1..15}; do
        if ! kill -0 "${IOT_SERVER_PID}" 2>/dev/null; then
            echo "The IoT receiver stopped. Check ${LOG_DIR}/iot_server.log" >&2
            exit 1
        fi
        if python3 -c 'import socket; s=socket.create_connection(("127.0.0.1", 8080), timeout=1); s.close()' 2>/dev/null; then
            RECEIVER_READY=1
            break
        fi
        sleep 1
    done
    if [[ "${RECEIVER_READY}" -ne 1 ]]; then
        echo "The IoT receiver did not open port 8080. Check ${LOG_DIR}/iot_server.log" >&2
        exit 1
    fi
fi

if pgrep -f '[i]ot_device_simulator.py' >/dev/null; then
    echo "IoT device simulator is already running; reusing it."
else
    python3 "${LAB_DIR}/iot_device_simulator.py" >>"${LOG_DIR}/iot_device_simulator.log" 2>&1 &
    IOT_SIMULATOR_PID="$!"
    PIDS+=("${IOT_SIMULATOR_PID}")
fi

cd "${PROJECT_DIR}"
echo "Starting SMARTCARE. Logs: ${LOG_DIR}"
echo "Dashboard: http://127.0.0.1:5000"
echo "Sign in with admin / admin"
echo "Press Ctrl+C to stop the dashboard and IoT processes."
"${VENV_DIR}/bin/waitress-serve" \
    --listen=0.0.0.0:5000 \
    --connection-limit=64 \
    --channel-timeout=30 \
    app:app &
DASHBOARD_PID=$!
PIDS+=("${DASHBOARD_PID}")

echo "SMARTCARE health monitor is active. Failed child processes will be restarted."
while true; do
    sleep 5

    if [[ -n "${IOT_SERVER_PID}" ]] && ! kill -0 "${IOT_SERVER_PID}" 2>/dev/null; then
        echo "IoT receiver exited; restarting it. See ${LOG_DIR}/iot_server.log"
        python3 "${LAB_DIR}/iot_server.py" >>"${LOG_DIR}/iot_server.log" 2>&1 &
        IOT_SERVER_PID="$!"
        PIDS+=("${IOT_SERVER_PID}")
    fi

    if [[ -n "${IOT_SIMULATOR_PID}" ]] && ! kill -0 "${IOT_SIMULATOR_PID}" 2>/dev/null; then
        echo "IoT device simulator exited; restarting it. See ${LOG_DIR}/iot_device_simulator.log"
        python3 "${LAB_DIR}/iot_device_simulator.py" >>"${LOG_DIR}/iot_device_simulator.log" 2>&1 &
        IOT_SIMULATOR_PID="$!"
        PIDS+=("${IOT_SIMULATOR_PID}")
    fi

    if ! kill -0 "${DASHBOARD_PID}" 2>/dev/null; then
        echo "Dashboard process exited; restarting it."
        "${VENV_DIR}/bin/waitress-serve" \
            --listen=0.0.0.0:5000 \
            --connection-limit=64 \
            --channel-timeout=30 \
            app:app &
        DASHBOARD_PID="$!"
        PIDS+=("${DASHBOARD_PID}")
    fi

    if ! systemctl is-active --quiet suricata; then
        echo "Suricata stopped; attempting to start it."
        if ! sudo -n systemctl start suricata; then
            echo "Could not restart Suricata automatically. Check: sudo systemctl status suricata" >&2
        fi
    fi

    ZEEK_STATUS="$(sudo -n "${ZEEKCTL}" status 2>&1 || true)"
    if ! grep -Eq 'zeek[[:space:]]+standalone[[:space:]]+localhost[[:space:]]+running' <<<"${ZEEK_STATUS}"; then
        echo "Zeek is not running; attempting to deploy it."
        if ! sudo -n "${ZEEKCTL}" deploy; then
            echo "Could not restart Zeek automatically. Check: sudo ${ZEEKCTL} diag" >&2
        fi
    fi
done
