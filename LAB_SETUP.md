# SMARTCARE Kali / Ubuntu lab setup

SMARTCARE is intended to run on the Ubuntu monitoring host. Kali should be on an isolated lab network and should only send test traffic to systems you own. The dashboard checks for new data every two seconds.

## Start the Ubuntu project with one command

After the repository, virtual environment and IoT scripts are in place, stop any copies already running in separate terminals. Pull the latest launcher once, then add this shortcut once:

```bash
cd ~/iot-lab/smart-house-dashboard && git pull origin main
echo 'alias smartcare="$HOME/iot-lab/smart-house-dashboard/start_smartcare.sh"' >> ~/.bashrc
source ~/.bashrc
```

After that, start the Ubuntu project from any new terminal with the short command:

```bash
smartcare
```

Each launcher run starts the IoT receiver, simulator and dashboard fresh. It first stops existing processes matching the IoT project scripts and clears any remaining listeners on ports 5000 and 8080, then starts the receiver, simulator and dashboard. **Any process listening on port 5000 or 8080 will be terminated** so SMARTCARE can bind those ports. Reserve both ports for this project while running SMARTCARE.

The launcher starts Suricata if needed and checks Zeek with `zeekctl`, deploying it if it is not running. While the launcher stays open, it checks the dashboard, the IoT processes it started, Suricata and Zeek every five seconds and attempts to restart a component if it exits. It keeps logs for processes it starts in `~/iot-lab/logs`. Press Ctrl+C in that terminal to stop the dashboard and IoT processes it started. Suricata and Zeek remain running as monitoring services.

The health monitor provides best-effort recovery; it cannot prevent every crash or recover from missing permissions, invalid configuration, hardware/kernel faults or repeated application errors. If a component cannot be restarted, the launcher prints a diagnostic command and the relevant service logs should be checked.

Open `http://127.0.0.1:5000` on Ubuntu or `http://<ubuntu-lab-ip>:5000` from another computer on the lab network. Sign in with `admin` / `admin`.

## Run on Ubuntu

From this project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export IOT_EVENTS_LOG="$HOME/iot-lab/iot_events.log"
export SURICATA_EVE_FILE="/var/log/suricata/eve.json"
export ZEEK_LOG_DIR="/opt/zeek/logs/current"
waitress-serve --listen=0.0.0.0:5000 --connection-limit=64 --channel-timeout=30 app:app
```

Open `http://<ubuntu-lab-ip>:5000` from Windows. The account running SMARTCARE needs read access to the Suricata and Zeek logs. Keep port 5000 on the host-only lab network.

The prototype sign-in is `admin` / `admin`. The sidebar profile uses demo contact details by default; set `SMARTCARE_ADMIN_NAME`, `SMARTCARE_ADMIN_PHONE`, and `SMARTCARE_ADMIN_EMAIL` before starting the app to replace them. The profile masks the password after sign-in.

The log paths can be changed with `IOT_EVENTS_LOG`, `SURICATA_EVE_FILE`, and `ZEEK_LOG_DIR`. The dashboard reads a bounded tail of the logs and refreshes without overlapping requests. Feed badges on the Security, Network, and Recent Events pages say whether each configured log is found and readable.

Zeek can write either TSV or JSON. SMARTCARE reads both formats. If you want Zeek's JSON format, add `@load policy/tuning/json-logs` to Zeek's site configuration and restart Zeek; Zeek's own logs otherwise commonly use TSV.

The pages use different sources: **Security monitoring** shows Suricata `alert` records from `eve.json`; **Network monitoring** shows recent Zeek `conn.log` rows and `notice.log` notices; **Recent events** shows JSON-lines records from `IOT_EVENTS_LOG`. Suricata EVE must have alert logging enabled, the Ubuntu user must be able to read its log, the sensor must see the Kali-to-target traffic, and a loaded rule must match before an alert appears.

## Link alerts to one IoT device

Suricata reports the destination IP, not the logical name of a simulated device. Configure the address assigned to each test device before expecting the dashboard to turn only that card red. For example, set `IOT_DEVICE_IPS` before starting the app:

```bash
export IOT_DEVICE_IPS='{"IOT-DOOR-001":"10.10.0.21","IOT-CCTV-001":"10.10.0.22","IOT-MOTION-001":"10.10.0.23","IOT-TEMP-001":"10.10.0.24","IOT-SMOKE-001":"10.10.0.25","IOT-HELP-001":"10.10.0.26"}'
```

Replace those example addresses with the actual lab IPs. An active, non-informational alert turns red only the device whose ID, name, or destination IP matches. If all tests target one Ubuntu IP, the monitor cannot infer which logical IoT card was affected; give each test target a distinct address or include its `target_device_id` in the alert evidence.

Temperature readings from the IoT JSON-lines log take priority. If no temperature event is arriving, the page keeps the sensor card visible and shows an estimated value with a note that it is waiting for the sensor. It does not claim that an estimate came from physical hardware.

## Five bounded test scenarios

Run these only on the isolated lab network and against the matching test target. They are detection exercises, not instructions to exploit a real device.

| Test | Logical device | What it checks |
| --- | --- | --- |
| Low-rate port scan | Smart Front Door | Network scan alert reaches Suricata and maps by destination IP. |
| A few failed logins to a disposable test account | CCTV Camera | Authentication-failure / brute-force rule and user guidance. Do not use a real account. |
| A harmless SQL-injection-shaped request to a test route | Motion Sensor | Web IDS rule detects the request string; the app must not execute it. |
| A lookup for a reserved `.invalid` test name | Temperature Sensor | DNS monitoring and suspicious-query rule. |
| An encoded traversal-shaped request to a static test path | Smoke Detector | Web IDS alerting without reading or changing files. |

Use a distinct target IP for each test device. Keep the attempts small and stop if the service slows or behaves unexpectedly. Do not run load floods, ransomware, credential theft, or destructive payloads for this project. These alerts appear only when Suricata is monitoring the Kali-to-Ubuntu path, EVE JSON alert logging is enabled, and an installed rule matches the traffic. A test that produces no Suricata alert will not create a red device card.

The guide in the Message Centre translates detected alert names into plain-language precautions. Unknown alert names get a cautious general explanation rather than being presented as a confirmed compromise.
