# PacketIQ Remote Capture Agent

The **PacketIQ Remote Capture Agent** is a lightweight Python service that runs on a Linux host with direct network visibility and `CAP_NET_RAW` packet-capture capability. It executes the C++17 DPI engine (`packetiq_engine`) locally and streams telemetry, flows, packet-loss metrics, and AI threat alerts to the cloud-hosted PacketIQ FastAPI backend over an authenticated WebSocket (`/ws/agent`).

> **Important Traffic Visibility Note:**
> A packet capture agent can only inspect traffic that physically or virtually traverses the network interface of the machine where it runs (e.g., the monitored Linux workstation/server itself, a Linux gateway/router, or a host connected to a switch SPAN / mirror port). Running the capture agent on an isolated container or unrelated host will only observe that host's own traffic.

---

## 1. Architecture

```text
Linux Network Interface (AF_PACKET raw socket, CAP_NET_RAW)
   └──► C++17 DPI Engine (packetiq_engine --live <iface> --json)
           └──► stdout NDJSON stream
                   └──► Python Capture Agent (capture-agent/agent.py)
                           └──► Authenticated WebSocket (wss://<backend>/ws/agent)
                                   └──► FastAPI Backend
                                           ├──► Database (Sessions, Alerts, Loss)
                                           └──► Dashboard WebSocket (/ws/monitoring)
                                                   └──► React UI
```

### WebSocket Disconnect & Process Cleanup Policy
- When the WebSocket connection to the backend drops during an active capture, the agent **keeps `packetiq_engine` running for `WS_DISCONNECT_GRACE_SEC` (default: `60` seconds)** while attempting exponential-backoff reconnection and buffering critical threat alerts (up to 100 alerts).
- If the agent reconnects within the grace window, it re-authenticates, reports its active `session_id` and `engine_state: "RUNNING"`, flushes buffered alerts, and resumes streaming seamlessly.
- If the backend remains unreachable past `WS_DISCONNECT_GRACE_SEC`, or when the agent receives `SIGINT`/`SIGTERM`, the agent cleanly terminates `packetiq_engine` (`SIGCONT` if paused → `SIGINT` → `SIGTERM` → `SIGKILL`) so no orphaned capture processes remain.

---

## 2. Prerequisites & C++ Engine Build

On the Linux capture host (Ubuntu 20.04+/Debian 11+/Fedora/Arch):

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake g++ python3 python3-venv libcap2-bin
```

Build the C++17 DPI engine:

```bash
cd /opt/packetiq   # or your cloned repository path
bash scripts/build_engine.sh
```

Verify the binary exists:

```bash
ls -la engine/build/packetiq_engine
```

---

## 3. Minimal Linux Permissions (`CAP_NET_RAW`)

**Do not run the FastAPI backend as root**, and avoid running the Python capture agent as `root`. Grant only the minimum Linux capability (`CAP_NET_RAW`) directly to the compiled C++ engine binary:

```bash
sudo setcap cap_net_raw+ep /opt/packetiq/engine/build/packetiq_engine
getcap /opt/packetiq/engine/build/packetiq_engine
# Expected output:
# /opt/packetiq/engine/build/packetiq_engine cap_net_raw=ep
```

Test non-root interface enumeration:

```bash
/opt/packetiq/engine/build/packetiq_engine --list-interfaces
```

*(Note: If you recompile `packetiq_engine`, re-run `sudo setcap cap_net_raw+ep ...` because replacing the binary clears file capabilities.)*

---

## 4. Python Environment & Configuration

Create an isolated virtual environment for the capture agent:

```bash
cd /opt/packetiq/capture-agent
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
```

Create your environment config from the template:

```bash
cp config.env.example config.env
chmod 600 config.env
```

Edit `config.env`:

```ini
BACKEND_WS_URL="wss://your-deployed-packetiq-backend.example.com/ws/agent"
CAPTURE_AGENT_TOKEN="your-strong-random-token-matching-backend"
AGENT_ID="office-gateway-01"
ENGINE_PATH="/opt/packetiq/engine/build/packetiq_engine"
HEARTBEAT_INTERVAL_SEC=10
RECONNECT_BASE_DELAY_SEC=2
RECONNECT_MAX_DELAY_SEC=30
WS_DISCONNECT_GRACE_SEC=60
LOG_LEVEL="INFO"
```

### Security Rules
- Always use **`wss://`** (TLS) in production so tokens and telemetry are encrypted in transit.
- `CAPTURE_AGENT_TOKEN` must match `CAPTURE_AGENT_TOKEN` (or an entry in `CAPTURE_AGENT_TOKENS`) on the FastAPI backend.
- Never embed `CAPTURE_AGENT_TOKEN` in frontend/React code or commit `config.env` to Git.
- The agent validates all parameters and only executes `packetiq_engine` directly (`shell=False`) with strictly allowlisted arguments.

---

## 5. Running Manually

```bash
cd /opt/packetiq/capture-agent
AGENT_ENV_FILE=/opt/packetiq/capture-agent/config.env .venv/bin/python agent.py
```

---

## 6. Running as a `systemd` Service (Production Linux)

Create a dedicated non-privileged user (optional if not using your own user):

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin packetiq-agent || true
sudo chown -R packetiq-agent:packetiq-agent /opt/packetiq/capture-agent
sudo chmod 600 /opt/packetiq/capture-agent/config.env
```

Create `/etc/systemd/system/packetiq-agent.service`:

```ini
[Unit]
Description=PacketIQ Remote Capture Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=packetiq-agent
Group=packetiq-agent
WorkingDirectory=/opt/packetiq/capture-agent
EnvironmentFile=/opt/packetiq/capture-agent/config.env
ExecStart=/opt/packetiq/capture-agent/.venv/bin/python /opt/packetiq/capture-agent/agent.py
Restart=always
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=15

# Logging to systemd journal
StandardOutput=journal
StandardError=journal
SyslogIdentifier=packetiq-agent

# Hardening (keep CAP_NET_RAW usable via file capability on packetiq_engine)
NoNewPrivileges=false
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
```

> **Note on `NoNewPrivileges`:** Because `packetiq_engine` uses file-based `cap_net_raw+ep` rather than running the agent as root, `NoNewPrivileges` must remain `false` (or use `AmbientCapabilities=CAP_NET_RAW` + `CapabilityBoundingSet=CAP_NET_RAW` if `NoNewPrivileges=true` is desired).

Enable, start, and monitor logs:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now packetiq-agent
sudo systemctl status packetiq-agent
sudo journalctl -u packetiq-agent -f
```

---

## 7. Agent WebSocket Protocol (`/ws/agent`)

All messages are UTF-8 JSON objects containing `type`, `agent_id`, `session_id` (when session-scoped), and UTC ISO-8601 `timestamp`.

| Message `type` | Direction | Purpose |
| :--- | :--- | :--- |
| `authenticate` | Agent → Backend | Initial handshake with `token`, `agent_id`, `hostname`, `agent_version`, `capabilities`. |
| `authenticated` | Backend → Agent | Confirms auth and returns `heartbeat_interval_sec`. |
| `interfaces` | Agent → Backend | Reports interfaces from `packetiq_engine --list-interfaces`. |
| `heartbeat` | Agent → Backend | Periodic liveness ping with `engine_state` and `uptime_seconds`. |
| `heartbeat_ack` | Backend → Agent | Acknowledges heartbeat. |
| `agent_status` | Agent → Backend | Reports `agent_state` (`CONNECTED`, `DISCONNECTED`, `SHUTTING_DOWN`) and `engine_state` (`IDLE`, `STARTING`, `RUNNING`, `PAUSED`, `STOPPING`, `STOPPED`, `FAILED`) separately. |
| `start_capture` | Backend → Agent | Starts `packetiq_engine --live <iface> --json ...` for `session_id`. |
| `pause_capture` | Backend → Agent | Pauses active `session_id` (`SIGSTOP`). |
| `resume_capture` | Backend → Agent | Resumes paused `session_id` (`SIGCONT`). |
| `stop_capture` | Backend → Agent | Gracefully stops `session_id` (`SIGCONT` + `SIGINT`). |
| `command_ack` | Agent → Backend | Confirms `command_id`, `accepted` (`true`/`false`), `engine_state`, and `message`. |
| `stats` | Agent → Backend | Live packet/byte/PPS/BPS snapshot wrapped with `session_id`. |
| `packet_loss` | Agent → Backend | Kernel capture drops vs TCP retransmission snapshot. |
| `flows` | Agent → Backend | Active 5-tuple flow list. |
| `alert` | Agent → Backend | Detected threat alert with XAI drivers. |
| `error` | Bidirectional | Structured error `{code, message, fatal}` for auth, engine crashes, or validation failures. |
