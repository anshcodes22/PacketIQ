# 🛡️ PacketIQ – AI-Powered Real-Time Deep Packet Inspection & Threat Detection System

[![C++17 Engine](https://img.shields.io/badge/Core%20Engine-C%2B%2B17%20Multithreaded-00599C?logo=c%2B%2B)](engine/)
[![FastAPI Backend](https://img.shields.io/badge/Backend-FastAPI%20%7C%20WebSockets-009688?logo=fastapi)](backend/)
[![React UI](https://img.shields.io/badge/Frontend-React%2018%20%7C%20Tailwind%20CSS-61DAFB?logo=react)](frontend/)
[![Machine Learning](https://img.shields.io/badge/ML%20Intelligence-Random%20Forest%20%2B%20Isolation%20Forest-F7931E?logo=scikit-learn)](ml/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**PacketIQ** is an enterprise-grade, full-stack network intelligence platform that combines a **high-throughput multithreaded C++17 Deep Packet Inspection (DPI) core** with **FastAPI Python orchestration**, **Explainable Machine Learning (XAI)**, and a **real-time React/Tailwind analytics dashboard**.

PacketIQ delivers continuous visibility into wire-level traffic, reconstructs bidirectional 5-tuple flow state machines, detects sophisticated cyberattacks (port scans, SYN floods, obfuscated tunnels, malformed packets), and features a dedicated **Packet Loss Monitoring subsystem** that strictly distinguishes host kernel capture drops from observable network TCP retransmissions.

---

## 🏗️ System Architecture

```text
                               ┌────────────────────────────────────────┐
                               │         PacketIQ React UI (5173)       │
                               │  Vite · Tailwind · Recharts · Lucide   │
                               └──────────────────┬─────────────────────┘
                                                  │
                                   REST APIs (30s) │ WebSockets (/ws/monitoring)
                                                  │
                               ┌──────────────────▼─────────────────────┐
                               │       FastAPI Python Backend (8000)     │
                               │   Async Process Manager · WebSocket Hub │
                               │   Explainable AI Engine · Report Exporter│
                               └───────┬────────────────────────┬───────┘
                                       │                        │
                    Async Subprocess   │                        │ SQLAlchemy ORM
                    NDJSON Stream IPC  │                        │
                               ┌───────▼────────┐      ┌────────▼───────┐
                               │   C++17 Engine │      │ SQLite / PG DB │
                               │(packetiq_engine│      │ Sessions/Flows │
                               └───────┬────────┘      │ Threats / Loss │
                                       │               └────────────────┘
                ┌──────────────────────┴──────────────────────┐
                │                                             │
      ┌─────────▼────────┐                          ┌─────────▼────────┐
      │   Live Capture   │                          │   PCAP Reader    │
      │ Linux AF_PACKET  │                          │ Native Standard  │
      │ RAW Sockets      │                          │ Microsecond PCAP │
      └─────────┬────────┘                          └─────────┬────────┘
                │                                             │
                └──────────────────────┬──────────────────────┘
                                       │
                               ┌───────▼────────┐
                               │ Packet Parser  │
                               │ Eth / IPv4 / L4│
                               └───────┬────────┘
                                       │
                               ┌───────▼────────┐
                               │ Load Balancers │ (2 Threads)
                               └───────┬────────┘
                                       │
                         ┌─────────────┴─────────────┐
                         │ Fast Path Processor Pools │ (4 Worker Threads)
                         │ • 5-Tuple Flow Tracker    │
                         │ • SNI / TLS / HTTP DPI    │
                         │ • TCP Loss & Gaps Tracker │
                         │ • ML Feature Extractor    │
                         │ • Hybrid Threat Scorer    │
                         │ • Firewall Rule Drops     │
                         └───────────────────────────┘
```

---

## ⚡ Technology Stack

| Layer | Technologies Used | Key Responsibilities |
| :--- | :--- | :--- |
| **Frontend** | React 18, Vite 6, Tailwind CSS v3, React Router v7, Recharts, Lucide React, Axios | Real-time WebSocket streaming UI, telemetry charts, flow tables, XAI drawer, mode switcher |
| **Backend** | Python 3.12, FastAPI, WebSockets, Pydantic v2, SQLAlchemy ORM, Uvicorn | Process lifecycle orchestration, NDJSON stream parsing, threat intelligence, report generation |
| **Core Engine** | C++17, POSIX Threads, Linux `AF_PACKET` raw sockets, Binary PCAP Parser | Microsecond packet parsing, lock-free queues, flow reconstruction, TCP retransmission tracking |
| **Machine Learning** | Scikit-learn, NumPy, Pandas, Random Forest, Isolation Forest | Multi-class application classification (DNS, HTTP, Discord, YouTube, etc.) and anomaly scoring |
| **Database** | SQLite (`packetiq.db`) with automatic PostgreSQL connection support | Persistent historical audit records of sessions, flows, security alerts, and loss metrics |

---

## 🎯 Two Primary Operating Modes

PacketIQ guarantees distinct isolation between its two execution modes:

### 1. Live Network Monitoring (`/live`)
* **Real Network Interface Capture**: Queries host interfaces via `getifaddrs()` (e.g., `wlo1`, `eth0`, `lo`).
* **Kernel Socket Statistics**: Directly captures raw socket drops via `PACKET_STATISTICS` / `getsockopt`.
* **Sub-Second Telemetry**: Streams PPS (packets/sec), Mbps (bandwidth throughput), active concurrent flows, and live threat alerts over WebSockets directly to the React dashboard.
* **Non-Root Operation**: Supports non-root capability execution via Linux `CAP_NET_RAW`.
* **Lifecycle Controls**: Start, Pause, Resume, and Stop live wire capture on demand.

### 2. Offline PCAP File Analysis (`/pcap`)
* **Drag-and-Drop Ingestion**: Uploads `.pcap` and `.pcapng` files with real-time file validation and size checks.
* **Deterministic Processing**: Re-runs the exact same C++ DPI feature extraction and ML pipelines as live wire traffic.
* **Streaming Progress**: Tracks analysis progress in real time via structured NDJSON status messages.
* **Comprehensive Audit Exports**: One-click download of full JSON (`/api/reports/download/{job_id}/json`) and CSV (`/api/reports/download/{job_id}/csv`) audit reports containing all 5-tuples and threat flags.

---

## 📉 Dedicated Packet Loss Monitoring Subsystem

PacketIQ addresses packet loss with scientific precision, strictly avoiding the conflation of host capture drops with network transport drops.

### Technical Distinction

$$\begin{aligned}
\textbf{A. OS Capture Drop Rate (\%)} &= \left( \frac{\text{OS Kernel Dropped Buffer Packets}}{\text{Total Packets Reported by Socket}} \right) \times 100 \\
\textbf{B. Estimated TCP Retransmission Rate (\%)} &= \left( \frac{\text{Detected TCP Retransmitted Segments}}{\text{Observed TCP Segments}} \right) \times 100
\end{aligned}$$

| Metric | Measurement Scope | Offline PCAP Behavior | Remediation Focus |
| :--- | :--- | :--- | :--- |
| **Host Capture Drops** | Packets discarded by OS socket ring buffers due to user-space processing lag. | **Displayed as `N/A`** (PCAP file headers omit dropped kernel buffer counters). | Increase NIC ring buffers (`ethtool -G rx 4096`), tune `rmem_max`, or allocate additional worker threads. |
| **Estimated Network Retransmissions** | Packets re-sent by remote TCP endpoints due to upstream loss, timeout, or ACK drop. | **Calculated natively** across all TCP flows in capture file. | Investigate MTU blackholes, duplex mismatches, Wi-Fi interference, or congested upstream routers. |
| **TCP Sequence Gaps** | Observable missing intervals in monotonic sequence numbers $(SEQ_{next} > SEQ_{exp})$. | Calculated across all flows. | Distinguishes out-of-order segment arrivals from permanent loss. |

---

## 🧠 Explainable AI (XAI) & Threat Intelligence

The threat detection engine combines rule-based deterministic checks with machine learning classifiers:

1. **Rule Engine**: Validates known signatures, port blacklists, malformed packet headers, and high-frequency SYN floods.
2. **Pre-Trained Machine Learning Models**:
   - **Application Classifier**: Random Forest (weighted F1: 0.69; 1.00 on DNS, HTTP; >0.94 on Discord, Netflix, YouTube).
   - **Anomaly Detector**: Isolation Forest (100% accuracy on test benchmarks with 0.00% False Positive Rate).
3. **Hybrid Threat Score ($0 - 100$)**:
   $$\text{Score} = (\text{Rule Weight} \times S_{\text{rule}}) + (\text{ML Anomaly Weight} \times S_{\text{ml}}) + S_{\text{entropy}}$$
4. **Explainable AI (XAI) Feature Attribution Drawer**:
   Every alert in the dashboard includes an interactive **Explain (XAI)** drawer identifying the exact feature weights (e.g., payload entropy $> 7.6$, SYN/ACK imbalance, packet velocity) and provides a 1-click **Block Source IP** button.

---

## 🚀 Quickstart Guide

### 1. Prerequisites
- **Linux OS** (Ubuntu 20.04+, Debian 11+, Fedora 36+, or Arch)
- **C++17 Compiler** (`g++` or `clang++`) & `make`
- **CMake** (`sudo apt install cmake` or `.venv/bin/pip install cmake`)
- **Python 3.10+** (Python 3.12 recommended)
- **Node.js 18+** & `npm`

### 2. Engine Compilation
Compile the standalone C++17 DPI engine:
```bash
bash scripts/build_engine.sh
```
*Optional (for non-root live network capture on interfaces like `wlo1` or `eth0`):*
```bash
sudo setcap cap_net_raw+ep engine/build/packetiq_engine
```

### 3. Automated Full-Stack Launch
Launch both backend and frontend concurrently with a single command:
```bash
bash scripts/start.sh
```
The startup script will initialize the environment, start the FastAPI server at `http://127.0.0.1:8000`, and start the Vite React development server at `http://localhost:5173`.

### 4. Manual Launch (Alternative)
**Backend:**
```bash
# Activate virtual environment
source .venv/bin/activate
# Start FastAPI
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

**Frontend:**
```bash
cd frontend
npm install
npm run dev
```

---

## 🌐 Dashboard Pages & Navigation

1. **Overview (`/`)**: High-level SOC situational awareness, live system status, throughput trends, top alerts, and packet loss gauge.
2. **Live Monitoring (`/live`)**: Network interface picker, real-time packet ingress velocity, concurrent flows, and live threat feed.
3. **PCAP Analyzer (`/pcap`)**: File upload zone, validation checks, analysis progress bar, flow summary matrix, and report export.
4. **Network Traffic (`/traffic`)**: Protocol distribution (TCP/UDP/ICMP), DPI application classification bars, and MTU payload spectrum.
5. **Network Flows (`/flows`)**: 5-tuple flow explorer, search, protocol/app filters, threat score sorting, and detail modal with full TCP telemetry.
6. **Threat Detection (`/threats`)**: Real-time threat matrix, severity filters (Critical, High, Medium, Low), and Explainable AI (XAI) rationale drawer.
7. **Packet Loss (`/packet-loss`)**: Dedicated packet loss dashboard comparing capture buffer drops vs TCP retransmissions, sequence gap counters, and diagnostic guidance.
8. **Reports (`/reports`)**: Historical session audit logs and direct JSON/CSV report download links.
9. **Settings (`/settings`)**: Threat score threshold slider (10–95), worker thread concurrency (1–16 cores), and DPI firewall rule manager (IP blacklist, domain blacklist, app blocking).

---

## 📡 REST API & WebSocket Reference

### Monitoring Endpoints
- `GET /api/interfaces`: Enumerate host capture interfaces and active states.
- `GET /api/monitoring/status`: Get current capture status, active mode, uptime, and error messages.
- `POST /api/monitoring/start`: Start live packet capture on specified interface.
- `POST /api/monitoring/pause`: Pause packet processing.
- `POST /api/monitoring/resume`: Resume packet processing.
- `POST /api/monitoring/stop`: Terminate active live monitoring session.

### PCAP Analysis Endpoints
- `POST /api/pcap/upload`: Upload `.pcap` or `.pcapng` file for analysis.
- `POST /api/pcap/analyze/{job_id}`: Initiate asynchronous C++ DPI analysis of uploaded capture.
- `GET /api/pcap/status/{job_id}`: Poll processing progress and completion state.
- `GET /api/pcap/results/{job_id}`: Fetch complete analysis results, flow table, and threat list.
- `GET /api/pcap/jobs`: List historical PCAP analysis jobs.

### Telemetry & Flows
- `GET /api/stats`: Current packet counts, bytes, PPS, and bandwidth throughput.
- `GET /api/stats/history`: Historical session stats.
- `GET /api/packet-loss`: Current loss metrics, capture drops, retransmissions, and measurement notes.
- `GET /api/packet-loss/history`: Time-series history of packet loss rates.
- `GET /api/packet-loss/flows`: Per-flow retransmission and sequence gap breakdown.
- `GET /api/flows`: Active reconstructed 5-tuple flows with protocol, app, and threat score filters.
- `GET /api/flows/{flow_id}`: Detailed telemetry for a specific flow.
- `GET /api/threats`: Detected security alerts with severity and attack type filters.
- `GET /api/threats/{id}`: Full alert detail with XAI feature weights and rationale.
- `GET /api/reports/download/{job_id}/{format}`: Download analysis reports (`json` or `csv`).

### Settings & Firewall Rules
- `GET /api/settings`: Retrieve current engine thresholds and firewall rules.
- `POST /api/settings`: Update threat thresholds, worker threads, and loss warning levels.
- `POST /api/settings/rules/block`: Add an IP, domain, app, or port to the DPI blocklist.
- `POST /api/settings/rules/unblock`: Remove an entry from the DPI blocklist.

### WebSocket Stream
- `WS /ws/monitoring`: High-speed NDJSON broadcast channel streaming `init`, `stats`, `packet_loss`, `flows`, and `alert` events in real time.

---

## 🧪 Testing & Validation

The test suite exercises all API endpoints, database persistence, WebSocket streaming, and PCAP analysis:
```bash
# Run full automated test suite
.venv/bin/pytest -v tests/test_full_system.py
```

To evaluate the pre-trained ML models on benign and attack flow datasets:
```bash
.venv/bin/python ml/evaluate_models.py
```

---

## 📂 Project Structure

```text
├── engine/                       # Core C++17 DPI Engine
│   ├── CMakeLists.txt            # CMake build configuration
│   ├── include/                  # Engine headers
│   │   ├── app_types.h           # Decoupled application enum types
│   │   ├── live_capture.h        # Linux AF_PACKET raw socket capture
│   │   ├── packet_loss_tracker.h # TCP sliding window sequence loss tracker
│   │   ├── json_serializer.h     # High-throughput NDJSON streaming
│   │   ├── packet_parser.h       # L2/L3/L4 packet decoding
│   │   ├── flow_tracker.h        # 5-tuple flow state machine
│   │   ├── rule_manager.h        # In-engine firewall drop rules
│   │   └── fast_path.h           # Multithreaded FP workers
│   └── src/                      # Engine source files
│       ├── main.cpp              # CLI entry point (--live, --pcap, --json)
│       ├── live_capture.cpp      # Raw socket & interface enumeration
│       ├── packet_loss_tracker.cpp # Retransmission & sequence gap analysis
│       └── json_serializer.cpp   # Structured NDJSON emitter
├── backend/                      # Python FastAPI Orchestrator
│   ├── requirements.txt          # Python dependencies
│   └── app/
│       ├── main.py               # FastAPI entry point & WebSocket handler
│       ├── core/config.py        # Environment settings & directory paths
│       ├── database/             # SQLAlchemy ORM (PostgreSQL & SQLite)
│       ├── models/               # Database entity schemas
│       ├── schemas/              # Pydantic validation models
│       ├── services/             # Engine subprocess manager & ML evaluator
│       ├── websocket/            # Client connection manager
│       └── api/                  # REST API route handlers
├── frontend/                     # Modern React Dashboard
│   ├── package.json              # NPM dependencies (React, Vite, Tailwind, Recharts)
│   ├── vite.config.js            # Proxy configuration for /api and /ws
│   ├── tailwind.config.js        # Cyberpunk dark theme design tokens
│   └── src/
│       ├── layouts/              # Dashboard layout & desktop/mobile sidebar
│       ├── context/              # Monitoring Context & WebSocket reconnect logic
│       ├── services/api.js       # Axios REST API client
│       ├── components/           # Reusable cards, charts, and tables
│       └── pages/                # All 9 dashboard view pages
├── ml/                           # Machine Learning Subsystem
│   ├── models/                   # Pre-trained classifier and anomaly models
│   ├── evaluate_models.py        # Model validation and metrics reporter
│   └── train_models.py           # Training pipeline script
├── scripts/                      # Operational Scripts
│   ├── build_engine.sh           # C++ DPI engine build script
│   └── start.sh                  # One-command full-stack runner
├── data/                         # Local storage (PCAPs, reports, SQLite DB)
└── tests/                        # Automated test suites
    └── test_full_system.py       # End-to-end integration tests
```

---

## 🔒 Security & Performance Considerations
- **Non-Root Capture**: PacketIQ is designed to run without full root permissions using Linux capabilities (`cap_net_raw`).
- **Memory Safety**: The C++ DPI engine relies on RAII, shared memory locking, and bounded ring buffers to prevent memory exhaustion under high-throughput conditions.
- **Fail-Safe Fallback**: If PostgreSQL is not configured, the database backend automatically transitions to a local SQLite database (`data/packetiq.db`) with zero downtime.

---

## 📄 License
This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
