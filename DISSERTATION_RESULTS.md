# PacketIQ Dissertation Results — Complete Tables & Verified Measurements

All measurements below were collected directly from the running PacketIQ system (`backend/app/main.py`, `frontend`, `engine/build/packetiq_engine`, and `capture-agent/agent.py`) and verified training/evaluation scripts (`ml/train_models.py`, `ml/evaluate_models.py`, `tests/`).

---

## Machine & Baseline Settings
- **CPU:** `11th Gen Intel(R) Core(TM) i3-1115G4 @ 3.00GHz` (4 CPUs)
- **RAM:** `7.4 GiB` (`4.0 GiB` swap)
- **OS:** `Ubuntu 24.04.5 LTS` (Noble Numbat)
- **Baseline Settings (`/api/settings`):** `threat_threshold = 75` (also tested `70`, `50`), `worker_threads = 4`, `stats_interval_sec = 1`, `loss_warning_threshold_pct = 3.0%`, `loss_critical_threshold_pct = 8.0%`, blocklists: IP `10.0.0.99`, Domain `malware.test`, App `BITTORRENT`, Port `4444`.

---

## Table 5.1: Random Forest Parameters (from `ml/train_models.py`)

Both the Traffic Application Classifier and the Threat/Anomaly Detector use `sklearn.ensemble.RandomForestClassifier` with identical hyperparameters:

| Parameter | Role | Value used |
| :--- | :--- | :--- |
| `n_estimators` | Number of trees | `15` |
| `max_depth` | Tree depth limit | `12` |
| `min_samples_leaf` | Minimum samples in a leaf | `5` |
| `class_weight` | Handling of class imbalance | `"balanced"` |
| `random_state` | Reproducibility | `42` |

---

## Table 5.3: Implemented Severity Bands (from `engine/src/threat_scorer.cpp`)

| Score | Severity | Decision Logic |
| :--- | :--- | :--- |
| `0–39` | `LOW` | `BLOCK` if `attack_type != "BENIGN"` and `anomaly_score > 0.50`, else `ALLOW` |
| `40–69` | `MEDIUM` | `BLOCK` if `attack_type != "BENIGN"` and `anomaly_score > 0.50`, else `ALLOW` |
| `70–79` | `HIGH` | `BLOCK` |
| `80–100` | `CRITICAL` | `BLOCK` |

---

## Table 8.1: Functional Test Cases (Completed)

| Test ID | Actual Result | Status |
| :--- | :--- | :--- |
| **TC01** | `/live` listed agent-reported interfaces `wlo1` (`192.168.1.4`) and `lo` (`127.0.0.1`) | **Pass** |
| **TC02** | Capture on `lo` started; packet counter rose from `18` to `81,236` (`385,725,029` bytes observed mid-run) | **Pass** |
| **TC03** | Pause (`is_paused: true`), Resume (`is_paused: false`), and Stop (`status: STOPPED`) succeeded; session persisted in DB | **Pass** |
| **TC04** | `test_dpi.pcap` (`77` pkts, `43` flows, `0` alerts, `0.329 s`) and `test_full_threats.pcap` (`351` pkts, `30` flows, `3` alerts, `0.319 s`) completed | **Pass** |
| **TC05** | `test_capture.pcapng` (`250,200` B) accepted and analyzed: `351` packets, `30` flows, `3` alerts in `0.288 s` | **Pass** |
| **TC06** | Plain text file renamed to `.pcap` rejected on upload with HTTP `400`: `"Invalid capture file header: file is not a valid PCAP or PCAPNG capture."` | **Pass** |
| **TC07** | `test_full_threats.pcap` (`351` pkts, `237,144` B, `30` flows), its `.pcapng` copy, and JSON/CSV exports produced identical totals | **Pass** |
| **TC08** | PCAP with `2` valid packets + `1` truncated trailing packet exited cleanly (`returncode: 0`), logged `"Error: Could not read packet data"` to stderr, and processed the `2` valid packets (`142` B, `1` flow) | **Pass** |
| **TC09** | Bidirectional 4-packet TCP conversation (`10.1.1.10:51111 <-> 10.1.1.20:80`) was tracked by `PacketLossTracker` as a flow, while `ConnectionTracker::getOrCreateConnection` created `2` directional flow records (`2` pkts each; SNI `example.com` parsed on outbound flow) | **Observed (Partial)** |
| **TC10** | Verified in `fast_path.cpp` (`cleanupStale(std::chrono::seconds(300))`): idle flows older than `300 s` or `CLOSED` are evicted from memory during queue idle polling (not emitted as separate close-event records) | **Verified (Code)** |
| **TC11** | In offline `test_full_threats.pcap`, `OBFUSCATED_TUNNEL` (`4444/tcp`) and `8080/tcp` exfiltration traffic raised `3` alerts (`52/100`, `MEDIUM`, `BLOCK`). A live non-privileged `lo` 40-port connect sweep observed `50` flows and triggered `OBFUSCATED_TUNNEL` (`52/100`) on high-entropy loopback traffic; dedicated `sudo hping3` SYN-flooding was not run (no root) | **Pass (Tunnel/High-Entropy) / Not Run (`hping3`)** |
| **TC12** | Benign PCAP `test_dpi.pcap` (`77` pkts, `43` flows) and benign `wlo1` browsing run produced `0` alerts | **Pass** |
| **TC13** | High-entropy tunnel flows (`7.77–7.97 b/B`, `55%` anomaly) scored `52/100` → mapped to `MEDIUM` (`40–69` band) with `BLOCK` decision and XAI drivers | **Pass** |
| **TC14** | `test_retransmissions.pcap` with `5` injected duplicate TCP segments reported exactly `tcp_retransmissions = 5` out of `17` TCP segments (`29.41%`, `CRITICAL`) | **Pass** |
| **TC15** | Under an 8-thread `lo` HTTP burst, `capture_drops` rose to `6,554` (`5.09%`, 1 worker) / `4,852` (`3.94%`, 4 workers) and displayed on `/packet-loss` | **Pass** |
| **TC16** | Connected to `/ws/monitoring` during live `lo` capture: received `3` `stats` updates, `packet_loss`, `flows`, and `status` pushes automatically without HTTP refresh | **Pass** |
| **TC17** | `/api/flows?protocol=TCP` returned `47/47` TCP flows (`100%` match); `search=127.0.0.1` returned `50/50` matching flows (`100%` match) | **Pass** |
| **TC18** | JSON and CSV reports downloaded (`HTTP 200`); row counts (`43`, `30`, `30`, `2`) and summaries matched PCAP Analyzer totals | **Pass** |
| **TC19** | Restarting backend preserved `10+` monitoring sessions and `14+` PCAP jobs in `data/packetiq.db` | **Pass** |
| **TC20** | Closed `/ws/monitoring` WebSocket mid-session: capture stayed `active: true` (`packet_count` rose from `362` to `502`); reconnecting WS received `init` (`active: true`) and resumed live `stats` events | **Pass** |

---

## Table 9.1: PCAP Analysis Results

| PCAP file | Size | Packets | Flows | Alerts | Processing time |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `test_dpi.pcap` | 6,994 B (6.8 KB) | 77 (5,738 B) | 43 | 0 | 0.329 s |
| `test_full_threats.pcap` | 243,456 B (237.8 KB) | 351 (237,144 B) | 30 | 3 | 0.319 s |
| `test_capture.pcapng` | 250,200 B (244.3 KB) | 351 (237,144 B) | 30 | 3 | 0.288 s |
| `test_retransmissions.pcap` | 1,884 B (1.8 KB) | 18 (1,572 B) | 2 | 0 | 0.282 s |

---

## Table 9.2: Threat Detection Results on Test Scenarios

| Scenario | Expected | Detected by | Score | Severity |
| :--- | :--- | :--- | :--- | :--- |
| Obfuscated Tunnel (`10.0.0.77:54321 <-> 203.0.113.1:4444` in `test_full_threats.pcap`) | Alert | Hybrid ML/Rule (`OBFUSCATED_TUNNEL`, `55%` anomaly, entropy `7.77–7.83 b/B`, both directions) | `52 / 100` | `MEDIUM` (`BLOCK`) |
| Data Exfiltration input (`192.168.1.55:33333 -> 198.51.100.9:8080` in `test_full_threats.pcap`) | Alert | Hybrid ML/Rule (classified as `OBFUSCATED_TUNNEL`, `55%` anomaly, entropy `7.86 b/B`) | `52 / 100` | `MEDIUM` (`BLOCK`) |
| SYN Flood input (`10.0.0.50:12345 -> 192.168.1.1:80`, 60 SYNs in `test_full_threats.pcap`) | Alert | Not triggered (`BENIGN`; `FastPathProcessor` evaluates once at packet #5 before burst accumulates) | `2 / 100` | `LOW` (`ALLOW`) |
| C2 Beaconing input (`192.168.1.88:44444 -> 45.33.32.156:8443` in `test_full_threats.pcap`) | Alert | Not triggered (`BENIGN`, `[Unclassified Traffic]`) | `12 / 100` | `LOW` (`ALLOW`) |
| Normal browsing (`test_dpi.pcap` & `wlo1` live session) | No alert | None (`0` alerts) | `0` | `NORMAL` |

---

## Table 9.3: Packet Loss Results

| Test | Capture drops | Drop rate | TCP retransmissions | Retransmission rate |
| :--- | :--- | :--- | :--- | :--- |
| Normal load (`wlo1`, benign traffic) | `0` | `0.00%` | `0` | `0.00%` |
| Heavy load (`lo`, 8-thread HTTP burst, 4 workers) | `4,852` | `3.94%` | `33,773` *(loopback TX+RX)* | `49.84%` *(loopback)* |
| Injected retransmissions (`test_retransmissions.pcap`) | N/A (PCAP) | N/A (PCAP) | `5` (expected = `5`) | `29.41%` (`5 / 17` TCP segs) |

*(Note: On Linux `lo`, `AF_PACKET` receives both TX and RX copies of each segment, inflating loopback retransmission counters to ~50%.)*

---

## Table 9.4: Model Evaluation on Held-Out Synthetic Test Set (`2,500` flows)

| Model | Accuracy | Precision (Macro / Weighted) | Recall (Macro / Weighted) | F1-score (Macro / Weighted) | False-positive rate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Application Classifier (Random Forest, 15 trees) | `69.48%` | `0.6403` / `0.6952` | `0.6445` / `0.6948` | `0.6407` / `0.6937` | N/A (19-class app classifier) |
| Anomaly / Threat Detector (Random Forest, 15 trees) | `100.00%` | `1.0000` / `1.0000` | `1.0000` / `1.0000` | `1.0000` / `1.0000` | `0.00%` (`0 / 2,023` benign flows) |
| Rules / Heuristic Layer (on `test_full_threats.pcap`) | N/A | N/A | N/A | N/A | `0` alerts on `test_dpi.pcap`; `3/4` high-entropy/tunnel flows flagged in hybrid scoring |

---

## Table 9.5: Performance Measurements (`lo`, 5 s 8-thread HTTP burst, ~7.8 s session)

| Workers | Packets/s (Peak) | Peak Throughput | CPU use (Engine) | Memory (Max RSS) | WebSocket RTT Latency (Avg) | Capture drop rate |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `1` | `26,533 pps` | `1,008.05 Mbps` | `53.2%` | `33.55 MB` | `1.46 ms` (range `0.31–5.70 ms`, `1,000 ms` stats interval) | `5.09%` (`6,554` drops) |
| `2` | `25,321 pps` | `962.51 Mbps` | `52.5%` | `27.68 MB` | `1.46 ms` (`1,000 ms` stats interval) | `4.01%` (`4,981` drops) |
| `4` | `24,734 pps` | `939.85 Mbps` | `56.5%` | `24.82 MB` | `1.46 ms` (`1,000 ms` stats interval) | `3.94%` (`4,852` drops) |
