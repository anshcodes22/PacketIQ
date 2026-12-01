import asyncio
import importlib.util
import json
import os
import sys
import threading
import time
from typing import Any, Dict, List
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.core.config import settings
from backend.app.database.session import SessionLocal
from backend.app.main import app
from backend.app.models.alert import SecurityAlert
from backend.app.models.packet_loss import PacketLossRecord
from backend.app.models.session import MonitoringSession
from backend.app.services.engine_manager import engine_manager

# Load capture-agent/agent.py dynamically since folder name contains a hyphen
_AGENT_MODULE_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "capture-agent", "agent.py")
)
_spec = importlib.util.spec_from_file_location("packetiq_capture_agent", _AGENT_MODULE_PATH)
capture_agent_mod = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(capture_agent_mod)


TEST_TOKEN = "test-secret-agent-token-12345"


@pytest.fixture(autouse=True)
def isolated_remote_state(monkeypatch):
    """Reset EngineManager/AgentManager state and configure remote mode per test."""
    monkeypatch.setattr(settings, "CAPTURE_MODE", "remote")
    monkeypatch.setattr(settings, "CAPTURE_AGENT_TOKEN", TEST_TOKEN)
    monkeypatch.setattr(settings, "CAPTURE_AGENT_TOKENS", "")
    monkeypatch.setattr(settings, "AGENT_COMMAND_TIMEOUT_SEC", 5)
    monkeypatch.setattr(settings, "AGENT_RECONNECT_GRACE_SEC", 5)
    monkeypatch.setattr(settings, "MONITORING_CONTROL_TOKEN", "")

    engine_manager.agent_manager.agents.clear()
    engine_manager.agent_manager.pending_commands.clear()
    engine_manager.events.reset_live_caches()
    engine_manager.events.active_mode = "IDLE"
    engine_manager.events.capture_state = "IDLE"
    engine_manager.events.active_target = None
    engine_manager.events.active_agent_id = None
    engine_manager.events.session_id = None
    engine_manager.events.started_at = None
    engine_manager.events.is_paused = False
    yield
    engine_manager.agent_manager.agents.clear()
    engine_manager.agent_manager.pending_commands.clear()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _authenticate_ws(ws, agent_id: str = "agent-1", token: str = TEST_TOKEN, hostname: str = "sensor-host"):
    ws.send_json({
        "type": "authenticate",
        "agent_id": agent_id,
        "token": token,
        "hostname": hostname,
        "agent_version": "1.0.0",
        "capabilities": ["live_capture"],
    })
    return ws.receive_json()


def _run_in_thread(fn):
    result: Dict[str, Any] = {}
    exc: List[BaseException] = []

    def target():
        try:
            result["response"] = fn()
        except BaseException as e:
            exc.append(e)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, result, exc


# ==============================================================================
# 1. Authentication & Rejection Tests
# ==============================================================================

def test_agent_authentication_success(client):
    with client.websocket_connect("/ws/agent") as ws:
        reply = _authenticate_ws(ws, agent_id="agent-auth-ok", token=TEST_TOKEN)
        assert reply["type"] == "authenticated"
        assert reply["agent_id"] == "agent-auth-ok"

        status_res = client.get("/api/monitoring/status").json()
        assert status_res["agent_connected"] is True
        assert status_res["agent_id"] == "agent-auth-ok"
        assert status_res["capture_state"] == "IDLE"


def test_invalid_agent_token_rejected(client):
    with client.websocket_connect("/ws/agent") as ws:
        reply = _authenticate_ws(ws, agent_id="agent-bad", token="wrong-token")
        assert reply["type"] == "error"
        assert reply["code"] == "AUTH_FAILED"

    status_res = client.get("/api/monitoring/status").json()
    assert status_res["agent_connected"] is False


def test_unconfigured_server_token_rejects_all_agents(client, monkeypatch):
    monkeypatch.setattr(settings, "CAPTURE_AGENT_TOKEN", "")
    monkeypatch.setattr(settings, "CAPTURE_AGENT_TOKENS", "")
    with client.websocket_connect("/ws/agent") as ws:
        reply = _authenticate_ws(ws, agent_id="agent-any", token="anything")
        assert reply["type"] == "error"
        assert reply["code"] == "AUTH_FAILED"


# ==============================================================================
# 2. Connection, Disconnection, Heartbeat & Interface Reporting
# ==============================================================================

def test_agent_connect_disconnect_and_heartbeat(client):
    with client.websocket_connect("/ws/agent") as ws:
        assert _authenticate_ws(ws, agent_id="agent-hb")["type"] == "authenticated"

        ws.send_json({
            "type": "heartbeat",
            "agent_id": "agent-hb",
            "session_id": None,
            "engine_state": "IDLE",
            "uptime_seconds": 0.0,
        })
        hb_ack = ws.receive_json()
        assert hb_ack["type"] == "heartbeat_ack"
        assert hb_ack["agent_id"] == "agent-hb"

        assert client.get("/api/monitoring/status").json()["agent_connected"] is True

    # After context exits, agent is disconnected
    status_after = client.get("/api/monitoring/status").json()
    assert status_after["agent_connected"] is False
    assert status_after["capture_state"] == "AGENT_DISCONNECTED"


def test_interface_reporting_and_no_agent_error(client):

    # No agent connected -> empty interfaces & 503 on start
    empty_ifaces = client.get("/api/interfaces").json()
    assert empty_ifaces["interfaces"] == []
    assert empty_ifaces["agent_connected"] is False

    no_agent_start = client.post("/api/monitoring/start", json={"interface": "wlan0"})
    assert no_agent_start.status_code == 503

    with client.websocket_connect("/ws/agent") as ws:
        _authenticate_ws(ws, agent_id="agent-if")
        ws.send_json({
            "type": "interfaces",
            "agent_id": "agent-if",
            "interfaces": [
                {"name": "enp3s0", "ip": "10.10.1.5", "mac": "aa:bb:cc:dd:ee:ff", "is_up": True, "is_loopback": False, "mtu": 1500},
                {"name": "lo", "ip": "127.0.0.1", "mac": "00:00:00:00:00:00", "is_up": True, "is_loopback": True, "mtu": 65536},
            ],
        })
        time.sleep(0.05)

        res = client.get("/api/interfaces").json()
        assert res["agent_connected"] is True
        assert [i["name"] for i in res["interfaces"]] == ["enp3s0", "lo"]

        # Unknown interface must be rejected without dispatching to engine
        bad_start = client.post("/api/monitoring/start", json={"interface": "nonexistent99"})
        assert bad_start.status_code == 400
        assert "Unknown network interface" in bad_start.json()["detail"]


# ==============================================================================
# 3. Remote Start / Pause / Resume / Stop & Event Processing + DB Persistence
# ==============================================================================

def test_remote_lifecycle_and_event_pipeline(client):

    with client.websocket_connect("/ws/monitoring") as dash_ws, client.websocket_connect("/ws/agent") as agent_ws:
        init_msg = dash_ws.receive_json()
        assert init_msg["type"] == "init"

        _authenticate_ws(agent_ws, agent_id="agent-life")
        agent_ws.send_json({
            "type": "interfaces",
            "agent_id": "agent-life",
            "interfaces": [{"name": "enp0s3", "ip": "192.168.50.10", "is_up": True, "is_loopback": False, "mtu": 1500}],
        })
        time.sleep(0.05)

        # Start capture via REST in worker thread so test handles agent WS command
        t_start, res_start, exc_start = _run_in_thread(
            lambda: client.post("/api/monitoring/start", json={"interface": "enp0s3", "threat_threshold": 65})
        )
        start_cmd = agent_ws.receive_json()
        assert start_cmd["type"] == "start_capture"
        assert start_cmd["interface"] == "enp0s3"
        assert start_cmd["threat_threshold"] == 65
        session_id = start_cmd["session_id"]

        agent_ws.send_json({
            "type": "command_ack",
            "command_id": start_cmd["command_id"],
            "command": "start_capture",
            "agent_id": "agent-life",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "RUNNING",
            "message": "Capture started",
        })
        t_start.join(timeout=5)
        assert not exc_start
        assert res_start["response"].status_code == 200
        assert res_start["response"].json()["session"]["active"] is True
        assert res_start["response"].json()["session"]["capture_state"] == "RUNNING"

        # Duplicate start request must return 409 Conflict
        dup_res = client.post("/api/monitoring/start", json={"interface": "enp0s3"})
        assert dup_res.status_code == 409

        # Forward stats, packet_loss, flows, and alert events
        agent_ws.send_json({
            "type": "stats",
            "agent_id": "agent-life",
            "session_id": session_id,
            "data": {
                "total_packets": 420,
                "total_bytes": 51200,
                "tcp_packets": 350,
                "udp_packets": 70,
                "forwarded_packets": 420,
                "dropped_packets": 0,
                "active_flows": 4,
                "pps": 42.0,
                "bps": 40960.0,
            },
        })
        agent_ws.send_json({
            "type": "packet_loss",
            "agent_id": "agent-life",
            "session_id": session_id,
            "data": {
                "capture_source": "LIVE",
                "total_packets": 420,
                "capture_drops": 1,
                "capture_drop_rate": 0.24,
                "tcp_segments": 350,
                "tcp_retransmissions": 7,
                "tcp_retransmission_rate": 2.0,
                "tcp_sequence_gaps": 2,
                "tcp_out_of_order": 1,
                "severity": "NORMAL",
                "top_flows": [],
            },
        })
        agent_ws.send_json({
            "type": "flows",
            "agent_id": "agent-life",
            "session_id": session_id,
            "flows": [{
                "flow_id": 1,
                "src_ip": "192.168.50.10",
                "src_port": 51234,
                "dst_ip": "1.1.1.1",
                "dst_port": 443,
                "protocol": 6,
                "protocol_name": "TCP",
                "application": "HTTPS",
                "sni": "cloudflare.com",
                "packets_in": 10,
                "packets_out": 8,
                "total_packets": 18,
                "bytes_in": 1200,
                "bytes_out": 2400,
                "total_bytes": 3600,
                "duration_sec": 1.2,
                "state": "ACTIVE",
                "threat_score": 15,
                "threat_level": "NORMAL",
                "attack_type": "BENIGN",
                "rationale": "Normal TLS handshake",
            }],
        })
        agent_ws.send_json({
            "type": "alert",
            "agent_id": "agent-life",
            "session_id": session_id,
            "threat": {
                "src_ip": "203.0.113.77",
                "src_port": 4444,
                "dst_ip": "192.168.50.10",
                "dst_port": 22,
                "protocol": 6,
                "threat_score": 88,
                "threat_level": "CRITICAL",
                "attack_type": "SYN_FLOOD",
                "decision": "BLOCK",
                "rationale": "High SYN/ACK ratio from remote sensor",
                "xai_drivers": ["syn_rate=0.96", "payload_entropy=7.8"],
            },
        })
        time.sleep(0.1)

        # Verify API endpoints reflect processed events
        stats_data = client.get("/api/stats").json()
        assert stats_data["total_packets"] == 420
        assert stats_data["pps"] == 42.0

        loss_data = client.get("/api/packet-loss").json()
        assert loss_data["capture_drops"] == 1
        assert loss_data["tcp_retransmission_rate"] == 2.0

        flows_data = client.get("/api/flows").json()
        assert flows_data["total_active"] == 1
        assert flows_data["flows"][0]["sni"] == "cloudflare.com"

        threats_data = client.get("/api/threats").json()
        assert threats_data["count"] >= 1
        assert threats_data["threats"][0]["attack_type"] == "SYN_FLOOD"

        # Verify DB persistence for alert & session
        db = SessionLocal()
        try:
            db_alert = db.query(SecurityAlert).filter(SecurityAlert.session_id == session_id).first()
            assert db_alert is not None
            assert db_alert.threat_category == "SYN_FLOOD"
            assert db_alert.threat_score == 88
        finally:
            db.close()

        # Verify dashboard WebSocket received broadcast events
        seen_types = set()
        for _ in range(10):
            try:
                msg = dash_ws.receive_json()
                seen_types.add(msg.get("type"))
                if {"stats", "packet_loss", "flows", "alert"}.issubset(seen_types):
                    break
            except Exception:
                break
        assert {"stats", "packet_loss", "flows", "alert"}.issubset(seen_types)

        # Pause
        t_pause, res_pause, exc_pause = _run_in_thread(lambda: client.post("/api/monitoring/pause"))
        pause_cmd = agent_ws.receive_json()
        assert pause_cmd["type"] == "pause_capture"
        agent_ws.send_json({
            "type": "command_ack",
            "command_id": pause_cmd["command_id"],
            "command": "pause_capture",
            "agent_id": "agent-life",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "PAUSED",
            "message": "Paused",
        })
        t_pause.join(timeout=5)
        assert not exc_pause
        assert res_pause["response"].status_code == 200
        assert res_pause["response"].json()["session"]["is_paused"] is True
        assert res_pause["response"].json()["session"]["capture_state"] == "PAUSED"

        # Resume
        t_res, res_resume, exc_res = _run_in_thread(lambda: client.post("/api/monitoring/resume"))
        resume_cmd = agent_ws.receive_json()
        assert resume_cmd["type"] == "resume_capture"
        agent_ws.send_json({
            "type": "command_ack",
            "command_id": resume_cmd["command_id"],
            "command": "resume_capture",
            "agent_id": "agent-life",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "RUNNING",
            "message": "Resumed",
        })
        t_res.join(timeout=5)
        assert not exc_res
        assert res_resume["response"].status_code == 200
        assert res_resume["response"].json()["session"]["is_paused"] is False
        assert res_resume["response"].json()["session"]["capture_state"] == "RUNNING"

        # Stop
        t_stop, res_stop, exc_stop = _run_in_thread(lambda: client.post("/api/monitoring/stop"))
        stop_cmd = agent_ws.receive_json()
        assert stop_cmd["type"] == "stop_capture"
        agent_ws.send_json({
            "type": "command_ack",
            "command_id": stop_cmd["command_id"],
            "command": "stop_capture",
            "agent_id": "agent-life",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "STOPPED",
            "message": "Stopped",
        })
        t_stop.join(timeout=5)
        assert not exc_stop
        assert res_stop["response"].status_code == 200
        assert res_stop["response"].json()["session"]["active"] is False

        # Verify session finalized & PacketLossRecord persisted in DB
        db = SessionLocal()
        try:
            db_sess = db.query(MonitoringSession).filter(MonitoringSession.id == session_id).first()
            assert db_sess is not None
            assert db_sess.status == "STOPPED"
            assert db_sess.total_packets == 420
            plr = db.query(PacketLossRecord).filter(PacketLossRecord.session_id == session_id).first()
            assert plr is not None
            assert plr.tcp_retransmissions == 7
        finally:
            db.close()


# ==============================================================================
# 4. Multi-Agent Session Isolation, Reconnection & Engine Failure
# ==============================================================================

def test_multiple_agents_and_session_isolation(client):
    with client.websocket_connect("/ws/agent") as ws_a, client.websocket_connect("/ws/agent") as ws_b:
        _authenticate_ws(ws_a, agent_id="agent-A", hostname="host-a")
        _authenticate_ws(ws_b, agent_id="agent-B", hostname="host-b")

        ws_a.send_json({
            "type": "interfaces",
            "agent_id": "agent-A",
            "interfaces": [{"name": "ethA", "ip": "10.0.1.2", "is_up": True, "is_loopback": False, "mtu": 1500}],
        })
        ws_b.send_json({
            "type": "interfaces",
            "agent_id": "agent-B",
            "interfaces": [{"name": "ethB", "ip": "10.0.2.2", "is_up": True, "is_loopback": False, "mtu": 1500}],
        })
        time.sleep(0.05)

        ifaces_b = client.get("/api/interfaces", params={"agent_id": "agent-B"}).json()
        assert [i["name"] for i in ifaces_b["interfaces"]] == ["ethB"]

        # Start session owned by agent-A
        t_start, res_start, _ = _run_in_thread(
            lambda: client.post("/api/monitoring/start", json={"interface": "ethA", "agent_id": "agent-A"})
        )
        cmd = ws_a.receive_json()
        session_id = cmd["session_id"]
        ws_a.send_json({
            "type": "command_ack",
            "command_id": cmd["command_id"],
            "command": "start_capture",
            "agent_id": "agent-A",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "RUNNING",
        })
        t_start.join(timeout=5)
        assert res_start["response"].status_code == 200

        # agent-B attempts to inject stats into agent-A's session -> must be rejected
        ws_b.send_json({
            "type": "stats",
            "agent_id": "agent-B",
            "session_id": session_id,
            "data": {"total_packets": 999999},
        })
        err_reply = ws_b.receive_json()
        assert err_reply["type"] == "error"
        assert err_reply["code"] == "SESSION_OWNERSHIP_VIOLATION"
        assert client.get("/api/stats").json()["total_packets"] == 0

        # Cleanup stop
        t_stop, _, _ = _run_in_thread(lambda: client.post("/api/monitoring/stop"))
        stop_cmd = ws_a.receive_json()
        ws_a.send_json({
            "type": "command_ack",
            "command_id": stop_cmd["command_id"],
            "command": "stop_capture",
            "agent_id": "agent-A",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "STOPPED",
        })
        t_stop.join(timeout=5)


def test_backend_reconnection_during_active_session(client):
    session_id = None

    with client.websocket_connect("/ws/agent") as ws1:
        _authenticate_ws(ws1, agent_id="agent-reconn")
        ws1.send_json({
            "type": "interfaces",
            "agent_id": "agent-reconn",
            "interfaces": [{"name": "wlan0", "ip": "192.168.1.20", "is_up": True, "is_loopback": False, "mtu": 1500}],
        })
        time.sleep(0.05)

        t_start, res_start, _ = _run_in_thread(
            lambda: client.post("/api/monitoring/start", json={"interface": "wlan0"})
        )
        cmd = ws1.receive_json()
        session_id = cmd["session_id"]
        ws1.send_json({
            "type": "command_ack",
            "command_id": cmd["command_id"],
            "command": "start_capture",
            "agent_id": "agent-reconn",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "RUNNING",
        })
        t_start.join(timeout=5)
        assert res_start["response"].status_code == 200

    # WS dropped; backend enters AGENT_DISCONNECTED grace state
    mid_status = client.get("/api/monitoring/status").json()
    assert mid_status["agent_connected"] is False
    assert mid_status["capture_state"] == "AGENT_DISCONNECTED"

    # Agent reconnects and reports still-running session
    with client.websocket_connect("/ws/agent") as ws2:
        auth_reply = _authenticate_ws(ws2, agent_id="agent-reconn")
        assert auth_reply["session_id"] == session_id
        ws2.send_json({
            "type": "agent_status",
            "agent_id": "agent-reconn",
            "session_id": session_id,
            "agent_state": "CONNECTED",
            "engine_state": "RUNNING",
            "interface": "wlan0",
            "uptime_seconds": 12.0,
        })
        time.sleep(0.05)

        restored = client.get("/api/monitoring/status").json()
        assert restored["agent_connected"] is True
        assert restored["active"] is True
        assert restored["capture_state"] == "RUNNING"


def test_backend_handles_remote_engine_failure(client):
    with client.websocket_connect("/ws/agent") as ws:
        _authenticate_ws(ws, agent_id="agent-fail")
        ws.send_json({
            "type": "interfaces",
            "agent_id": "agent-fail",
            "interfaces": [{"name": "eth0", "ip": "10.0.0.5", "is_up": True, "is_loopback": False, "mtu": 1500}],
        })
        time.sleep(0.05)

        t_start, res_start, _ = _run_in_thread(
            lambda: client.post("/api/monitoring/start", json={"interface": "eth0"})
        )
        cmd = ws.receive_json()
        session_id = cmd["session_id"]
        ws.send_json({
            "type": "command_ack",
            "command_id": cmd["command_id"],
            "command": "start_capture",
            "agent_id": "agent-fail",
            "session_id": session_id,
            "accepted": True,
            "engine_state": "RUNNING",
        })
        t_start.join(timeout=5)
        assert res_start["response"].status_code == 200

        # Engine crashes remotely
        ws.send_json({
            "type": "error",
            "agent_id": "agent-fail",
            "session_id": session_id,
            "code": "ENGINE_CRASHED",
            "message": "Segmentation fault in capture loop",
            "fatal": True,
        })
        time.sleep(0.05)

        st = client.get("/api/monitoring/status").json()
        assert st["active"] is False
        assert st["capture_state"] == "FAILED"
        assert "Segmentation fault" in st["error"]


# ==============================================================================
# 5. Python CaptureAgent Unit Tests (Mocked Subprocess & WebSocket)
# ==============================================================================

def test_capture_agent_event_forwarding_and_invalid_ndjson():
    async def scenario():
        cfg = capture_agent_mod.AgentConfig(
            backend_ws_url="ws://localhost:8000/ws/agent",
            token="tok",
            agent_id="unit-agent",
            engine_path="/bin/true",
        )
        agent = capture_agent_mod.CaptureAgent(cfg)
        agent.agent_state = "CONNECTED"
        agent.interfaces = [{"name": "eth0", "ip": "10.0.0.2", "is_up": True, "is_loopback": False, "mtu": 1500}]

        sent_messages: List[Dict[str, Any]] = []

        class FakeWS:
            async def send(self, text: str):
                sent_messages.append(json.loads(text))

        agent.ws = FakeWS()

        # Mock subprocess emitting init, invalid JSON, stats, alert, then EOF
        lines = [
            b'{"type":"init","mode":"live","target":"eth0"}\n',
            b'not valid json at all\n',
            b'{"type":"stats","total_packets":55,"total_bytes":4096,"tcp_packets":50,"udp_packets":5,"forwarded_packets":55,"dropped_packets":0,"active_flows":2,"pps":11.0,"bps":8192.0}\n',
            b'{"type":"alert","threat":{"src_ip":"1.2.3.4","src_port":1234,"dst_ip":"10.0.0.2","dst_port":80,"threat_score":91,"threat_level":"CRITICAL","attack_type":"PORT_SCAN","decision":"BLOCK"}}\n',
            b"",
        ]
        line_iter = iter(lines)

        class FakeStream:
            async def readline(self):
                return next(line_iter, b"")

        class FakeErrStream:
            async def readline(self):
                return b""

        class FakeProc:
            def __init__(self):
                self.pid = 99999
                self.returncode = None
                self.stdout = FakeStream()
                self.stderr = FakeErrStream()

            async def wait(self):
                await asyncio.sleep(0.05)
                self.returncode = 0
                return 0

            def send_signal(self, sig):
                self.returncode = 0

        fake_proc = FakeProc()
        with patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=fake_proc)):
            await agent.handle_backend_message(json.dumps({
                "type": "start_capture",
                "command_id": "cmd-1",
                "session_id": 7,
                "interface": "eth0",
                "threat_threshold": 70,
            }))
            await asyncio.sleep(0.1)

        types = [m["type"] for m in sent_messages]
        assert "command_ack" in types
        assert "stats" in types
        assert "alert" in types

        stats_msg = next(m for m in sent_messages if m["type"] == "stats")
        assert stats_msg["session_id"] == 7
        assert stats_msg["data"]["total_packets"] == 55

    asyncio.run(scenario())


def test_capture_agent_engine_failure_and_reconnect_loop():
    async def scenario():
        cfg = capture_agent_mod.AgentConfig(
            backend_ws_url="ws://localhost:8000/ws/agent",
            token="tok",
            agent_id="unit-fail-agent",
            engine_path="/bin/false",
            reconnect_base_delay_sec=0.05,
            reconnect_max_delay_sec=0.1,
        )
        agent = capture_agent_mod.CaptureAgent(cfg)
        agent.agent_state = "CONNECTED"
        agent.interfaces = [{"name": "eth0", "ip": "10.0.0.2", "is_up": True, "is_loopback": False, "mtu": 1500}]

        sent_messages: List[Dict[str, Any]] = []

        class FakeWS:
            async def send(self, text: str):
                sent_messages.append(json.loads(text))

        agent.ws = FakeWS()

        class FailingProc:
            def __init__(self):
                self.pid = 88888
                self.returncode = None

                async def _empty():
                    return b""

                self.stdout = MagicMock()
                self.stdout.readline = AsyncMock(return_value=b"")
                self.stderr = MagicMock()
                self.stderr.readline = AsyncMock(side_effect=[b"Permission denied: CAP_NET_RAW required\n", b""])

            async def wait(self):
                self.returncode = 1
                return 1

        with patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=FailingProc())):
            await agent.handle_backend_message(json.dumps({
                "type": "start_capture",
                "command_id": "cmd-fail",
                "session_id": 9,
                "interface": "eth0",
            }))

        ack = next(m for m in sent_messages if m["type"] == "command_ack")
        assert ack["accepted"] is False
        assert ack["engine_state"] == "FAILED"
        assert "CAP_NET_RAW" in ack["message"]

        # Verify reconnect loop retries when connection fails once then succeeds
        attempts = {"count": 0}

        async def fake_connect_once():
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise ConnectionError("backend unavailable")
            agent._stop_event.set()

        agent._connect_once = fake_connect_once
        await agent.run()
        assert attempts["count"] == 2

    asyncio.run(scenario())
