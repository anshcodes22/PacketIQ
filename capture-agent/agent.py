#!/usr/bin/env python3
"""
PacketIQ Remote Capture Agent

Runs on a Linux host with network visibility and CAP_NET_RAW permissions.
Connects outbound to the PacketIQ FastAPI backend over an authenticated WebSocket
(/ws/agent), executes the local C++ DPI engine (packetiq_engine) as a managed
subprocess, and streams NDJSON telemetry events back to the backend.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import ssl
import sys
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from dotenv import load_dotenv
import websockets
from websockets.exceptions import ConnectionClosed

AGENT_VERSION = "1.0.0"

INTERFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,32}$")
APP_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")

ALLOWED_COMMANDS = frozenset({
    "authenticated",
    "heartbeat_ack",
    "start_capture",
    "pause_capture",
    "resume_capture",
    "stop_capture",
    "list_interfaces",
    "error",
})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_engine_path() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.abspath(os.path.join(here, "..", "engine", "build", "packetiq_engine"))


def validate_start_params(
    payload: Dict[str, Any],
    known_interfaces: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Strictly validate start_capture arguments without invoking a shell."""
    interface = str(payload.get("interface", "")).strip()
    if not interface or not INTERFACE_NAME_RE.match(interface):
        raise ValueError(f"Invalid network interface name: {interface!r}")

    known_names = {i.get("name") for i in known_interfaces if i.get("name")}
    if known_names and interface not in known_names:
        raise ValueError(
            f"Unknown interface '{interface}'. Available interfaces: {', '.join(sorted(known_names))}"
        )

    threat_threshold = int(payload.get("threat_threshold", 70))
    if not (1 <= threat_threshold <= 100):
        raise ValueError("threat_threshold must be between 1 and 100")

    stats_interval_ms = int(payload.get("stats_interval_ms", 1000))
    if not (200 <= stats_interval_ms <= 60000):
        raise ValueError("stats_interval_ms must be between 200 and 60000")

    worker_threads = int(payload.get("worker_threads", 4))
    if not (1 <= worker_threads <= 32):
        raise ValueError("worker_threads must be between 1 and 32")

    block_ips: List[str] = []
    for raw_ip in payload.get("block_ips") or []:
        ip_str = str(raw_ip).strip()
        ipaddress.ip_address(ip_str)
        block_ips.append(ip_str)

    block_apps: List[str] = []
    for raw_app in payload.get("block_apps") or []:
        app_str = str(raw_app).strip()
        if not APP_NAME_RE.match(app_str):
            raise ValueError(f"Invalid blocked application name: {raw_app!r}")
        block_apps.append(app_str)

    block_domains: List[str] = []
    for raw_dom in payload.get("block_domains") or []:
        dom_str = str(raw_dom).strip()
        if not DOMAIN_RE.match(dom_str):
            raise ValueError(f"Invalid blocked domain: {raw_dom!r}")
        block_domains.append(dom_str)

    return {
        "interface": interface,
        "threat_threshold": threat_threshold,
        "stats_interval_ms": stats_interval_ms,
        "worker_threads": worker_threads,
        "block_ips": block_ips,
        "block_apps": block_apps,
        "block_domains": block_domains,
    }


def compute_lbs_fps(worker_threads: int) -> tuple[int, int]:
    """Map desired worker thread count onto supported --lbs and --fps CLI flags."""
    if worker_threads <= 1:
        return 1, 1
    if worker_threads <= 3:
        return 1, worker_threads
    lbs = 2
    fps = max(1, worker_threads // lbs)
    return lbs, fps


class AgentConfig:
    def __init__(
        self,
        backend_ws_url: Optional[str] = None,
        token: Optional[str] = None,
        agent_id: Optional[str] = None,
        engine_path: Optional[str] = None,
        heartbeat_interval_sec: Optional[int] = None,
        reconnect_base_delay_sec: Optional[float] = None,
        reconnect_max_delay_sec: Optional[float] = None,
        ws_disconnect_grace_sec: Optional[int] = None,
        ssl_ca_bundle: Optional[str] = None,
    ):
        self.backend_ws_url = (backend_ws_url or os.getenv("BACKEND_WS_URL", "")).strip()
        self.token = (token or os.getenv("CAPTURE_AGENT_TOKEN", "")).strip()
        self.agent_id = (agent_id or os.getenv("AGENT_ID", socket.gethostname())).strip()
        self.engine_path = (engine_path or os.getenv("ENGINE_PATH") or default_engine_path()).strip()
        self.heartbeat_interval_sec = int(
            heartbeat_interval_sec if heartbeat_interval_sec is not None else os.getenv("HEARTBEAT_INTERVAL_SEC", "10")
        )
        self.reconnect_base_delay_sec = float(
            reconnect_base_delay_sec
            if reconnect_base_delay_sec is not None
            else os.getenv("RECONNECT_BASE_DELAY_SEC", "2")
        )
        self.reconnect_max_delay_sec = float(
            reconnect_max_delay_sec
            if reconnect_max_delay_sec is not None
            else os.getenv("RECONNECT_MAX_DELAY_SEC", "30")
        )
        self.ws_disconnect_grace_sec = int(
            ws_disconnect_grace_sec
            if ws_disconnect_grace_sec is not None
            else os.getenv("WS_DISCONNECT_GRACE_SEC", "60")
        )
        self.ssl_ca_bundle = (ssl_ca_bundle or os.getenv("SSL_CA_BUNDLE", "")).strip() or None


class CaptureAgent:
    """
    Remote Capture Agent managing the authenticated WebSocket link to the backend
    and the local C++ DPI engine subprocess.
    """

    def __init__(self, config: AgentConfig, logger: Optional[logging.Logger] = None):
        self.config = config
        self.logger = logger or logging.getLogger("PacketIQ.CaptureAgent")

        # Separate agent vs engine state tracking
        self.agent_state: str = "DISCONNECTED"  # DISCONNECTED, CONNECTED, SHUTTING_DOWN
        self.engine_state: str = "IDLE"         # IDLE, STARTING, RUNNING, PAUSED, STOPPING, STOPPED, FAILED

        self.ws: Any = None
        self._send_lock = asyncio.Lock()
        self._engine_lock = asyncio.Lock()
        self._stop_event = asyncio.Event()

        self.process: Optional[asyncio.subprocess.Process] = None
        self.session_id: Optional[int] = None
        self.interface: Optional[str] = None
        self.engine_started_at: Optional[float] = None
        self.last_error: Optional[str] = None
        self.last_stderr: str = ""
        self.interfaces: List[Dict[str, Any]] = []

        self._stdout_task: Optional[asyncio.Task] = None
        self._stderr_task: Optional[asyncio.Task] = None
        self._watcher_task: Optional[asyncio.Task] = None
        self._grace_task: Optional[asyncio.Task] = None
        self._init_event: Optional[asyncio.Event] = None
        self._init_error: Optional[str] = None

        self._pending_alerts: Deque[Dict[str, Any]] = deque(maxlen=100)
        self._intentionally_stopping = False

    def _build_ssl_context(self) -> Optional[ssl.SSLContext]:
        if not self.config.backend_ws_url.startswith("wss://"):
            return None
        if self.config.ssl_ca_bundle:
            return ssl.create_default_context(cafile=self.config.ssl_ca_bundle)
        return ssl.create_default_context()

    def _engine_uptime(self) -> float:
        if self.engine_started_at is None or self.engine_state in ("IDLE", "STOPPED", "FAILED"):
            return 0.0
        return round(max(0.0, time.monotonic() - self.engine_started_at), 1)

    async def enumerate_interfaces(self) -> List[Dict[str, Any]]:
        """Run `packetiq_engine --list-interfaces` to query host network interfaces."""
        if not os.path.exists(self.config.engine_path):
            self.logger.error(f"Engine binary not found at {self.config.engine_path}")
            return []

        try:
            proc = await asyncio.create_subprocess_exec(
                self.config.engine_path,
                "--list-interfaces",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10.0)
            if proc.returncode != 0:
                self.logger.warning(
                    f"--list-interfaces exited with code {proc.returncode}: {stderr.decode(errors='replace').strip()}"
                )
            for line in stdout.decode(errors="replace").splitlines():
                line = line.strip()
                if line.startswith("{") and "interfaces" in line:
                    data = json.loads(line)
                    self.interfaces = data.get("interfaces", [])
                    return self.interfaces
        except Exception as e:
            self.logger.error(f"Failed to enumerate interfaces: {e}")
        return []

    async def send_json(self, message: Dict[str, Any]) -> bool:
        if self.ws is None:
            return False
        message.setdefault("agent_id", self.config.agent_id)
        message.setdefault("timestamp", utc_now_iso())
        payload = json.dumps(message)
        try:
            async with self._send_lock:
                if self.ws is None:
                    return False
                await self.ws.send(payload)
            return True
        except Exception as e:
            self.logger.warning(f"Failed sending message ({message.get('type')}): {e}")
            return False

    async def send_agent_status(self) -> None:
        await self.send_json({
            "type": "agent_status",
            "agent_id": self.config.agent_id,
            "session_id": self.session_id,
            "agent_state": self.agent_state,
            "engine_state": self.engine_state,
            "interface": self.interface,
            "engine_pid": self.process.pid if (self.process and self.process.returncode is None) else None,
            "uptime_seconds": self._engine_uptime(),
            "error": self.last_error,
        })

    async def send_command_ack(
        self,
        command_id: str,
        command: str,
        session_id: Optional[int],
        accepted: bool,
        message: str = "",
    ) -> None:
        await self.send_json({
            "type": "command_ack",
            "command_id": command_id,
            "command": command,
            "agent_id": self.config.agent_id,
            "session_id": session_id,
            "accepted": accepted,
            "engine_state": self.engine_state,
            "message": message,
        })

    def adapt_engine_event(self, raw_event: Dict[str, Any], session_id: Optional[int]) -> Optional[Dict[str, Any]]:
        """
        Adapt raw C++ engine NDJSON output into the PacketIQ Remote Agent WebSocket protocol.
        """
        ev_type = raw_event.get("type")
        ts = utc_now_iso()

        if ev_type == "stats":
            data = {k: v for k, v in raw_event.items() if k != "type"}
            return {
                "type": "stats",
                "agent_id": self.config.agent_id,
                "session_id": session_id,
                "data": data,
                "timestamp": ts,
            }
        if ev_type == "packet_loss":
            data = {k: v for k, v in raw_event.items() if k != "type"}
            return {
                "type": "packet_loss",
                "agent_id": self.config.agent_id,
                "session_id": session_id,
                "data": data,
                "timestamp": ts,
            }
        if ev_type == "flows":
            return {
                "type": "flows",
                "agent_id": self.config.agent_id,
                "session_id": session_id,
                "flows": raw_event.get("flows", []),
                "timestamp": ts,
            }
        if ev_type == "alert":
            return {
                "type": "alert",
                "agent_id": self.config.agent_id,
                "session_id": session_id,
                "threat": raw_event.get("threat", {}),
                "timestamp": ts,
            }
        if ev_type == "error":
            return {
                "type": "error",
                "agent_id": self.config.agent_id,
                "session_id": session_id,
                "code": raw_event.get("code", "ENGINE_ERROR"),
                "message": raw_event.get("message", "Unknown engine error"),
                "fatal": True,
                "timestamp": ts,
            }
        return None

    async def handle_backend_message(self, raw_text: str) -> None:
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as e:
            self.logger.warning(f"Received invalid JSON from backend: {e}")
            return

        if not isinstance(payload, dict):
            return

        msg_type = payload.get("type")
        if msg_type not in ALLOWED_COMMANDS:
            self.logger.warning(f"Rejected unsupported backend message type: {msg_type!r}")
            await self.send_json({
                "type": "error",
                "session_id": self.session_id,
                "code": "UNSUPPORTED_COMMAND",
                "message": f"Unsupported command '{msg_type}'",
                "fatal": False,
            })
            return

        if msg_type in ("authenticated", "heartbeat_ack"):
            return
        if msg_type == "error":
            self.logger.error(f"Backend error [{payload.get('code')}]: {payload.get('message')}")
            return
        if msg_type == "list_interfaces":
            ifaces = await self.enumerate_interfaces()
            await self.send_json({"type": "interfaces", "interfaces": ifaces})
            return

        if msg_type == "start_capture":
            await self._handle_start_capture(payload)
        elif msg_type == "pause_capture":
            await self._handle_pause_capture(payload)
        elif msg_type == "resume_capture":
            await self._handle_resume_capture(payload)
        elif msg_type == "stop_capture":
            await self._handle_stop_capture(payload)

    async def _handle_start_capture(self, payload: Dict[str, Any]) -> None:
        command_id = str(payload.get("command_id", ""))
        req_session_id = payload.get("session_id")

        async with self._engine_lock:
            if self.process is not None and self.process.returncode is None:
                msg = f"Engine already running for session {self.session_id} on {self.interface}"
                self.logger.warning(f"Rejected duplicate start_capture: {msg}")
                await self.send_command_ack(command_id, "start_capture", req_session_id, False, msg)
                return

            if not os.path.exists(self.config.engine_path):
                self.engine_state = "FAILED"
                self.last_error = f"Engine binary not found at {self.config.engine_path}"
                await self.send_command_ack(command_id, "start_capture", req_session_id, False, self.last_error)
                await self.send_agent_status()
                return

            # Refresh interface list before validating
            if not self.interfaces:
                await self.enumerate_interfaces()

            try:
                params = validate_start_params(payload, self.interfaces)
            except ValueError as e:
                self.last_error = str(e)
                await self.send_command_ack(command_id, "start_capture", req_session_id, False, str(e))
                return

            lbs, fps = compute_lbs_fps(params["worker_threads"])
            cmd: List[str] = [
                self.config.engine_path,
                "--live",
                params["interface"],
                "--json",
                "--threat-threshold",
                str(params["threat_threshold"]),
                "--stats-interval",
                str(params["stats_interval_ms"]),
                "--lbs",
                str(lbs),
                "--fps",
                str(fps),
            ]
            for ip in params["block_ips"]:
                cmd.extend(["--block-ip", ip])
            for app in params["block_apps"]:
                cmd.extend(["--block-app", app])
            for dom in params["block_domains"]:
                cmd.extend(["--block-domain", dom])

            self.session_id = req_session_id
            self.interface = params["interface"]
            self.engine_state = "STARTING"
            self.last_error = None
            self.last_stderr = ""
            self._intentionally_stopping = False
            self._init_event = asyncio.Event()
            self._init_error = None

            try:
                self.process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
            except Exception as e:
                self.engine_state = "FAILED"
                self.last_error = f"Failed to spawn engine process: {e}"
                self.session_id = None
                self.interface = None
                await self.send_command_ack(command_id, "start_capture", req_session_id, False, self.last_error)
                await self.send_agent_status()
                return

            self.engine_started_at = time.monotonic()
            proc = self.process
            sid = self.session_id

            self._stderr_task = asyncio.create_task(self._read_stderr_loop(proc))
            self._stdout_task = asyncio.create_task(self._read_stdout_loop(proc, sid))
            self._watcher_task = asyncio.create_task(self._watch_process_exit(proc, sid))

            # Wait briefly for engine `init` or early failure (e.g. CAP_NET_RAW / unknown iface)
            try:
                await asyncio.wait_for(self._init_event.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass

            if proc.returncode is not None or self._init_error is not None:
                err_msg = self._init_error or self.last_stderr or f"Engine exited with code {proc.returncode}"
                self.engine_state = "FAILED"
                self.last_error = err_msg
                self.process = None
                self.session_id = None
                self.interface = None
                await self.send_command_ack(command_id, "start_capture", req_session_id, False, err_msg)
                await self.send_agent_status()
                return

            self.engine_state = "RUNNING"
            await self.send_command_ack(
                command_id,
                "start_capture",
                sid,
                True,
                f"Capture started on {self.interface} (PID {proc.pid})",
            )
            await self.send_agent_status()
            self.logger.info(f"Started engine PID={proc.pid} interface={self.interface} session={sid}")

    async def _handle_pause_capture(self, payload: Dict[str, Any]) -> None:
        command_id = str(payload.get("command_id", ""))
        req_session_id = payload.get("session_id")

        async with self._engine_lock:
            if (
                self.process is None
                or self.process.returncode is not None
                or self.engine_state != "RUNNING"
                or (req_session_id is not None and req_session_id != self.session_id)
            ):
                await self.send_command_ack(
                    command_id,
                    "pause_capture",
                    req_session_id,
                    False,
                    "Cannot pause: no matching running capture process",
                )
                return

            try:
                os.kill(self.process.pid, signal.SIGSTOP)
                self.engine_state = "PAUSED"
                await self.send_command_ack(command_id, "pause_capture", self.session_id, True, "Capture paused")
                await self.send_agent_status()
            except Exception as e:
                await self.send_command_ack(command_id, "pause_capture", self.session_id, False, str(e))

    async def _handle_resume_capture(self, payload: Dict[str, Any]) -> None:
        command_id = str(payload.get("command_id", ""))
        req_session_id = payload.get("session_id")

        async with self._engine_lock:
            if (
                self.process is None
                or self.process.returncode is not None
                or self.engine_state != "PAUSED"
                or (req_session_id is not None and req_session_id != self.session_id)
            ):
                await self.send_command_ack(
                    command_id,
                    "resume_capture",
                    req_session_id,
                    False,
                    "Cannot resume: no matching paused capture process",
                )
                return

            try:
                os.kill(self.process.pid, signal.SIGCONT)
                self.engine_state = "RUNNING"
                await self.send_command_ack(command_id, "resume_capture", self.session_id, True, "Capture resumed")
                await self.send_agent_status()
            except Exception as e:
                await self.send_command_ack(command_id, "resume_capture", self.session_id, False, str(e))

    async def _handle_stop_capture(self, payload: Dict[str, Any]) -> None:
        command_id = str(payload.get("command_id", ""))
        req_session_id = payload.get("session_id")

        async with self._engine_lock:
            if req_session_id is not None and self.session_id is not None and req_session_id != self.session_id:
                await self.send_command_ack(
                    command_id,
                    "stop_capture",
                    req_session_id,
                    False,
                    f"Session mismatch: active session is {self.session_id}",
                )
                return

            active_sid = self.session_id
            await self.stop_engine_process()
            self.engine_state = "STOPPED"
            await self.send_command_ack(command_id, "stop_capture", active_sid, True, "Capture stopped")
            self.session_id = None
            self.interface = None
            self.engine_state = "IDLE"
            await self.send_agent_status()

    async def stop_engine_process(self) -> None:
        proc = self.process
        if proc is None:
            return

        self._intentionally_stopping = True
        self.engine_state = "STOPPING"

        if proc.returncode is None:
            try:
                # Resume first if SIGSTOPped so SIGINT handler executes cleanly
                try:
                    os.kill(proc.pid, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                proc.send_signal(signal.SIGINT)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    proc.terminate()
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        proc.kill()
                        await proc.wait()
            except ProcessLookupError:
                pass
            except Exception as e:
                self.logger.warning(f"Error stopping engine process: {e}")

        for task in (self._stdout_task, self._stderr_task, self._watcher_task):
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

        self.process = None
        self.engine_started_at = None

    async def _read_stdout_loop(self, proc: asyncio.subprocess.Process, session_id: Optional[int]) -> None:
        if not proc.stdout:
            return
        try:
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode(errors="replace").strip()
                if not text:
                    continue
                if not (text.startswith("{") and text.endswith("}")):
                    self.logger.debug(f"Ignoring non-JSON engine line: {text[:120]}")
                    continue

                try:
                    raw_event = json.loads(text)
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Invalid NDJSON from engine: {e}")
                    continue

                ev_type = raw_event.get("type")
                if ev_type == "init":
                    if self._init_event and not self._init_event.is_set():
                        self._init_event.set()
                    continue

                if ev_type == "error":
                    self._init_error = raw_event.get("message") or "Engine error"
                    self.last_error = self._init_error
                    if self._init_event and not self._init_event.is_set():
                        self._init_event.set()

                adapted = self.adapt_engine_event(raw_event, session_id)
                if adapted is None:
                    continue

                if self.ws is not None and self.agent_state == "CONNECTED":
                    sent = await self.send_json(adapted)
                    if not sent and adapted.get("type") == "alert":
                        self._pending_alerts.append(adapted)
                else:
                    if adapted.get("type") == "alert":
                        self._pending_alerts.append(adapted)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self.logger.error(f"Error reading engine stdout: {e}")

    async def _read_stderr_loop(self, proc: asyncio.subprocess.Process) -> None:
        if not proc.stderr:
            return
        try:
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                msg = line.decode(errors="replace").strip()
                if msg:
                    self.last_stderr = msg
                    self.logger.warning(f"[engine stderr] {msg}")
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self.logger.debug(f"stderr reader ended: {e}")

    async def _watch_process_exit(self, proc: asyncio.subprocess.Process, session_id: Optional[int]) -> None:
        try:
            rc = await proc.wait()
            if self._init_event and not self._init_event.is_set():
                if rc != 0 and not self._init_error:
                    self._init_error = self.last_stderr or f"Engine exited prematurely with code {rc}"
                self._init_event.set()

            if self._intentionally_stopping or self.process is not proc:
                return

            self.logger.error(f"Engine process exited unexpectedly with code {rc} (session={session_id})")
            err_msg = self._init_error or self.last_stderr or f"Engine terminated unexpectedly (exit code {rc})"
            self.last_error = err_msg
            self.engine_state = "FAILED" if rc != 0 else "STOPPED"
            self.process = None
            self.engine_started_at = None

            await self.send_json({
                "type": "error",
                "session_id": session_id,
                "code": "ENGINE_CRASHED" if rc != 0 else "ENGINE_EXITED",
                "message": err_msg,
                "fatal": True,
            })
            await self.send_agent_status()
            self.session_id = None
            self.interface = None
        except asyncio.CancelledError:
            pass

    async def _heartbeat_loop(self) -> None:
        try:
            while not self._stop_event.is_set() and self.ws is not None:
                await asyncio.sleep(self.config.heartbeat_interval_sec)
                if self.ws is None or self.agent_state != "CONNECTED":
                    break
                await self.send_json({
                    "type": "heartbeat",
                    "session_id": self.session_id,
                    "engine_state": self.engine_state,
                    "uptime_seconds": self._engine_uptime(),
                })
        except asyncio.CancelledError:
            pass

    async def _grace_disconnect_watchdog(self) -> None:
        """
        Disconnect policy: keep local capture alive for WS_DISCONNECT_GRACE_SEC while
        reconnecting. If backend remains unreachable beyond the grace window, stop the
        engine cleanly so no orphan process persists.
        """
        try:
            await asyncio.sleep(self.config.ws_disconnect_grace_sec)
            if self.agent_state != "CONNECTED" and self.process is not None and self.process.returncode is None:
                self.logger.warning(
                    f"Backend unreachable for {self.config.ws_disconnect_grace_sec}s; "
                    f"stopping active engine for session {self.session_id}"
                )
                async with self._engine_lock:
                    await self.stop_engine_process()
                    self.engine_state = "STOPPED"
                    self.session_id = None
                    self.interface = None
        except asyncio.CancelledError:
            pass

    async def _connect_once(self) -> None:
        ssl_ctx = self._build_ssl_context()
        self.logger.info(f"Connecting to backend at {self.config.backend_ws_url} as '{self.config.agent_id}'...")

        async with websockets.connect(
            self.config.backend_ws_url,
            ssl=ssl_ctx,
            ping_interval=20,
            ping_timeout=20,
            max_size=4 * 1024 * 1024,
        ) as ws:
            self.ws = ws

            # 1. Authenticate
            await ws.send(json.dumps({
                "type": "authenticate",
                "agent_id": self.config.agent_id,
                "token": self.config.token,
                "hostname": socket.gethostname(),
                "agent_version": AGENT_VERSION,
                "capabilities": ["live_capture"],
                "timestamp": utc_now_iso(),
            }))

            raw_auth_reply = await asyncio.wait_for(ws.recv(), timeout=10.0)
            auth_reply = json.loads(raw_auth_reply)
            if auth_reply.get("type") == "error":
                raise PermissionError(f"Authentication failed: {auth_reply.get('message')}")
            if auth_reply.get("type") != "authenticated":
                raise RuntimeError(f"Unexpected handshake response: {auth_reply}")

            self.agent_state = "CONNECTED"
            if self._grace_task and not self._grace_task.done():
                self._grace_task.cancel()
                self._grace_task = None

            self.logger.info("Authenticated with PacketIQ backend.")

            # 2. Report interfaces & current status
            ifaces = await self.enumerate_interfaces()
            await self.send_json({"type": "interfaces", "interfaces": ifaces})
            await self.send_agent_status()

            # Flush any buffered alerts produced during brief WS drop
            while self._pending_alerts and self.ws is not None:
                alert_msg = self._pending_alerts.popleft()
                if alert_msg.get("session_id") == self.session_id:
                    await self.send_json(alert_msg)

            # 3. Run heartbeat + receive loop
            hb_task = asyncio.create_task(self._heartbeat_loop())
            try:
                async for raw_msg in ws:
                    if self._stop_event.is_set():
                        break
                    await self.handle_backend_message(raw_msg)
            finally:
                hb_task.cancel()
                try:
                    await hb_task
                except asyncio.CancelledError:
                    pass

    async def run(self) -> None:
        if not self.config.backend_ws_url:
            raise ValueError("BACKEND_WS_URL is required")
        if not self.config.token:
            raise ValueError("CAPTURE_AGENT_TOKEN is required")

        delay = self.config.reconnect_base_delay_sec
        while not self._stop_event.is_set():
            try:
                await self._connect_once()
                delay = self.config.reconnect_base_delay_sec
            except PermissionError as e:
                self.logger.error(str(e))
                # Auth failure: back off longer before retrying
                delay = self.config.reconnect_max_delay_sec
            except ConnectionClosed as e:
                self.logger.warning(f"WebSocket connection closed (code={e.code}, reason={e.reason})")
            except Exception as e:
                self.logger.warning(f"WebSocket connection error: {e}")
            finally:
                self.ws = None
                if not self._stop_event.is_set():
                    self.agent_state = "DISCONNECTED"
                    if self.process is not None and self.process.returncode is None:
                        if self._grace_task is None or self._grace_task.done():
                            self._grace_task = asyncio.create_task(self._grace_disconnect_watchdog())

            if self._stop_event.is_set():
                break

            self.logger.info(f"Reconnecting in {delay:.1f}s...")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
            except asyncio.TimeoutError:
                pass
            delay = min(self.config.reconnect_max_delay_sec, delay * 2)

    async def shutdown(self) -> None:
        self.logger.info("Graceful shutdown requested...")
        self._stop_event.set()
        self.agent_state = "SHUTTING_DOWN"

        if self._grace_task and not self._grace_task.done():
            self._grace_task.cancel()

        async with self._engine_lock:
            await self.stop_engine_process()
            self.engine_state = "STOPPED"
            await self.send_agent_status()
            self.session_id = None
            self.interface = None

        if self.ws is not None:
            try:
                await self.ws.close(code=1000, reason="Agent shutting down")
            except Exception:
                pass
            self.ws = None


async def async_main() -> int:
    env_file = os.getenv("AGENT_ENV_FILE")
    if env_file and os.path.exists(env_file):
        load_dotenv(env_file)
    else:
        default_env = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.env")
        if os.path.exists(default_env):
            load_dotenv(default_env)

    log_level = getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO)
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    config = AgentConfig()
    if not config.backend_ws_url or not config.token:
        logging.getLogger("PacketIQ.CaptureAgent").error(
            "Missing required environment variables: BACKEND_WS_URL and CAPTURE_AGENT_TOKEN"
        )
        return 1

    # Prevent multiple CaptureAgent instances with the same AGENT_ID on one Linux host
    lock_file = None
    try:
        import fcntl
        safe_id = re.sub(r"[^a-zA-Z0-9._-]", "_", config.agent_id)
        lock_path = f"/tmp/packetiq-agent-{safe_id}.lock"
        lock_file = open(lock_path, "w")
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock_file.write(f"{os.getpid()}\n")
        lock_file.flush()
    except OSError:
        logging.getLogger("PacketIQ.CaptureAgent").error(
            f"Another CaptureAgent instance for '{config.agent_id}' is already running on this host. Exiting."
        )
        if lock_file:
            lock_file.close()
        return 1

    agent = CaptureAgent(config)
    loop = asyncio.get_running_loop()

    def _request_shutdown():
        asyncio.create_task(agent.shutdown())

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_shutdown)
        except NotImplementedError:
            pass

    await agent.run()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(async_main()))
