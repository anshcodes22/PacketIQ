import asyncio
import hmac
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from fastapi import WebSocket
from pydantic import ValidationError

from backend.app.core.config import settings
from backend.app.schemas.agent_protocol import (
    AgentStatusMessage,
    AlertEventMessage,
    AuthenticateMessage,
    AuthenticatedMessage,
    CommandAckMessage,
    ErrorMessage,
    FlowsEventMessage,
    HeartbeatMessage,
    InterfacesMessage,
    PacketLossEventMessage,
    StatsEventMessage,
    utc_now_iso,
)
from backend.app.services.event_processor import MonitoringEventProcessor

logger = logging.getLogger("PacketIQ.AgentManager")


@dataclass
class AgentConnection:
    agent_id: str
    websocket: Optional[WebSocket] = None
    hostname: str = "unknown"
    agent_version: str = "1.0.0"
    capabilities: List[str] = field(default_factory=list)
    agent_state: str = "CONNECTED"  # CONNECTED, DISCONNECTED, SHUTTING_DOWN
    engine_state: str = "IDLE"      # IDLE, STARTING, RUNNING, PAUSED, STOPPING, STOPPED, FAILED
    current_session_id: Optional[int] = None
    current_interface: Optional[str] = None
    engine_pid: Optional[int] = None
    interfaces: List[Dict[str, Any]] = field(default_factory=list)
    connected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_heartbeat: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    uptime_seconds: float = 0.0
    last_error: Optional[str] = None
    disconnect_grace_task: Optional[asyncio.Task] = None

    def is_online(self) -> bool:
        if self.websocket is None or self.agent_state != "CONNECTED":
            return False
        age = (datetime.now(timezone.utc) - self.last_heartbeat).total_seconds()
        return age <= max(settings.AGENT_HEARTBEAT_TIMEOUT_SEC * 2, 60)

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "agent_version": self.agent_version,
            "agent_state": self.agent_state,
            "engine_state": self.engine_state,
            "online": self.is_online(),
            "current_session_id": self.current_session_id,
            "current_interface": self.current_interface,
            "interface_count": len(self.interfaces),
            "connected_at": self.connected_at.isoformat(),
            "last_heartbeat": self.last_heartbeat.isoformat(),
            "uptime_seconds": self.uptime_seconds,
            "error": self.last_error,
        }


class RemoteAgentManager:
    """
    Manages authenticated remote capture agent WebSocket connections, command dispatch,
    session ownership enforcement, and event routing into MonitoringEventProcessor.
    """

    def __init__(self, event_processor: MonitoringEventProcessor):
        self.event_processor = event_processor
        self.agents: Dict[str, AgentConnection] = {}
        self.pending_commands: Dict[str, asyncio.Future] = {}
        self._status_broadcaster: Optional[Callable[[], Any]] = None
        self._heartbeat_task: Optional[asyncio.Task] = None

    def set_status_broadcaster(self, fn: Callable[[], Any]) -> None:
        self._status_broadcaster = fn

    async def _broadcast_status(self) -> None:
        if self._status_broadcaster is not None:
            res = self._status_broadcaster()
            if asyncio.iscoroutine(res):
                await res

    @staticmethod
    def verify_token(token: str) -> bool:
        valid_tokens = settings.get_valid_agent_tokens()
        if not valid_tokens or not token:
            return False
        matched = False
        for expected in valid_tokens:
            if hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
                matched = True
        return matched

    def start_watchdog(self) -> None:
        if self._heartbeat_task is None or self._heartbeat_task.done():
            self._heartbeat_task = asyncio.create_task(self._heartbeat_watchdog_loop())

    async def stop_watchdog(self) -> None:
        if self._heartbeat_task and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()
            try:
                await self._heartbeat_task
            except asyncio.CancelledError:
                pass
        for agent in list(self.agents.values()):
            if agent.disconnect_grace_task and not agent.disconnect_grace_task.done():
                agent.disconnect_grace_task.cancel()

    async def _heartbeat_watchdog_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(5)
                now = datetime.now(timezone.utc)
                changed = False
                for agent in list(self.agents.values()):
                    if agent.agent_state == "CONNECTED" and agent.websocket is not None:
                        elapsed = (now - agent.last_heartbeat).total_seconds()
                        if elapsed > settings.AGENT_HEARTBEAT_TIMEOUT_SEC:
                            logger.warning(
                                f"Agent '{agent.agent_id}' heartbeat timed out ({elapsed:.1f}s > {settings.AGENT_HEARTBEAT_TIMEOUT_SEC}s)"
                            )
                            ws = agent.websocket
                            await self.handle_disconnect(agent.agent_id, ws, reason="Heartbeat timeout")
                            try:
                                await ws.close(code=1001, reason="Heartbeat timeout")
                            except Exception:
                                pass
                            changed = True
                if changed:
                    await self._broadcast_status()
        except asyncio.CancelledError:
            pass

    async def register_agent(self, websocket: WebSocket, auth_msg: AuthenticateMessage) -> AgentConnection:
        agent_id = auth_msg.agent_id
        existing = self.agents.get(agent_id)

        if existing:
            if existing.disconnect_grace_task and not existing.disconnect_grace_task.done():
                existing.disconnect_grace_task.cancel()
                existing.disconnect_grace_task = None

            old_ws = existing.websocket
            if old_ws is not None and old_ws is not websocket:
                try:
                    await old_ws.close(code=1000, reason="Replaced by new agent connection")
                except Exception:
                    pass

            existing.websocket = websocket
            existing.hostname = auth_msg.hostname or existing.hostname
            existing.agent_version = auth_msg.agent_version or existing.agent_version
            existing.capabilities = auth_msg.capabilities
            existing.agent_state = "CONNECTED"
            existing.connected_at = datetime.now(timezone.utc)
            existing.last_heartbeat = datetime.now(timezone.utc)
            existing.last_error = None
            conn = existing
            logger.info(f"Remote capture agent '{agent_id}' reconnected from {auth_msg.hostname}")
        else:
            conn = AgentConnection(
                agent_id=agent_id,
                websocket=websocket,
                hostname=auth_msg.hostname or "unknown",
                agent_version=auth_msg.agent_version or "1.0.0",
                capabilities=auth_msg.capabilities,
            )
            self.agents[agent_id] = conn
            logger.info(f"Remote capture agent '{agent_id}' registered ({auth_msg.hostname})")

        ack = AuthenticatedMessage(
            agent_id=agent_id,
            session_id=conn.current_session_id,
            heartbeat_interval_sec=max(5, settings.AGENT_HEARTBEAT_TIMEOUT_SEC // 3),
        )
        await websocket.send_text(ack.model_dump_json())
        await self._broadcast_status()
        return conn

    async def handle_disconnect(
        self,
        agent_id: str,
        websocket: Optional[WebSocket],
        reason: str = "WebSocket disconnected",
    ) -> None:
        agent = self.agents.get(agent_id)
        if not agent:
            return

        # Ignore stale disconnect events if agent already reconnected on a newer socket
        if websocket is not None and agent.websocket is not None and agent.websocket is not websocket:
            return

        agent.websocket = None
        agent.agent_state = "DISCONNECTED"
        agent.last_error = reason
        logger.warning(f"Capture agent '{agent_id}' disconnected: {reason}")

        # Fail any in-flight commands targeting this agent
        for cmd_id, fut in list(self.pending_commands.items()):
            if not fut.done():
                fut.set_exception(ConnectionError(f"Agent '{agent_id}' disconnected"))

        # If this agent owns the currently active monitoring session, start reconnect grace timer
        if (
            agent.current_session_id is not None
            and self.event_processor.session_id == agent.current_session_id
            and self.event_processor.capture_state in ("STARTING", "RUNNING", "PAUSED")
        ):
            self.event_processor.capture_state = "AGENT_DISCONNECTED"
            self.event_processor.active_mode = "IDLE"
            self.event_processor.last_error = f"Capture agent '{agent_id}' disconnected. Waiting for reconnection..."

            if agent.disconnect_grace_task and not agent.disconnect_grace_task.done():
                agent.disconnect_grace_task.cancel()
            agent.disconnect_grace_task = asyncio.create_task(
                self._grace_period_finalize(agent_id, agent.current_session_id)
            )

        await self._broadcast_status()

    async def _grace_period_finalize(self, agent_id: str, session_id: int) -> None:
        try:
            await asyncio.sleep(settings.AGENT_RECONNECT_GRACE_SEC)
            agent = self.agents.get(agent_id)
            if agent and agent.is_online():
                return
            if self.event_processor.session_id == session_id:
                logger.error(
                    f"Agent '{agent_id}' did not reconnect within {settings.AGENT_RECONNECT_GRACE_SEC}s; "
                    f"finalizing session {session_id} as FAILED"
                )
                if agent:
                    agent.engine_state = "FAILED"
                    agent.current_session_id = None
                    agent.current_interface = None
                await self.event_processor.finalize_session(
                    session_id=session_id,
                    final_status="FAILED",
                    error=f"Capture agent '{agent_id}' disconnected and grace period expired",
                )
                await self._broadcast_status()
        except asyncio.CancelledError:
            pass

    def _owns_session(self, agent_id: str, session_id: Optional[int]) -> bool:
        if session_id is None:
            return False
        owner = self.get_session_owner(session_id)
        if owner is not None and owner != agent_id:
            return False
        agent = self.agents.get(agent_id)
        if not agent or agent.current_session_id != session_id:
            return False
        return self.event_processor.session_id == session_id

    def get_session_owner(self, session_id: int) -> Optional[str]:
        for aid, agent in self.agents.items():
            if agent.current_session_id == session_id:
                return aid
        if self.event_processor.session_id == session_id:
            return self.event_processor.active_agent_id
        return None

    async def _send_error(self, websocket: WebSocket, code: str, message: str, agent_id: Optional[str] = None, session_id: Optional[int] = None) -> None:
        err = ErrorMessage(agent_id=agent_id, session_id=session_id, code=code, message=message)
        try:
            await websocket.send_text(err.model_dump_json())
        except Exception:
            pass

    async def handle_message(self, agent_id: str, raw_text: str) -> None:
        agent = self.agents.get(agent_id)
        if not agent or agent.websocket is None:
            return

        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as e:
            await self._send_error(agent.websocket, "INVALID_JSON", f"Malformed JSON: {e}", agent_id=agent_id)
            return

        if not isinstance(payload, dict) or "type" not in payload:
            await self._send_error(agent.websocket, "INVALID_MESSAGE", "Missing 'type' field", agent_id=agent_id)
            return

        msg_agent_id = payload.get("agent_id")
        if msg_agent_id and msg_agent_id != agent_id:
            await self._send_error(
                agent.websocket,
                "AGENT_ID_MISMATCH",
                f"Authenticated agent '{agent_id}' cannot send messages as '{msg_agent_id}'",
                agent_id=agent_id,
            )
            return

        msg_type = payload.get("type")
        try:
            if msg_type == "heartbeat":
                msg = HeartbeatMessage(**payload)
                agent.last_heartbeat = datetime.now(timezone.utc)
                agent.uptime_seconds = msg.uptime_seconds
                if msg.session_id and self._owns_session(agent_id, msg.session_id):
                    agent.engine_state = msg.engine_state
                await agent.websocket.send_text(
                    json.dumps({
                        "type": "heartbeat_ack",
                        "agent_id": agent_id,
                        "session_id": agent.current_session_id,
                        "timestamp": utc_now_iso(),
                    })
                )

            elif msg_type == "interfaces":
                msg = InterfacesMessage(**payload)
                agent.interfaces = [i.model_dump() for i in msg.interfaces]
                logger.info(f"Agent '{agent_id}' reported {len(agent.interfaces)} interfaces")
                await self._broadcast_status()

            elif msg_type == "agent_status":
                msg = AgentStatusMessage(**payload)
                agent.last_heartbeat = datetime.now(timezone.utc)
                agent.agent_state = msg.agent_state
                agent.engine_pid = msg.engine_pid
                agent.uptime_seconds = msg.uptime_seconds
                if msg.error:
                    agent.last_error = msg.error

                # Enforce session ownership if a session_id is supplied
                if msg.session_id is not None:
                    owner = self.get_session_owner(msg.session_id)
                    if owner is not None and owner != agent_id:
                        await self._send_error(
                            agent.websocket,
                            "SESSION_OWNERSHIP_VIOLATION",
                            f"Session {msg.session_id} belongs to another agent",
                            agent_id=agent_id,
                            session_id=msg.session_id,
                        )
                        return

                agent.engine_state = msg.engine_state
                agent.current_interface = msg.interface or agent.current_interface

                # Reconnection reconciliation for active session
                if (
                    msg.session_id is not None
                    and msg.session_id == self.event_processor.session_id
                    and msg.session_id == agent.current_session_id
                ):
                    if msg.engine_state in ("RUNNING", "PAUSED"):
                        if agent.disconnect_grace_task and not agent.disconnect_grace_task.done():
                            agent.disconnect_grace_task.cancel()
                            agent.disconnect_grace_task = None
                        self.event_processor.update_session_state(
                            msg.session_id,
                            msg.engine_state,
                            mode="LIVE",
                            is_paused=(msg.engine_state == "PAUSED"),
                            error=msg.error,
                        )
                    elif msg.engine_state in ("STOPPED", "FAILED", "IDLE"):
                        final_status = "FAILED" if msg.engine_state == "FAILED" else "STOPPED"
                        agent.current_session_id = None
                        agent.current_interface = None
                        await self.event_processor.finalize_session(
                            session_id=msg.session_id,
                            final_status=final_status,
                            error=msg.error,
                        )
                elif (
                    msg.engine_state in ("RUNNING", "PAUSED")
                    and (
                        self.event_processor.session_id is None
                        or self.event_processor.capture_state in ("IDLE", "STOPPED", "FAILED")
                    )
                ):
                    # Orphaned engine running on agent (e.g. backend restarted mid-capture):
                    # stop it cleanly in the background so the agent returns to IDLE.
                    logger.warning(
                        f"Agent '{agent_id}' reported orphaned {msg.engine_state} engine "
                        f"(agent session={msg.session_id}); issuing stop_capture"
                    )
                    asyncio.create_task(self._stop_orphaned_agent_engine(agent_id, msg.session_id))
                elif (
                    msg.engine_state == "IDLE"
                    and agent.current_session_id is not None
                    and msg.session_id is None
                ):
                    # Agent restarted or finished stop cleanly while disconnected/stopping
                    stale_sid = agent.current_session_id
                    agent.current_session_id = None
                    agent.current_interface = None
                    if self.event_processor.session_id == stale_sid:
                        await self.event_processor.finalize_session(
                            session_id=stale_sid,
                            final_status="STOPPED",
                            error=msg.error,
                        )

                await self._broadcast_status()

            elif msg_type == "command_ack":
                msg = CommandAckMessage(**payload)
                if msg.session_id is not None:
                    owner = self.get_session_owner(msg.session_id)
                    if owner is not None and owner != agent_id:
                        await self._send_error(
                            agent.websocket,
                            "SESSION_OWNERSHIP_VIOLATION",
                            f"Session {msg.session_id} belongs to another agent",
                            agent_id=agent_id,
                            session_id=msg.session_id,
                        )
                        return

                agent.engine_state = msg.engine_state
                fut = self.pending_commands.get(msg.command_id)
                if fut and not fut.done():
                    fut.set_result(msg)

            elif msg_type in ("stats", "packet_loss", "flows", "alert"):
                if msg_type == "stats":
                    ev = StatsEventMessage(**payload)
                    ev_payload = ev.data
                elif msg_type == "packet_loss":
                    ev = PacketLossEventMessage(**payload)
                    ev_payload = ev.data
                elif msg_type == "flows":
                    ev = FlowsEventMessage(**payload)
                    ev_payload = {"flows": ev.flows}
                else:
                    ev = AlertEventMessage(**payload)
                    ev_payload = {"threat": ev.threat}

                if not self._owns_session(agent_id, ev.session_id):
                    await self._send_error(
                        agent.websocket,
                        "SESSION_OWNERSHIP_VIOLATION",
                        f"Agent '{agent_id}' does not own active session {ev.session_id}",
                        agent_id=agent_id,
                        session_id=ev.session_id,
                    )
                    return

                await self.event_processor.process_event(
                    msg_type,
                    ev_payload,
                    session_id=ev.session_id,
                )

            elif msg_type == "error":
                msg = ErrorMessage(**payload)
                agent.last_error = msg.message
                if msg.session_id is not None and not self._owns_session(agent_id, msg.session_id):
                    return
                await self.event_processor.process_event(
                    "error",
                    {"message": msg.message, "code": msg.code},
                    session_id=msg.session_id,
                )
                if msg.fatal and msg.session_id is not None and self._owns_session(agent_id, msg.session_id):
                    agent.engine_state = "FAILED"
                    agent.current_session_id = None
                    agent.current_interface = None
                    await self.event_processor.finalize_session(
                        session_id=msg.session_id,
                        final_status="FAILED",
                        error=msg.message,
                    )
                    await self._broadcast_status()
            else:
                await self._send_error(
                    agent.websocket,
                    "UNKNOWN_MESSAGE_TYPE",
                    f"Unsupported message type '{msg_type}'",
                    agent_id=agent_id,
                )

        except ValidationError as e:
            await self._send_error(
                agent.websocket,
                "VALIDATION_ERROR",
                f"Invalid {msg_type} payload: {e}",
                agent_id=agent_id,
            )

    def get_connected_agents(self) -> List[Dict[str, Any]]:
        return [a.to_public_dict() for a in self.agents.values() if a.is_online()]

    def select_agent(self, agent_id: Optional[str] = None) -> Optional[AgentConnection]:
        if agent_id:
            agent = self.agents.get(agent_id)
            if agent and agent.is_online():
                return agent
            return None
        # Prefer online agent; prefer one currently active or first online
        online = [a for a in self.agents.values() if a.is_online()]
        if not online:
            return None
        for a in online:
            if a.current_session_id == self.event_processor.session_id and a.current_session_id is not None:
                return a
        return online[0]

    def has_connected_agent(self) -> bool:
        return any(a.is_online() for a in self.agents.values())

    def get_interfaces(self, agent_id: Optional[str] = None) -> List[Dict[str, Any]]:
        agent = self.select_agent(agent_id)
        if not agent:
            return []
        return list(agent.interfaces)

    async def send_command(
        self,
        agent_id: str,
        command_payload: Dict[str, Any],
        timeout_sec: Optional[int] = None,
    ) -> CommandAckMessage:
        agent = self.agents.get(agent_id)
        if not agent or not agent.is_online() or agent.websocket is None:
            raise ConnectionError(f"Capture agent '{agent_id}' is not connected")

        cmd_id = command_payload.get("command_id") or str(uuid.uuid4())
        command_payload["command_id"] = cmd_id
        command_payload.setdefault("timestamp", utc_now_iso())

        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self.pending_commands[cmd_id] = fut

        timeout = timeout_sec or settings.AGENT_COMMAND_TIMEOUT_SEC
        try:
            await agent.websocket.send_text(json.dumps(command_payload))
            ack = await asyncio.wait_for(fut, timeout=timeout)
            return ack
        finally:
            self.pending_commands.pop(cmd_id, None)

    async def _stop_orphaned_agent_engine(self, agent_id: str, session_id: Optional[int]) -> None:
        try:
            await self.send_command(
                agent_id,
                {
                    "type": "stop_capture",
                    "command_id": f"stop-orphan-{uuid.uuid4().hex[:8]}",
                    "agent_id": agent_id,
                    "session_id": session_id,
                },
            )
            agent = self.agents.get(agent_id)
            if agent:
                agent.current_session_id = None
                agent.current_interface = None
                agent.engine_state = "IDLE"
            await self._broadcast_status()
        except Exception as e:
            logger.warning(f"Failed stopping orphaned engine on '{agent_id}': {e}")
