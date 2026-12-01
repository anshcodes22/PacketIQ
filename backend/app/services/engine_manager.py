import asyncio
import json
import logging
import os
import signal
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.app.core.config import settings
from backend.app.database.session import SessionLocal
from backend.app.models.pcap_job import PcapAnalysisJob
from backend.app.schemas.agent_protocol import (
    PauseCaptureCommand,
    ResumeCaptureCommand,
    StartCaptureCommand,
    StopCaptureCommand,
)
from backend.app.services.agent_manager import RemoteAgentManager
from backend.app.services.event_processor import MonitoringEventProcessor
from backend.app.services.report_service import report_service
from backend.app.websocket.connection_manager import manager as ws_manager

logger = logging.getLogger("PacketIQ.EngineManager")


class EngineManager:
    """
    Coordinates live capture (via RemoteAgentManager in remote mode or local subprocess
    in local mode), offline PCAP analysis, and shared event processing.
    """

    def __init__(self):
        self.events = MonitoringEventProcessor()
        self.agent_manager = RemoteAgentManager(self.events)
        self.agent_manager.set_status_broadcaster(self.broadcast_status)

        # Local subprocess state (used only when CAPTURE_MODE == "local")
        self.process: Optional[asyncio.subprocess.Process] = None
        self._reader_task: Optional[asyncio.Task] = None
        self.last_http_status: int = 400

    # Compatibility properties backed by MonitoringEventProcessor
    @property
    def active_mode(self) -> str:
        return self.events.active_mode

    @active_mode.setter
    def active_mode(self, val: str) -> None:
        self.events.active_mode = val

    @property
    def active_target(self) -> Optional[str]:
        return self.events.active_target

    @active_target.setter
    def active_target(self, val: Optional[str]) -> None:
        self.events.active_target = val

    @property
    def session_id(self) -> Optional[int]:
        return self.events.session_id

    @session_id.setter
    def session_id(self, val: Optional[int]) -> None:
        self.events.session_id = val

    @property
    def started_at(self) -> Optional[datetime]:
        return self.events.started_at

    @started_at.setter
    def started_at(self, val: Optional[datetime]) -> None:
        self.events.started_at = val

    @property
    def is_paused(self) -> bool:
        return self.events.is_paused

    @is_paused.setter
    def is_paused(self, val: bool) -> None:
        self.events.is_paused = val

    @property
    def latest_stats(self) -> Dict[str, Any]:
        return self.events.latest_stats

    @property
    def latest_loss(self) -> Dict[str, Any]:
        return self.events.latest_loss

    @property
    def active_flows(self) -> List[Dict[str, Any]]:
        return self.events.active_flows

    @property
    def alerts(self) -> List[Dict[str, Any]]:
        return self.events.alerts

    @property
    def last_error(self) -> Optional[str]:
        return self.events.last_error

    @last_error.setter
    def last_error(self, val: Optional[str]) -> None:
        self.events.last_error = val

    def is_remote_mode(self) -> bool:
        return settings.CAPTURE_MODE.strip().lower() != "local"

    def _load_engine_runtime_settings(self) -> Dict[str, Any]:
        cfg_file = os.path.join(settings.DATA_DIR, "engine_settings.json")
        if os.path.exists(cfg_file):
            try:
                with open(cfg_file, "r") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    async def broadcast_status(self) -> None:
        await ws_manager.broadcast({"type": "status", "data": self.get_status()})

    async def list_interfaces(self, agent_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.is_remote_mode():
            return self.agent_manager.get_interfaces(agent_id=agent_id)

        binary = settings.ENGINE_PATH
        if not os.path.exists(binary):
            logger.error(f"Engine binary not found at {binary}")
            return []

        try:
            proc = await asyncio.create_subprocess_exec(
                binary,
                "--list-interfaces",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            output = stdout.decode().strip()
            for line in output.split("\n"):
                line = line.strip()
                if line.startswith("{") and "interfaces" in line:
                    data = json.loads(line)
                    return data.get("interfaces", [])
        except Exception as e:
            logger.error(f"Error enumerating interfaces: {e}")
        return []

    async def start_live_monitoring(
        self,
        interface: str,
        threat_threshold: int = 70,
        output_pcap: Optional[str] = None,
        block_ips: Optional[List[str]] = None,
        block_apps: Optional[List[str]] = None,
        block_domains: Optional[List[str]] = None,
        agent_id: Optional[str] = None,
    ) -> bool:
        self.last_http_status = 400
        runtime_cfg = self._load_engine_runtime_settings()
        eff_threshold = threat_threshold or runtime_cfg.get("threat_threshold", 70)
        eff_ips = list(block_ips) if block_ips else list(runtime_cfg.get("blocked_ips", []))
        eff_apps = list(block_apps) if block_apps else list(runtime_cfg.get("blocked_apps", []))
        eff_domains = list(block_domains) if block_domains else list(runtime_cfg.get("blocked_domains", []))

        if self.is_remote_mode():
            return await self._start_remote_monitoring(
                interface=interface,
                threat_threshold=eff_threshold,
                block_ips=eff_ips,
                block_apps=eff_apps,
                block_domains=eff_domains,
                worker_threads=int(runtime_cfg.get("worker_threads", 4)),
                stats_interval_ms=int(runtime_cfg.get("stats_interval_sec", 1)) * 1000,
                agent_id=agent_id,
            )

        return await self._start_local_monitoring(
            interface=interface,
            threat_threshold=eff_threshold,
            output_pcap=output_pcap,
            block_ips=eff_ips,
            block_apps=eff_apps,
            block_domains=eff_domains,
        )

    async def _start_remote_monitoring(
        self,
        interface: str,
        threat_threshold: int,
        block_ips: List[str],
        block_apps: List[str],
        block_domains: List[str],
        worker_threads: int,
        stats_interval_ms: int,
        agent_id: Optional[str] = None,
    ) -> bool:
        agent = self.agent_manager.select_agent(agent_id)
        if not agent:
            self.last_http_status = 503
            self.events.last_error = (
                f"Capture agent '{agent_id}' is not connected."
                if agent_id
                else "No remote capture agent connected. Start the capture agent on a Linux host first."
            )
            return False

        # Reject duplicate start requests while a capture is already active
        if (
            self.events.capture_state in ("STARTING", "RUNNING", "PAUSED")
            or agent.engine_state in ("STARTING", "RUNNING", "PAUSED")
        ):
            self.last_http_status = 409
            self.events.last_error = "Live capture is already active. Stop the current session first."
            return False

        # Validate that the requested interface belongs to the agent's reported interfaces
        known_ifaces = {iface.get("name") for iface in agent.interfaces}
        if known_ifaces and interface not in known_ifaces:
            self.last_http_status = 400
            self.events.last_error = (
                f"Unknown network interface '{interface}' on agent '{agent.agent_id}'. "
                f"Available: {', '.join(sorted(known_ifaces))}"
            )
            return False
        if not known_ifaces:
            self.last_http_status = 400
            self.events.last_error = f"Agent '{agent.agent_id}' has not reported any network interfaces yet."
            return False

        # Create DB session in STARTING state before dispatching command
        session_id = self.events.create_session(
            mode="LIVE",
            target=interface,
            agent_id=agent.agent_id,
            initial_status="STARTING",
        )
        if not session_id:
            self.last_http_status = 500
            self.events.last_error = "Failed to initialize monitoring session in database."
            return False

        try:
            cmd = StartCaptureCommand(
                command_id=f"start-{session_id}",
                agent_id=agent.agent_id,
                session_id=session_id,
                interface=interface,
                threat_threshold=threat_threshold,
                stats_interval_ms=stats_interval_ms,
                worker_threads=worker_threads,
                block_ips=block_ips,
                block_apps=block_apps,
                block_domains=block_domains,
            )
        except Exception as e:
            self.last_http_status = 400
            await self.events.finalize_session(session_id=session_id, final_status="FAILED", error=str(e))
            await self.broadcast_status()
            return False

        agent.current_session_id = session_id
        agent.current_interface = interface
        agent.engine_state = "STARTING"
        await self.broadcast_status()

        try:
            ack = await self.agent_manager.send_command(agent.agent_id, cmd.model_dump())
            if not ack.accepted:
                self.last_http_status = 400
                err_msg = ack.message or "Capture agent rejected start_capture command"
                agent.current_session_id = None
                agent.current_interface = None
                agent.engine_state = ack.engine_state if ack.engine_state in ("IDLE", "FAILED") else "FAILED"
                await self.events.finalize_session(
                    session_id=session_id,
                    final_status="FAILED",
                    error=err_msg,
                    status_snapshot=self.get_status(),
                )
                return False

            # Only transition to active RUNNING once agent confirms engine_state == RUNNING
            new_state = ack.engine_state if ack.engine_state in ("RUNNING", "STARTING") else "RUNNING"
            agent.engine_state = new_state
            self.events.update_session_state(
                session_id,
                new_state,
                mode="LIVE" if new_state == "RUNNING" else "IDLE",
                is_paused=False,
                error=None,
            )
            await self.broadcast_status()
            logger.info(
                f"Remote capture started on agent '{agent.agent_id}' interface={interface} session={session_id}"
            )
            return True

        except asyncio.TimeoutError:
            self.last_http_status = 504
            err_msg = f"Timed out waiting for agent '{agent.agent_id}' to acknowledge start_capture"
            agent.current_session_id = None
            agent.current_interface = None
            agent.engine_state = "FAILED"
            await self.events.finalize_session(
                session_id=session_id,
                final_status="FAILED",
                error=err_msg,
                status_snapshot=self.get_status(),
            )
            return False
        except Exception as e:
            self.last_http_status = 502
            err_msg = f"Failed to send start command to agent '{agent.agent_id}': {e}"
            agent.current_session_id = None
            agent.current_interface = None
            agent.engine_state = "FAILED"
            await self.events.finalize_session(
                session_id=session_id,
                final_status="FAILED",
                error=err_msg,
                status_snapshot=self.get_status(),
            )
            return False

    async def _start_local_monitoring(
        self,
        interface: str,
        threat_threshold: int = 70,
        output_pcap: Optional[str] = None,
        block_ips: Optional[List[str]] = None,
        block_apps: Optional[List[str]] = None,
        block_domains: Optional[List[str]] = None,
    ) -> bool:
        if self.process is not None and self.process.returncode is None:
            self.last_http_status = 409
            self.events.last_error = "Local live monitoring is already running."
            return False

        binary = settings.ENGINE_PATH
        if not os.path.exists(binary):
            self.last_http_status = 500
            self.events.last_error = f"Engine binary not found at {binary}. Build it first."
            logger.error(self.events.last_error)
            return False

        cmd = [binary, "--live", interface, "--json", "--threat-threshold", str(threat_threshold)]
        if output_pcap:
            cmd.extend(["--output-pcap", output_pcap])
        for ip in (block_ips or []):
            cmd.extend(["--block-ip", ip])
        for app in (block_apps or []):
            cmd.extend(["--block-app", app])
        for dom in (block_domains or []):
            cmd.extend(["--block-domain", dom])

        session_id = self.events.create_session(mode="LIVE", target=interface, initial_status="RUNNING")
        if not session_id:
            self.last_http_status = 500
            self.events.last_error = "Failed to record session in DB"
            return False

        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self.events.update_session_state(session_id, "RUNNING", mode="LIVE", is_paused=False)
            self._reader_task = asyncio.create_task(self._process_local_live_stream())
            await self.broadcast_status()
            logger.info(f"Started local live monitoring on {interface} (PID {self.process.pid})")
            return True
        except Exception as e:
            self.last_http_status = 500
            err = f"Failed to spawn engine: {e}"
            logger.error(err)
            await self.events.finalize_session(session_id=session_id, final_status="FAILED", error=err)
            await self.broadcast_status()
            return False

    async def _process_local_live_stream(self) -> None:
        if not self.process or not self.process.stdout:
            return

        while self.process and self.process.returncode is None:
            line = await self.process.stdout.readline()
            if not line:
                break

            text = line.decode(errors="replace").strip()
            if not text.startswith("{") or not text.endswith("}"):
                continue

            try:
                event = json.loads(text)
                ev_type = event.get("type")
                if ev_type in ("stats", "packet_loss", "flows", "alert", "error"):
                    await self.events.process_event(ev_type, event, session_id=self.events.session_id)
            except Exception as e:
                logger.warning(f"Error parsing engine JSON line: {e}")

        rc = await self.process.wait() if self.process else 0
        final_status = "FAILED" if (rc and rc != 0 and self.events.capture_state != "STOPPING") else "STOPPED"
        self.process = None
        await self.events.finalize_session(
            session_id=self.events.session_id,
            final_status=final_status,
            status_snapshot=self.get_status(),
        )
        await self.broadcast_status()

    def _get_owning_remote_agent(self):
        if self.events.session_id is None:
            return None
        owner_id = self.agent_manager.get_session_owner(self.events.session_id)
        if not owner_id:
            return None
        agent = self.agent_manager.agents.get(owner_id)
        if not agent or not agent.is_online():
            return None
        return agent

    async def pause_monitoring(self) -> bool:
        if self.is_remote_mode():
            agent = self._get_owning_remote_agent()
            if not agent or self.events.capture_state != "RUNNING" or self.events.session_id is None:
                self.last_http_status = 400
                self.events.last_error = "Cannot pause: no active running remote capture session"
                return False
            cmd = PauseCaptureCommand(
                command_id=f"pause-{self.events.session_id}",
                agent_id=agent.agent_id,
                session_id=self.events.session_id,
            )
            try:
                ack = await self.agent_manager.send_command(agent.agent_id, cmd.model_dump())
                if ack.accepted:
                    agent.engine_state = "PAUSED"
                    self.events.update_session_state(
                        self.events.session_id, "PAUSED", mode="LIVE", is_paused=True
                    )
                    await self.broadcast_status()
                    return True
                self.events.last_error = ack.message or "Agent rejected pause command"
                return False
            except Exception as e:
                self.last_http_status = 502
                self.events.last_error = f"Pause command failed: {e}"
                return False

        if self.process and self.process.pid and not self.events.is_paused:
            try:
                os.kill(self.process.pid, signal.SIGSTOP)
                self.events.update_session_state(self.events.session_id, "PAUSED", mode="LIVE", is_paused=True)
                await self.broadcast_status()
                return True
            except Exception as e:
                logger.error(f"Failed to pause engine: {e}")
        return False

    async def resume_monitoring(self) -> bool:
        if self.is_remote_mode():
            agent = self._get_owning_remote_agent()
            if not agent or self.events.capture_state != "PAUSED" or self.events.session_id is None:
                self.last_http_status = 400
                self.events.last_error = "Cannot resume: no paused remote capture session"
                return False
            cmd = ResumeCaptureCommand(
                command_id=f"resume-{self.events.session_id}",
                agent_id=agent.agent_id,
                session_id=self.events.session_id,
            )
            try:
                ack = await self.agent_manager.send_command(agent.agent_id, cmd.model_dump())
                if ack.accepted:
                    agent.engine_state = "RUNNING"
                    self.events.update_session_state(
                        self.events.session_id, "RUNNING", mode="LIVE", is_paused=False
                    )
                    await self.broadcast_status()
                    return True
                self.events.last_error = ack.message or "Agent rejected resume command"
                return False
            except Exception as e:
                self.last_http_status = 502
                self.events.last_error = f"Resume command failed: {e}"
                return False

        if self.process and self.process.pid and self.events.is_paused:
            try:
                os.kill(self.process.pid, signal.SIGCONT)
                self.events.update_session_state(self.events.session_id, "RUNNING", mode="LIVE", is_paused=False)
                await self.broadcast_status()
                return True
            except Exception as e:
                logger.error(f"Failed to resume engine: {e}")
        return False

    async def stop_monitoring(self) -> bool:
        if self.is_remote_mode():
            sid = self.events.session_id
            owner_id = self.agent_manager.get_session_owner(sid) if sid is not None else None
            agent = self.agent_manager.agents.get(owner_id) if owner_id else None

            # Fallback: if session_id was lost (e.g. backend restart) or desynced,
            # still stop any connected agent whose engine_state is active.
            if agent is None:
                for candidate in self.agent_manager.agents.values():
                    if candidate.is_online() and candidate.engine_state in ("STARTING", "RUNNING", "PAUSED"):
                        agent = candidate
                        break

            if agent and agent.is_online():
                stop_sid = sid if agent.current_session_id == sid else agent.current_session_id
                cmd = StopCaptureCommand(
                    command_id=f"stop-{stop_sid or 'orphan'}",
                    agent_id=agent.agent_id,
                    session_id=stop_sid,
                )
                try:
                    await self.agent_manager.send_command(agent.agent_id, cmd.model_dump())
                except Exception as e:
                    logger.warning(f"Error stopping remote capture on '{agent.agent_id}': {e}")

            if agent:
                if agent.disconnect_grace_task and not agent.disconnect_grace_task.done():
                    agent.disconnect_grace_task.cancel()
                    agent.disconnect_grace_task = None
                agent.current_session_id = None
                agent.current_interface = None
                agent.engine_state = "IDLE"

            if sid is not None and self.events.capture_state in (
                "STARTING",
                "RUNNING",
                "PAUSED",
                "AGENT_DISCONNECTED",
                "STOPPING",
            ):
                await self.events.finalize_session(
                    session_id=sid,
                    final_status="STOPPED",
                )
            else:
                self.events.active_mode = "IDLE"
                self.events.capture_state = "STOPPED" if sid else "IDLE"
                self.events.is_paused = False

            await self.broadcast_status()
            return True

        # Local mode stop
        self.events.capture_state = "STOPPING"
        if self.process:
            try:
                if self.events.is_paused:
                    os.kill(self.process.pid, signal.SIGCONT)
                self.process.send_signal(signal.SIGINT)
                try:
                    await asyncio.wait_for(self.process.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    self.process.terminate()
            except Exception as e:
                logger.warning(f"Error terminating process: {e}")
            self.process = None

        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()

        await self.events.finalize_session(session_id=self.events.session_id, final_status="STOPPED")
        await self.broadcast_status()
        logger.info("Local monitoring stopped cleanly.")
        return True

    def get_status(self) -> Dict[str, Any]:
        uptime = 0.0
        if self.events.started_at and self.events.active_mode != "IDLE":
            uptime = round(
                (datetime.now(timezone.utc).replace(tzinfo=None) - self.events.started_at).total_seconds(), 1
            )

        if self.is_remote_mode():
            agent = self.agent_manager.select_agent(self.events.active_agent_id)
            if agent is None:
                agent = self.agent_manager.select_agent()
            agent_connected = self.agent_manager.has_connected_agent()
            connected_agents = self.agent_manager.get_connected_agents()

            capture_state = self.events.capture_state
            if not agent_connected and capture_state == "IDLE":
                capture_state = "AGENT_DISCONNECTED"

            active = (
                capture_state in ("RUNNING", "PAUSED")
                and agent_connected
                and agent is not None
                and agent.engine_state in ("RUNNING", "PAUSED")
            )

            return {
                "active": active,
                "mode": "LIVE" if active else "IDLE",
                "capture_mode": "remote",
                "capture_state": capture_state,
                "target": self.events.active_target,
                "session_id": self.events.session_id,
                "is_paused": self.events.is_paused,
                "agent_connected": agent_connected,
                "agent_id": agent.agent_id if agent else self.events.active_agent_id,
                "agent_status": agent.to_public_dict() if agent else None,
                "connected_agents": connected_agents,
                "uptime_seconds": uptime,
                "packet_count": self.events.latest_stats.get("total_packets", 0),
                "active_flows": len(self.events.active_flows),
                "threats_detected": len(self.events.alerts),
                "error": self.events.last_error,
            }

        # Local mode status
        is_proc_alive = self.process is not None and self.process.returncode is None
        return {
            "active": is_proc_alive,
            "mode": self.events.active_mode if is_proc_alive else "IDLE",
            "capture_mode": "local",
            "capture_state": self.events.capture_state,
            "target": self.events.active_target,
            "session_id": self.events.session_id,
            "is_paused": self.events.is_paused,
            "agent_connected": True,
            "agent_id": "local-engine",
            "agent_status": {
                "agent_id": "local-engine",
                "hostname": "localhost",
                "agent_state": "CONNECTED",
                "engine_state": self.events.capture_state,
                "online": True,
            },
            "connected_agents": [],
            "uptime_seconds": uptime,
            "packet_count": self.events.latest_stats.get("total_packets", 0),
            "active_flows": len(self.events.active_flows),
            "threats_detected": len(self.events.alerts),
            "error": self.events.last_error,
        }

    @staticmethod
    def _convert_pcapng_to_pcap_if_needed(file_path: str) -> tuple[str, Optional[str]]:
        """If file_path is PCAPNG (0x0a0d0d0a), convert Ethernet packet blocks to a temp PCAP file."""
        import struct
        import tempfile

        with open(file_path, "rb") as f:
            magic = f.read(4)
            if magic != b"\x0a\x0d\x0d\x0a":
                return file_path, None
            f.seek(0)
            data = f.read()

        packets: List[tuple[int, int, bytes, int]] = []
        offset = 0
        endian = "<"
        ts_resol_sec = 1e-6

        while offset + 12 <= len(data):
            block_type = struct.unpack_from(endian + "I", data, offset)[0]
            if block_type == 0x0A0D0D0A and offset + 12 <= len(data):
                bom = struct.unpack_from("<I", data, offset + 8)[0]
                endian = "<" if bom == 0x1A2B3C4D else ">"
            block_len = struct.unpack_from(endian + "I", data, offset + 4)[0]
            if block_len < 12 or offset + block_len > len(data):
                break

            if block_type == 0x00000006 and block_len >= 32:  # Enhanced Packet Block
                _, ts_high, ts_low, cap_len, orig_len = struct.unpack_from(
                    endian + "IIIII", data, offset + 8
                )
                pkt_start = offset + 28
                pkt_end = pkt_start + cap_len
                if pkt_end <= offset + block_len - 4:
                    ts_val = (ts_high << 32) | ts_low
                    ts_float = ts_val * ts_resol_sec
                    ts_sec = int(ts_float)
                    ts_usec = int((ts_float - ts_sec) * 1_000_000)
                    packets.append((ts_sec, ts_usec, data[pkt_start:pkt_end], orig_len))
            elif block_type == 0x00000003 and block_len >= 16:  # Simple Packet Block
                orig_len = struct.unpack_from(endian + "I", data, offset + 8)[0]
                pkt_start = offset + 12
                cap_len = min(orig_len, block_len - 16)
                packets.append((1700000000, 0, data[pkt_start : pkt_start + cap_len], orig_len))

            offset += block_len

        tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        try:
            tmp.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts_sec, ts_usec, pkt_bytes, orig_len in packets:
                tmp.write(struct.pack("<IIII", ts_sec, ts_usec, len(pkt_bytes), orig_len))
                tmp.write(pkt_bytes)
        finally:
            tmp.close()

        return tmp.name, tmp.name

    # PCAP Analyzer Background Task (runs locally, requires no raw sockets)
    async def analyze_pcap_job(self, job_id: str, file_path: str):
        binary = settings.ENGINE_PATH
        db = SessionLocal()
        job = db.query(PcapAnalysisJob).filter(PcapAnalysisJob.id == job_id).first()
        if not job:
            db.close()
            return

        job.status = "PROCESSING"
        job.progress = 10.0
        db.commit()
        db.close()

        engine_input_path = file_path
        temp_pcap_path: Optional[str] = None
        stats_data = {}
        loss_data = {}
        flows_data = []
        alerts_data = []
        app_dist = {}
        engine_error: Optional[str] = None

        try:
            engine_input_path, temp_pcap_path = self._convert_pcapng_to_pcap_if_needed(file_path)
            cmd = [binary, "--pcap", engine_input_path, "--json"]

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode().strip()
                if not text.startswith("{") or not text.endswith("}"):
                    continue

                try:
                    event = json.loads(text)
                    ev_type = event.get("type")

                    if ev_type == "pcap_progress":
                        progress = min(90.0, 10.0 + event.get("processed_packets", 0) * 0.1)
                        db = SessionLocal()
                        j = db.query(PcapAnalysisJob).filter(PcapAnalysisJob.id == job_id).first()
                        if j:
                            j.progress = progress
                            db.commit()
                        db.close()
                    elif ev_type == "stats":
                        stats_data = event
                    elif ev_type == "packet_loss":
                        loss_data = event
                    elif ev_type == "flows":
                        flows_data = event.get("flows", [])
                        for f in flows_data:
                            app = f.get("application", "Unknown")
                            app_dist[app] = app_dist.get(app, 0) + 1
                    elif ev_type == "alert":
                        alerts_data.append(event.get("threat", {}))
                    elif ev_type == "error":
                        engine_error = event.get("message") or "PCAP engine analysis error"
                except Exception as parse_e:
                    logger.warning(f"PCAP JSON parse error: {parse_e}")

            rc = await proc.wait()
            if engine_error or rc != 0:
                stderr_out = ""
                if proc.stderr:
                    stderr_out = (await proc.stderr.read()).decode(errors="replace").strip()
                raise RuntimeError(engine_error or stderr_out or f"Engine exited with code {rc}")

            # Generate Reports
            json_path, csv_path = report_service.generate_pcap_report(
                job_id, os.path.basename(file_path), stats_data, loss_data, flows_data, alerts_data, app_dist
            )

            # Update DB
            db = SessionLocal()
            j = db.query(PcapAnalysisJob).filter(PcapAnalysisJob.id == job_id).first()
            if j:
                j.status = "COMPLETED"
                j.progress = 100.0
                j.completed_at = datetime.utcnow()
                j.total_packets = stats_data.get("forwarded_packets", len(flows_data))
                j.total_bytes = stats_data.get("total_bytes", 0)
                j.active_flows = len(flows_data)
                j.threats_detected = len(alerts_data)
                j.report_json_path = json_path
                j.report_csv_path = csv_path
                db.commit()
            db.close()

            logger.info(f"PCAP analysis for job {job_id} completed successfully.")
        except Exception as e:
            logger.error(f"PCAP analysis failed for job {job_id}: {e}")
            db = SessionLocal()
            j = db.query(PcapAnalysisJob).filter(PcapAnalysisJob.id == job_id).first()
            if j:
                j.status = "FAILED"
                j.error_message = str(e)
                db.commit()
            db.close()
        finally:
            if temp_pcap_path and os.path.exists(temp_pcap_path):
                try:
                    os.remove(temp_pcap_path)
                except OSError:
                    pass


engine_manager = EngineManager()
