import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.app.database.session import SessionLocal
from backend.app.models.alert import SecurityAlert
from backend.app.models.packet_loss import PacketLossRecord
from backend.app.models.session import MonitoringSession
from backend.app.websocket.connection_manager import manager as ws_manager

logger = logging.getLogger("PacketIQ.EventProcessor")


def _default_stats() -> Dict[str, Any]:
    return {
        "total_packets": 0,
        "total_bytes": 0,
        "tcp_packets": 0,
        "udp_packets": 0,
        "forwarded_packets": 0,
        "dropped_packets": 0,
        "active_flows": 0,
        "pps": 0.0,
        "bps": 0.0,
    }


def _default_loss() -> Dict[str, Any]:
    return {
        "capture_source": "LIVE",
        "total_packets": 0,
        "capture_drops": None,
        "capture_drop_rate": None,
        "tcp_segments": 0,
        "tcp_retransmissions": 0,
        "tcp_retransmission_rate": 0.0,
        "tcp_sequence_gaps": 0,
        "tcp_out_of_order": 0,
        "severity": "NORMAL",
        "top_flows": [],
    }


class MonitoringEventProcessor:
    """
    Reusable live-monitoring state, persistence, and dashboard broadcast pipeline.
    Shared identically by local engine subprocess streams and remote capture agent streams.
    """

    def __init__(self):
        self.active_mode: str = "IDLE"  # IDLE, LIVE, PCAP
        self.capture_state: str = "IDLE"  # AGENT_DISCONNECTED, IDLE, STARTING, RUNNING, PAUSED, STOPPING, STOPPED, FAILED
        self.active_target: Optional[str] = None
        self.active_agent_id: Optional[str] = None
        self.session_id: Optional[int] = None
        self.started_at: Optional[datetime] = None
        self.is_paused: bool = False

        self.latest_stats: Dict[str, Any] = _default_stats()
        self.latest_loss: Dict[str, Any] = _default_loss()
        self.active_flows: List[Dict[str, Any]] = []
        self.alerts: List[Dict[str, Any]] = []
        self.last_error: Optional[str] = None

        self._db_save_counter: int = 0

    def reset_live_caches(self) -> None:
        self.latest_stats = _default_stats()
        self.latest_loss = _default_loss()
        self.active_flows = []
        self.alerts = []
        self.last_error = None
        self._db_save_counter = 0

    def create_session(
        self,
        mode: str,
        target: str,
        agent_id: Optional[str] = None,
        initial_status: str = "STARTING",
    ) -> Optional[int]:
        self.reset_live_caches()
        db = SessionLocal()
        try:
            db_session = MonitoringSession(
                mode=mode,
                target=target,
                agent_id=agent_id,
                status=initial_status,
                started_at=datetime.now(timezone.utc).replace(tzinfo=None),
            )
            db.add(db_session)
            db.commit()
            db.refresh(db_session)
            self.session_id = db_session.id
            self.active_mode = "LIVE" if initial_status == "RUNNING" else "IDLE"
            self.capture_state = initial_status
            self.active_target = target
            self.active_agent_id = agent_id
            self.started_at = datetime.now(timezone.utc).replace(tzinfo=None)
            self.is_paused = False
            return db_session.id
        except Exception as e:
            logger.error(f"Failed to record session in DB: {e}")
            return None
        finally:
            db.close()

    def update_session_state(
        self,
        session_id: Optional[int],
        status: str,
        *,
        mode: Optional[str] = None,
        is_paused: Optional[bool] = None,
        error: Optional[str] = None,
        finalize: bool = False,
    ) -> None:
        target_sid = session_id if session_id is not None else self.session_id
        if target_sid and target_sid == self.session_id:
            self.capture_state = status
            if mode is not None:
                self.active_mode = mode
            if is_paused is not None:
                self.is_paused = is_paused
            if error is not None:
                self.last_error = error
            if status == "RUNNING" and self.started_at is None:
                self.started_at = datetime.now(timezone.utc).replace(tzinfo=None)

        if target_sid:
            db = SessionLocal()
            try:
                sess = db.query(MonitoringSession).filter(MonitoringSession.id == target_sid).first()
                if sess:
                    sess.status = status
                    if finalize:
                        sess.ended_at = datetime.now(timezone.utc).replace(tzinfo=None)
                    db.commit()
            except Exception as e:
                logger.error(f"Error updating DB session {target_sid} state: {e}")
            finally:
                db.close()

    async def process_event(
        self,
        event_type: str,
        payload: Dict[str, Any],
        session_id: Optional[int] = None,
    ) -> None:
        """
        Process a normalized monitoring event (stats, packet_loss, flows, alert, error),
        update caches, broadcast to dashboard WebSocket clients, and persist to DB.
        """
        if session_id is not None and self.session_id is not None and session_id != self.session_id:
            logger.warning(
                f"Ignoring {event_type} event for stale/mismatched session_id={session_id} "
                f"(active={self.session_id})"
            )
            return

        if event_type == "stats":
            clean = {k: v for k, v in payload.items() if k != "type"}
            self.latest_stats.update(clean)
            await ws_manager.broadcast({"type": "stats", "data": self.latest_stats})

        elif event_type == "packet_loss":
            clean = {k: v for k, v in payload.items() if k != "type"}
            self.latest_loss.update(clean)
            await ws_manager.broadcast({"type": "packet_loss", "data": self.latest_loss})

        elif event_type == "flows":
            flows = payload.get("flows", [])
            self.active_flows = flows
            await ws_manager.broadcast({"type": "flows", "data": self.active_flows[:50]})

        elif event_type == "alert":
            alert_item = payload.get("threat", payload)
            self.alerts.append(alert_item)
            if len(self.alerts) > 500:
                self.alerts = self.alerts[-500:]
            await ws_manager.broadcast({"type": "alert", "data": alert_item})
            await self.save_alert_to_db(alert_item, session_id=session_id or self.session_id)

        elif event_type == "error":
            self.last_error = payload.get("message") or "Capture engine error"
            logger.error(f"Capture engine emitted error: {self.last_error}")
            await ws_manager.broadcast({"type": "error", "message": self.last_error})

        self._db_save_counter += 1
        if self._db_save_counter >= 10:
            self._db_save_counter = 0
            await self.save_live_state_to_db(session_id=session_id or self.session_id)

    async def save_alert_to_db(
        self,
        alert_data: Dict[str, Any],
        session_id: Optional[int] = None,
    ) -> None:
        db = SessionLocal()
        try:
            alert = SecurityAlert(
                session_id=session_id if session_id is not None else self.session_id,
                threat_category=alert_data.get("attack_type", "ANOMALY"),
                src_ip=alert_data.get("src_ip", "0.0.0.0"),
                src_port=int(alert_data.get("src_port", 0)),
                dst_ip=alert_data.get("dst_ip", "0.0.0.0"),
                dst_port=int(alert_data.get("dst_port", 0)),
                protocol=str(alert_data.get("protocol", "TCP")),
                threat_score=int(alert_data.get("threat_score", 0)),
                severity=alert_data.get("threat_level", "NORMAL"),
                decision=alert_data.get("decision", "ALLOW"),
                rationale=alert_data.get("rationale", ""),
                xai_drivers=json.dumps(alert_data.get("xai_drivers", [])),
            )
            db.add(alert)
            db.commit()
        except Exception as e:
            logger.error(f"Failed to persist alert to DB: {e}")
        finally:
            db.close()

    async def save_live_state_to_db(self, session_id: Optional[int] = None) -> None:
        target_sid = session_id if session_id is not None else self.session_id
        if not target_sid:
            return
        db = SessionLocal()
        try:
            sess = db.query(MonitoringSession).filter(MonitoringSession.id == target_sid).first()
            if sess:
                sess.total_packets = self.latest_stats.get("total_packets", 0)
                sess.total_bytes = self.latest_stats.get("total_bytes", 0)
                sess.tcp_packets = self.latest_stats.get("tcp_packets", 0)
                sess.udp_packets = self.latest_stats.get("udp_packets", 0)
                sess.forwarded_packets = self.latest_stats.get("forwarded_packets", 0)
                sess.dropped_packets = self.latest_stats.get("dropped_packets", 0)
                sess.active_flows_count = len(self.active_flows)

                sess.capture_drops = self.latest_loss.get("capture_drops")
                sess.capture_drop_rate = self.latest_loss.get("capture_drop_rate")
                sess.tcp_segments = self.latest_loss.get("tcp_segments", 0)
                sess.tcp_retransmissions = self.latest_loss.get("tcp_retransmissions", 0)
                sess.retransmission_rate = self.latest_loss.get("tcp_retransmission_rate", 0.0)
                sess.sequence_gaps = self.latest_loss.get("tcp_sequence_gaps", 0)
                sess.out_of_order = self.latest_loss.get("tcp_out_of_order", 0)
                sess.loss_severity = self.latest_loss.get("severity", "NORMAL")

            plr = PacketLossRecord(
                session_id=target_sid,
                capture_source=self.latest_loss.get("capture_source", "LIVE"),
                total_packets=self.latest_stats.get("total_packets", 0),
                capture_drops=self.latest_loss.get("capture_drops"),
                capture_drop_rate=self.latest_loss.get("capture_drop_rate"),
                tcp_segments=self.latest_loss.get("tcp_segments", 0),
                tcp_retransmissions=self.latest_loss.get("tcp_retransmissions", 0),
                retransmission_rate=self.latest_loss.get("tcp_retransmission_rate", 0.0),
                sequence_gaps=self.latest_loss.get("tcp_sequence_gaps", 0),
                out_of_order=self.latest_loss.get("tcp_out_of_order", 0),
                severity=self.latest_loss.get("severity", "NORMAL"),
            )
            db.add(plr)
            db.commit()
        except Exception as e:
            logger.error(f"Error updating DB session state: {e}")
        finally:
            db.close()

    async def finalize_session(
        self,
        session_id: Optional[int] = None,
        final_status: str = "STOPPED",
        error: Optional[str] = None,
        status_snapshot: Optional[Dict[str, Any]] = None,
    ) -> None:
        target_sid = session_id if session_id is not None else self.session_id
        if target_sid:
            await self.save_live_state_to_db(session_id=target_sid)
            self.update_session_state(
                target_sid,
                final_status,
                mode="IDLE",
                is_paused=False,
                error=error,
                finalize=True,
            )
        else:
            self.active_mode = "IDLE"
            self.capture_state = final_status
            self.is_paused = False
            if error is not None:
                self.last_error = error

        if status_snapshot is not None:
            await ws_manager.broadcast({"type": "status", "data": status_snapshot})
