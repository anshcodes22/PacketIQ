from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from typing import Dict, Any, List
from backend.app.database.session import get_db
from backend.app.services.engine_manager import engine_manager
from backend.app.models.session import MonitoringSession

router = APIRouter(prefix="/stats", tags=["stats"])

@router.get("")
async def get_current_stats():
    stats = engine_manager.latest_stats.copy()
    stats["timestamp"] = datetime.utcnow()
    return stats

@router.get("/history")
async def get_stats_history(db: Session = Depends(get_db)):
    sessions = db.query(MonitoringSession).order_by(MonitoringSession.started_at.desc()).limit(10).all()
    return [
        {
            "session_id": s.id,
            "mode": s.mode,
            "target": s.target,
            "started_at": s.started_at,
            "ended_at": s.ended_at,
            "total_packets": s.total_packets,
            "total_bytes": s.total_bytes,
            "tcp_packets": s.tcp_packets,
            "udp_packets": s.udp_packets,
            "forwarded_packets": s.forwarded_packets,
            "dropped_packets": s.dropped_packets,
            "retransmission_rate": s.retransmission_rate
        } for s in sessions
    ]
