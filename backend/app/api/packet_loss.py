from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from typing import Dict, Any, List
from backend.app.database.session import get_db
from backend.app.services.engine_manager import engine_manager
from backend.app.models.packet_loss import PacketLossRecord

router = APIRouter(prefix="/packet-loss", tags=["packet-loss"])

@router.get("")
async def get_packet_loss():
    loss = engine_manager.latest_loss.copy()
    # Add explanatory annotations so users clearly see the measurement methods
    loss["measurement_notes"] = {
        "capture_drop_rate": "Packets dropped by OS capture buffer before delivery: (Dropped / Total Reported) * 100",
        "tcp_retransmission_rate": "Detected TCP retransmitted segments / Observed TCP segments: (Retransmitted / Total) * 100",
        "difference": "Capture Drops are host/buffer resource drops. Retransmissions reflect estimated upstream network-level loss."
    }
    return loss

@router.get("/history")
async def get_packet_loss_history(limit: int = Query(default=30, le=100), db: Session = Depends(get_db)):
    records = db.query(PacketLossRecord).order_by(PacketLossRecord.timestamp.desc()).limit(limit).all()
    return [
        {
            "timestamp": r.timestamp.isoformat(),
            "capture_source": r.capture_source,
            "total_packets": r.total_packets,
            "capture_drops": r.capture_drops,
            "capture_drop_rate": r.capture_drop_rate,
            "tcp_segments": r.tcp_segments,
            "tcp_retransmissions": r.tcp_retransmissions,
            "retransmission_rate": r.retransmission_rate,
            "severity": r.severity
        } for r in reversed(records)
    ]

@router.get("/flows")
async def get_packet_loss_flows():
    top_flows = engine_manager.latest_loss.get("top_flows", [])
    return {
        "count": len(top_flows),
        "flows": top_flows
    }
