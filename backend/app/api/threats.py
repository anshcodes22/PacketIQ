from fastapi import APIRouter, Query, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any
from backend.app.database.session import get_db
from backend.app.models.alert import SecurityAlert
from backend.app.services.engine_manager import engine_manager

router = APIRouter(tags=["threats"])

@router.get("/threats")
@router.get("/alerts")
async def get_threats(
    severity: Optional[str] = None,
    attack_type: Optional[str] = None,
    limit: int = Query(default=100, le=500),
    db: Session = Depends(get_db)
):
    # Retrieve live cached alerts
    alerts = list(reversed(engine_manager.alerts))

    if severity and severity != "ALL":
        alerts = [a for a in alerts if a.get("threat_level", "").upper() == severity.upper()]

    if attack_type and attack_type != "ALL":
        alerts = [a for a in alerts if a.get("attack_type", "").upper() == attack_type.upper()]

    # If live cache has no alerts, load previous alerts from database
    if not alerts:
        query = db.query(SecurityAlert).order_by(SecurityAlert.timestamp.desc())
        if severity and severity != "ALL":
            query = query.filter(SecurityAlert.severity == severity.upper())
        if attack_type and attack_type != "ALL":
            query = query.filter(SecurityAlert.threat_category == attack_type.upper())
        db_alerts = query.limit(limit).all()
        import json
        alerts = [
            {
                "id": a.id,
                "src_ip": a.src_ip,
                "src_port": a.src_port,
                "dst_ip": a.dst_ip,
                "dst_port": a.dst_port,
                "protocol": a.protocol,
                "threat_score": a.threat_score,
                "threat_level": a.severity,
                "attack_type": a.threat_category,
                "decision": a.decision,
                "rationale": a.rationale,
                "xai_drivers": json.loads(a.xai_drivers) if a.xai_drivers else [],
                "timestamp": a.timestamp.isoformat()
            } for a in db_alerts
        ]

    return {
        "count": len(alerts),
        "threats": alerts[:limit]
    }

@router.get("/threats/{threat_id}")
async def get_threat_detail(threat_id: int, db: Session = Depends(get_db)):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == threat_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Threat not found")
    import json
    return {
        "id": alert.id,
        "session_id": alert.session_id,
        "src_ip": alert.src_ip,
        "src_port": alert.src_port,
        "dst_ip": alert.dst_ip,
        "dst_port": alert.dst_port,
        "protocol": alert.protocol,
        "threat_score": alert.threat_score,
        "threat_level": alert.severity,
        "attack_type": alert.threat_category,
        "decision": alert.decision,
        "detection_method": alert.detection_method,
        "rationale": alert.rationale,
        "xai_drivers": json.loads(alert.xai_drivers) if alert.xai_drivers else [],
        "timestamp": alert.timestamp.isoformat()
    }
