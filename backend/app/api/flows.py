from fastapi import APIRouter, Query, HTTPException
from typing import List, Optional, Dict, Any
from backend.app.services.engine_manager import engine_manager

router = APIRouter(prefix="/flows", tags=["flows"])

@router.get("")
async def get_flows(
    application: Optional[str] = None,
    protocol: Optional[str] = None,
    search: Optional[str] = None,
    min_threat: Optional[int] = None,
    limit: int = Query(default=100, le=500)
):
    flows = engine_manager.active_flows

    if application and application != "ALL":
        flows = [f for f in flows if f.get("application", "").lower() == application.lower()]

    if protocol and protocol != "ALL":
        flows = [f for f in flows if f.get("protocol_name", "").lower() == protocol.lower()]

    if min_threat is not None:
        flows = [f for f in flows if f.get("threat_score", 0) >= min_threat]

    if search:
        s_lower = search.lower()
        flows = [
            f for f in flows if (
                s_lower in f.get("src_ip", "").lower() or
                s_lower in f.get("dst_ip", "").lower() or
                s_lower in f.get("sni", "").lower() or
                s_lower in f.get("application", "").lower()
            )
        ]

    return {
        "total_active": len(engine_manager.active_flows),
        "filtered_count": len(flows),
        "flows": flows[:limit]
    }

@router.get("/{flow_id}")
async def get_flow_detail(flow_id: int):
    for f in engine_manager.active_flows:
        if f.get("flow_id") == flow_id:
            return f
    raise HTTPException(status_code=404, detail="Flow not found")
