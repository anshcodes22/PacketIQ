import hmac
from typing import Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Query
from backend.app.core.config import settings
from backend.app.schemas.schemas import (
    InterfacesResponse,
    MonitoringStatusResponse,
    StartMonitoringRequest,
)
from backend.app.services.engine_manager import engine_manager

router = APIRouter(tags=["monitoring"])


async def verify_monitoring_control(
    x_control_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """Server-side authorization check for dashboard monitoring control commands."""
    expected = settings.MONITORING_CONTROL_TOKEN.strip()
    if not expected:
        return

    candidate = x_control_token
    if not candidate and authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()

    if not candidate or not hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=403, detail="Unauthorized monitoring control request")


@router.get("/interfaces", response_model=InterfacesResponse)
async def get_interfaces(agent_id: Optional[str] = Query(default=None)):
    ifaces = await engine_manager.list_interfaces(agent_id=agent_id)
    if engine_manager.is_remote_mode():
        selected = engine_manager.agent_manager.select_agent(agent_id)
        return {
            "interfaces": ifaces,
            "mode": "remote",
            "agent_connected": engine_manager.agent_manager.has_connected_agent(),
            "agent_id": selected.agent_id if selected else None,
            "agents": engine_manager.agent_manager.get_connected_agents(),
        }
    return {
        "interfaces": ifaces,
        "mode": "local",
        "agent_connected": True,
        "agent_id": "local-engine",
        "agents": [],
    }


@router.get("/monitoring/status", response_model=MonitoringStatusResponse)
async def get_monitoring_status():
    return engine_manager.get_status()


@router.post("/monitoring/start", dependencies=[Depends(verify_monitoring_control)])
async def start_monitoring(request: StartMonitoringRequest):
    success = await engine_manager.start_live_monitoring(
        interface=request.interface,
        threat_threshold=request.threat_threshold or 70,
        output_pcap=request.output_pcap,
        block_ips=request.block_ips,
        block_apps=request.block_apps,
        block_domains=request.block_domains,
        agent_id=request.agent_id,
    )
    if not success:
        error_msg = engine_manager.last_error or "Failed to start monitoring"
        status_code = getattr(engine_manager, "last_http_status", 400) or 400
        raise HTTPException(status_code=status_code, detail=error_msg)
    return {"status": "started", "session": engine_manager.get_status()}


@router.post("/monitoring/pause", dependencies=[Depends(verify_monitoring_control)])
async def pause_monitoring():
    success = await engine_manager.pause_monitoring()
    if not success:
        detail = engine_manager.last_error or "Cannot pause monitoring (not active or already paused)"
        raise HTTPException(status_code=400, detail=detail)
    return {"status": "paused", "session": engine_manager.get_status()}


@router.post("/monitoring/resume", dependencies=[Depends(verify_monitoring_control)])
async def resume_monitoring():
    success = await engine_manager.resume_monitoring()
    if not success:
        detail = engine_manager.last_error or "Cannot resume monitoring"
        raise HTTPException(status_code=400, detail=detail)
    return {"status": "resumed", "session": engine_manager.get_status()}


@router.post("/monitoring/stop", dependencies=[Depends(verify_monitoring_control)])
async def stop_monitoring():
    await engine_manager.stop_monitoring()
    return {"status": "stopped", "session": engine_manager.get_status()}
