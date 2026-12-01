import asyncio
import json
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from backend.app.core.config import settings
from backend.app.database.session import engine, Base, ensure_schema_migrations
from backend.app.database import base as db_base
from backend.app.schemas.agent_protocol import AuthenticateMessage, ErrorMessage
from backend.app.websocket.connection_manager import manager as ws_manager
from backend.app.services.engine_manager import engine_manager

# Routers
from backend.app.api import (
    monitoring,
    pcap,
    stats,
    flows,
    threats,
    packet_loss,
    reports,
    settings as settings_api,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("PacketIQ.Main")

# Initialize database schema
try:
    Base.metadata.create_all(bind=engine)
    ensure_schema_migrations()
    logger.info("Database schema initialized successfully.")
except Exception as e:
    logger.error(f"Error initializing database schema: {e}")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    engine_manager.agent_manager.start_watchdog()
    if not settings.get_valid_agent_tokens() and engine_manager.is_remote_mode():
        logger.warning(
            "CAPTURE_AGENT_TOKEN is not configured! Remote capture agents will be rejected on /ws/agent."
        )
    try:
        yield
    finally:
        logger.info("Application shutting down. Releasing engine and agent resources...")
        await engine_manager.agent_manager.stop_watchdog()
        await engine_manager.stop_monitoring()


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="PacketIQ – AI-Powered Real-Time Deep Packet Inspection and Network Threat Detection System API",
    lifespan=lifespan,
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API Routers
app.include_router(monitoring.router, prefix=settings.API_V1_STR)
app.include_router(pcap.router, prefix=settings.API_V1_STR)
app.include_router(stats.router, prefix=settings.API_V1_STR)
app.include_router(flows.router, prefix=settings.API_V1_STR)
app.include_router(threats.router, prefix=settings.API_V1_STR)
app.include_router(packet_loss.router, prefix=settings.API_V1_STR)
app.include_router(reports.router, prefix=settings.API_V1_STR)
app.include_router(settings_api.router, prefix=settings.API_V1_STR)


@app.get("/")
async def root():
    return {
        "name": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "status": "operational",
        "engine_status": engine_manager.get_status(),
    }


@app.websocket("/ws/monitoring")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    # Immediately send initial status upon connection
    await websocket.send_json({
        "type": "init",
        "status": engine_manager.get_status(),
        "stats": engine_manager.latest_stats,
        "packet_loss": engine_manager.latest_loss,
    })
    try:
        while True:
            # Keep connection alive & handle incoming ping/commands
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as e:
        logger.warning(f"WebSocket client error: {e}")
        ws_manager.disconnect(websocket)


@app.websocket("/ws/agent")
async def agent_websocket_endpoint(websocket: WebSocket):
    """
    Authenticated WebSocket endpoint for Remote Capture Agents.
    Separate from /ws/monitoring (which serves dashboard UI clients).
    """
    await websocket.accept()
    agent_id: str | None = None

    try:
        # Expect an authenticate message within 10 seconds
        raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=10.0)
        try:
            auth_payload = json.loads(raw_auth)
            auth_msg = AuthenticateMessage(**auth_payload)
        except (json.JSONDecodeError, ValidationError) as e:
            err = ErrorMessage(
                code="INVALID_AUTH_PAYLOAD",
                message=f"Expected valid authenticate message: {e}",
                fatal=True,
            )
            await websocket.send_text(err.model_dump_json())
            await websocket.close(code=4002, reason="Invalid authentication payload")
            return

        if not engine_manager.agent_manager.verify_token(auth_msg.token):
            logger.warning(f"Rejected capture agent '{auth_msg.agent_id}': invalid token")
            err = ErrorMessage(
                agent_id=auth_msg.agent_id,
                code="AUTH_FAILED",
                message="Invalid or unconfigured agent authentication token",
                fatal=True,
            )
            await websocket.send_text(err.model_dump_json())
            await websocket.close(code=4001, reason="Authentication failed")
            return

        agent_id = auth_msg.agent_id
        await engine_manager.agent_manager.register_agent(websocket, auth_msg)

        while True:
            raw_msg = await websocket.receive_text()
            await engine_manager.agent_manager.handle_message(agent_id, raw_msg)

    except asyncio.TimeoutError:
        err = ErrorMessage(
            code="AUTH_TIMEOUT",
            message="Authentication handshake timed out",
            fatal=True,
        )
        try:
            await websocket.send_text(err.model_dump_json())
            await websocket.close(code=4003, reason="Authentication timeout")
        except Exception:
            pass
    except WebSocketDisconnect:
        if agent_id:
            await engine_manager.agent_manager.handle_disconnect(
                agent_id, websocket, reason="Agent WebSocket disconnected"
            )
    except Exception as e:
        logger.warning(f"Agent WebSocket error ({agent_id or 'unauthenticated'}): {e}")
        if agent_id:
            await engine_manager.agent_manager.handle_disconnect(
                agent_id, websocket, reason=f"Agent connection error: {e}"
            )
