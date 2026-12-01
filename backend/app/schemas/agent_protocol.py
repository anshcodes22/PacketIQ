from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


INTERFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,32}$")
APP_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")
AGENT_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,128}$")

VALID_AGENT_STATES = ("CONNECTED", "DISCONNECTED", "SHUTTING_DOWN")
VALID_ENGINE_STATES = ("IDLE", "STARTING", "RUNNING", "PAUSED", "STOPPING", "STOPPED", "FAILED")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_ip_list(ips: List[str]) -> List[str]:
    validated: List[str] = []
    for ip in ips:
        ipaddress.ip_address(ip.strip())
        validated.append(ip.strip())
    return validated


def validate_app_list(apps: List[str]) -> List[str]:
    validated: List[str] = []
    for app in apps:
        cleaned = app.strip()
        if not APP_NAME_RE.match(cleaned):
            raise ValueError(f"Invalid application name: {app}")
        validated.append(cleaned)
    return validated


def validate_domain_list(domains: List[str]) -> List[str]:
    validated: List[str] = []
    for dom in domains:
        cleaned = dom.strip()
        if not DOMAIN_RE.match(cleaned):
            raise ValueError(f"Invalid domain name: {dom}")
        validated.append(cleaned)
    return validated


class ProtocolInterface(BaseModel):
    name: str
    ip: Optional[str] = ""
    mac: Optional[str] = ""
    is_up: bool = False
    is_loopback: bool = False
    mtu: int = 1500

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        if not INTERFACE_NAME_RE.match(v):
            raise ValueError(f"Invalid interface name: {v}")
        return v


class AuthenticateMessage(BaseModel):
    type: Literal["authenticate"] = "authenticate"
    agent_id: str = Field(..., min_length=1, max_length=128)
    token: str = Field(..., min_length=1, max_length=512)
    hostname: Optional[str] = Field(default="unknown", max_length=255)
    agent_version: Optional[str] = Field(default="1.0.0", max_length=32)
    capabilities: List[str] = Field(default_factory=list)
    timestamp: str = Field(default_factory=utc_now_iso)

    @field_validator("agent_id")
    @classmethod
    def check_agent_id(cls, v: str) -> str:
        if not AGENT_ID_RE.match(v):
            raise ValueError("Invalid agent_id format")
        return v


class AuthenticatedMessage(BaseModel):
    type: Literal["authenticated"] = "authenticated"
    agent_id: str
    session_id: Optional[int] = None
    heartbeat_interval_sec: int = 10
    message: str = "Agent authenticated successfully"
    timestamp: str = Field(default_factory=utc_now_iso)


class HeartbeatMessage(BaseModel):
    type: Literal["heartbeat"] = "heartbeat"
    agent_id: str
    session_id: Optional[int] = None
    engine_state: Literal["IDLE", "STARTING", "RUNNING", "PAUSED", "STOPPING", "STOPPED", "FAILED"] = "IDLE"
    uptime_seconds: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)


class AgentStatusMessage(BaseModel):
    type: Literal["agent_status"] = "agent_status"
    agent_id: str
    session_id: Optional[int] = None
    agent_state: Literal["CONNECTED", "DISCONNECTED", "SHUTTING_DOWN"] = "CONNECTED"
    engine_state: Literal["IDLE", "STARTING", "RUNNING", "PAUSED", "STOPPING", "STOPPED", "FAILED"] = "IDLE"
    interface: Optional[str] = None
    engine_pid: Optional[int] = None
    uptime_seconds: float = 0.0
    error: Optional[str] = None
    timestamp: str = Field(default_factory=utc_now_iso)


class InterfacesMessage(BaseModel):
    type: Literal["interfaces"] = "interfaces"
    agent_id: str
    interfaces: List[ProtocolInterface] = Field(default_factory=list)
    timestamp: str = Field(default_factory=utc_now_iso)


class StartCaptureCommand(BaseModel):
    type: Literal["start_capture"] = "start_capture"
    command_id: str
    agent_id: str
    session_id: int
    interface: str
    threat_threshold: int = Field(default=70, ge=1, le=100)
    stats_interval_ms: int = Field(default=1000, ge=200, le=60000)
    worker_threads: int = Field(default=4, ge=1, le=32)
    block_ips: List[str] = Field(default_factory=list)
    block_apps: List[str] = Field(default_factory=list)
    block_domains: List[str] = Field(default_factory=list)
    timestamp: str = Field(default_factory=utc_now_iso)

    @field_validator("interface")
    @classmethod
    def check_interface(cls, v: str) -> str:
        if not INTERFACE_NAME_RE.match(v):
            raise ValueError(f"Invalid interface name: {v}")
        return v

    @field_validator("block_ips")
    @classmethod
    def check_ips(cls, v: List[str]) -> List[str]:
        return validate_ip_list(v)

    @field_validator("block_apps")
    @classmethod
    def check_apps(cls, v: List[str]) -> List[str]:
        return validate_app_list(v)

    @field_validator("block_domains")
    @classmethod
    def check_domains(cls, v: List[str]) -> List[str]:
        return validate_domain_list(v)


class PauseCaptureCommand(BaseModel):
    type: Literal["pause_capture"] = "pause_capture"
    command_id: str
    agent_id: str
    session_id: int
    timestamp: str = Field(default_factory=utc_now_iso)


class ResumeCaptureCommand(BaseModel):
    type: Literal["resume_capture"] = "resume_capture"
    command_id: str
    agent_id: str
    session_id: int
    timestamp: str = Field(default_factory=utc_now_iso)


class StopCaptureCommand(BaseModel):
    type: Literal["stop_capture"] = "stop_capture"
    command_id: str
    agent_id: str
    session_id: Optional[int] = None
    timestamp: str = Field(default_factory=utc_now_iso)


class CommandAckMessage(BaseModel):
    type: Literal["command_ack"] = "command_ack"
    command_id: str
    command: str
    agent_id: str
    session_id: Optional[int] = None
    accepted: bool
    engine_state: Literal["IDLE", "STARTING", "RUNNING", "PAUSED", "STOPPING", "STOPPED", "FAILED"] = "IDLE"
    message: str = ""
    timestamp: str = Field(default_factory=utc_now_iso)


class StatsEventMessage(BaseModel):
    type: Literal["stats"] = "stats"
    agent_id: str
    session_id: Optional[int] = None
    data: Dict[str, Any]
    timestamp: str = Field(default_factory=utc_now_iso)


class PacketLossEventMessage(BaseModel):
    type: Literal["packet_loss"] = "packet_loss"
    agent_id: str
    session_id: Optional[int] = None
    data: Dict[str, Any]
    timestamp: str = Field(default_factory=utc_now_iso)


class FlowsEventMessage(BaseModel):
    type: Literal["flows"] = "flows"
    agent_id: str
    session_id: Optional[int] = None
    flows: List[Dict[str, Any]] = Field(default_factory=list)
    timestamp: str = Field(default_factory=utc_now_iso)


class AlertEventMessage(BaseModel):
    type: Literal["alert"] = "alert"
    agent_id: str
    session_id: Optional[int] = None
    threat: Dict[str, Any]
    timestamp: str = Field(default_factory=utc_now_iso)


class ErrorMessage(BaseModel):
    type: Literal["error"] = "error"
    agent_id: Optional[str] = None
    session_id: Optional[int] = None
    code: str = "AGENT_ERROR"
    message: str
    fatal: bool = False
    timestamp: str = Field(default_factory=utc_now_iso)
