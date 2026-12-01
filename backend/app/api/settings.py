import json
import os
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import List, Optional
from backend.app.core.config import settings
from backend.app.services.engine_manager import engine_manager

router = APIRouter(prefix="/settings", tags=["settings"])

CONFIG_FILE = os.path.join(settings.DATA_DIR, "engine_settings.json")

class SystemSettings(BaseModel):
    threat_threshold: int = Field(default=70, ge=1, le=100)
    worker_threads: int = Field(default=4, ge=1, le=32)
    stats_interval_sec: int = Field(default=1, ge=1, le=10)
    loss_warning_threshold_pct: float = Field(default=3.0, ge=0.1, le=50.0)
    loss_critical_threshold_pct: float = Field(default=8.0, ge=0.5, le=100.0)
    blocked_ips: List[str] = Field(default_factory=list)
    blocked_domains: List[str] = Field(default_factory=list)
    blocked_apps: List[str] = Field(default_factory=list)
    blocked_ports: List[int] = Field(default_factory=list)

def load_settings() -> SystemSettings:
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                data = json.load(f)
                return SystemSettings(**data)
        except Exception:
            pass
    return SystemSettings()

def save_settings(s: SystemSettings):
    os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(s.dict(), f, indent=2)

current_settings = load_settings()

@router.get("", response_model=SystemSettings)
async def get_settings():
    return current_settings

@router.post("", response_model=SystemSettings)
async def update_settings(new_settings: SystemSettings):
    global current_settings
    current_settings = new_settings
    save_settings(current_settings)
    return current_settings

@router.post("/rules/block")
async def add_block_rule(rule_type: str, value: str):
    global current_settings
    rule_type = rule_type.lower()
    if rule_type == "ip":
        if value not in current_settings.blocked_ips:
            current_settings.blocked_ips.append(value)
    elif rule_type == "domain":
        if value not in current_settings.blocked_domains:
            current_settings.blocked_domains.append(value)
    elif rule_type == "app":
        if value not in current_settings.blocked_apps:
            current_settings.blocked_apps.append(value)
    elif rule_type == "port":
        try:
            port_val = int(value)
            if port_val not in current_settings.blocked_ports:
                current_settings.blocked_ports.append(port_val)
        except ValueError:
            raise HTTPException(status_code=400, detail="Port must be an integer")
    else:
        raise HTTPException(status_code=400, detail="Invalid rule type. Supported: ip, domain, app, port")
    
    save_settings(current_settings)
    return {"status": "success", "settings": current_settings}

@router.post("/rules/unblock")
async def remove_block_rule(rule_type: str, value: str):
    global current_settings
    rule_type = rule_type.lower()
    if rule_type == "ip" and value in current_settings.blocked_ips:
        current_settings.blocked_ips.remove(value)
    elif rule_type == "domain" and value in current_settings.blocked_domains:
        current_settings.blocked_domains.remove(value)
    elif rule_type == "app" and value in current_settings.blocked_apps:
        current_settings.blocked_apps.remove(value)
    elif rule_type == "port":
        try:
            port_val = int(value)
            if port_val in current_settings.blocked_ports:
                current_settings.blocked_ports.remove(port_val)
        except ValueError:
            pass
    save_settings(current_settings)
    return {"status": "success", "settings": current_settings}
