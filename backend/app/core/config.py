import os
from pydantic_settings import BaseSettings
from pydantic import ConfigDict
from typing import List

class Settings(BaseSettings):
    model_config = ConfigDict(env_file=".env", extra="allow")

    PROJECT_NAME: str = "PacketIQ"
    VERSION: str = "2.0.0"
    API_V1_STR: str = "/api"
    
    # Capture architecture mode: "remote" (cloud + capture-agent) or "local" (legacy local raw socket)
    CAPTURE_MODE: str = os.getenv("CAPTURE_MODE", "remote")

    # Remote Capture Agent authentication & timing (no hardcoded production secrets)
    CAPTURE_AGENT_TOKEN: str = os.getenv("CAPTURE_AGENT_TOKEN", "")
    CAPTURE_AGENT_TOKENS: str = os.getenv("CAPTURE_AGENT_TOKENS", "")
    AGENT_HEARTBEAT_TIMEOUT_SEC: int = int(os.getenv("AGENT_HEARTBEAT_TIMEOUT_SEC", "35"))
    AGENT_COMMAND_TIMEOUT_SEC: int = int(os.getenv("AGENT_COMMAND_TIMEOUT_SEC", "10"))
    AGENT_RECONNECT_GRACE_SEC: int = int(os.getenv("AGENT_RECONNECT_GRACE_SEC", "60"))

    # Optional server-side authorization token for dashboard monitoring control APIs
    MONITORING_CONTROL_TOKEN: str = os.getenv("MONITORING_CONTROL_TOKEN", "")

    # Engine binary path
    ENGINE_PATH: str = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "..", "..", "engine", "build", "packetiq_engine"
    ))
    
    # Models directory
    MODELS_DIR: str = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "..", "..", "ml", "models"
    ))
    
    # Data storage
    DATA_DIR: str = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "..", "..", "data"
    ))
    UPLOAD_DIR: str = os.path.join(DATA_DIR, "pcaps")
    REPORTS_DIR: str = os.path.join(DATA_DIR, "reports")
    
    # Database
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:///./data/packetiq.db"  # Fallback to local SQLite if PostgreSQL not configured
    )
    
    # CORS
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "*"
    ]
    
    # Threat score thresholds
    CRITICAL_THREAT_THRESHOLD: int = 80
    HIGH_THREAT_THRESHOLD: int = 70
    MEDIUM_THREAT_THRESHOLD: int = 40

    def get_valid_agent_tokens(self) -> List[str]:
        tokens: List[str] = []
        if self.CAPTURE_AGENT_TOKEN.strip():
            tokens.append(self.CAPTURE_AGENT_TOKEN.strip())
        if self.CAPTURE_AGENT_TOKENS.strip():
            for tok in self.CAPTURE_AGENT_TOKENS.split(","):
                cleaned = tok.strip()
                if cleaned and cleaned not in tokens:
                    tokens.append(cleaned)
        return tokens

settings = Settings()

os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
os.makedirs(settings.REPORTS_DIR, exist_ok=True)
