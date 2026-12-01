import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from backend.app.database.session import Base

class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    session_id = Column(Integer, ForeignKey("monitoring_sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    flow_id = Column(Integer, nullable=True)
    
    threat_category = Column(String(64), nullable=False, index=True) # SYN_FLOOD, OBFUSCATED_TUNNEL, etc.
    src_ip = Column(String(64), nullable=False, index=True)
    src_port = Column(Integer, nullable=False)
    dst_ip = Column(String(64), nullable=False, index=True)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(16), default="TCP")
    
    detection_method = Column(String(32), default="Hybrid (Rule + ML)")
    threat_score = Column(Integer, nullable=False, index=True) # 0-100
    severity = Column(String(32), nullable=False, index=True)   # NORMAL, LOW, MEDIUM, HIGH, CRITICAL
    decision = Column(String(16), default="ALLOW")            # ALLOW, BLOCK
    
    rationale = Column(Text, default="")
    xai_drivers = Column(Text, default="[]")                   # JSON string of contributing features
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)
