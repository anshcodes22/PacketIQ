import datetime
from sqlalchemy import Column, Integer, String, DateTime, BigInteger, Float, ForeignKey
from backend.app.database.session import Base

class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    session_id = Column(Integer, ForeignKey("monitoring_sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    
    src_ip = Column(String(64), nullable=False, index=True)
    src_port = Column(Integer, nullable=False)
    dst_ip = Column(String(64), nullable=False, index=True)
    dst_port = Column(Integer, nullable=False, index=True)
    protocol = Column(Integer, nullable=False)
    protocol_name = Column(String(16), default="TCP")
    
    application = Column(String(64), default="Unknown", index=True)
    sni = Column(String(256), default="", index=True)
    
    packets_in = Column(BigInteger, default=0)
    packets_out = Column(BigInteger, default=0)
    total_packets = Column(BigInteger, default=0)
    bytes_in = Column(BigInteger, default=0)
    bytes_out = Column(BigInteger, default=0)
    total_bytes = Column(BigInteger, default=0)
    duration_sec = Column(Float, default=0.0)
    
    state = Column(String(32), default="ACTIVE")
    threat_score = Column(Integer, default=0, index=True)
    threat_level = Column(String(32), default="NORMAL", index=True)
    attack_type = Column(String(64), default="BENIGN", index=True)
    rationale = Column(String(512), default="")
    
    first_seen = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.datetime.utcnow)
