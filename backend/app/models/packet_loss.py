import datetime
from sqlalchemy import Column, Integer, String, DateTime, BigInteger, Float, ForeignKey
from backend.app.database.session import Base

class PacketLossRecord(Base):
    __tablename__ = "packet_loss_records"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    session_id = Column(Integer, ForeignKey("monitoring_sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    capture_source = Column(String(32), default="LIVE")
    
    total_packets = Column(BigInteger, default=0)
    capture_drops = Column(BigInteger, nullable=True)
    capture_drop_rate = Column(Float, nullable=True)
    
    tcp_segments = Column(BigInteger, default=0)
    tcp_retransmissions = Column(BigInteger, default=0)
    retransmission_rate = Column(Float, default=0.0)
    sequence_gaps = Column(BigInteger, default=0)
    out_of_order = Column(BigInteger, default=0)
    severity = Column(String(32), default="NORMAL")
