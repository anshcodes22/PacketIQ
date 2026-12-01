import datetime
from sqlalchemy import Column, Integer, String, DateTime, BigInteger, Float
from backend.app.database.session import Base

class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    mode = Column(String(32), nullable=False, default="LIVE")  # LIVE or PCAP
    target = Column(String(256), nullable=False)               # interface name or pcap filename
    agent_id = Column(String(128), nullable=True, index=True)  # remote capture agent identifier
    status = Column(String(32), nullable=False, default="RUNNING") # STARTING, RUNNING, PAUSED, STOPPED, FAILED
    started_at = Column(DateTime, default=datetime.datetime.utcnow)
    ended_at = Column(DateTime, nullable=True)
    
    total_packets = Column(BigInteger, default=0)
    total_bytes = Column(BigInteger, default=0)
    tcp_packets = Column(BigInteger, default=0)
    udp_packets = Column(BigInteger, default=0)
    forwarded_packets = Column(BigInteger, default=0)
    dropped_packets = Column(BigInteger, default=0)
    active_flows_count = Column(Integer, default=0)
    
    # Capture drop statistics
    capture_drops = Column(BigInteger, nullable=True)
    capture_drop_rate = Column(Float, nullable=True)
    
    # TCP retransmission statistics
    tcp_segments = Column(BigInteger, default=0)
    tcp_retransmissions = Column(BigInteger, default=0)
    retransmission_rate = Column(Float, default=0.0)
    sequence_gaps = Column(BigInteger, default=0)
    out_of_order = Column(BigInteger, default=0)
    loss_severity = Column(String(32), default="NORMAL")
