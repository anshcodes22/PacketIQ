import datetime
from sqlalchemy import Column, Integer, String, DateTime, BigInteger, Float
from backend.app.database.session import Base

class PcapAnalysisJob(Base):
    __tablename__ = "pcap_analysis_jobs"

    id = Column(String(64), primary_key=True, index=True) # UUID string
    filename = Column(String(256), nullable=False)
    file_path = Column(String(512), nullable=False)
    file_size_bytes = Column(BigInteger, default=0)
    
    status = Column(String(32), default="QUEUED", index=True) # QUEUED, PROCESSING, COMPLETED, FAILED
    progress = Column(Float, default=0.0)
    error_message = Column(String(512), nullable=True)
    
    total_packets = Column(BigInteger, default=0)
    total_bytes = Column(BigInteger, default=0)
    active_flows = Column(Integer, default=0)
    threats_detected = Column(Integer, default=0)
    
    report_json_path = Column(String(512), nullable=True)
    report_csv_path = Column(String(512), nullable=True)
    
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
