from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

# Network Interface
class InterfaceSchema(BaseModel):
    name: str
    ip: Optional[str] = None
    mac: Optional[str] = None
    is_up: bool = False
    is_loopback: bool = False
    mtu: int = 1500

class InterfacesResponse(BaseModel):
    interfaces: List[InterfaceSchema]
    mode: str = "remote"
    agent_connected: bool = False
    agent_id: Optional[str] = None
    agents: List[Dict[str, Any]] = []

# Monitoring Control
class StartMonitoringRequest(BaseModel):
    interface: str
    agent_id: Optional[str] = None
    threat_threshold: Optional[int] = Field(default=70, ge=1, le=100)
    output_pcap: Optional[str] = None
    block_ips: Optional[List[str]] = []
    block_apps: Optional[List[str]] = []
    block_domains: Optional[List[str]] = []

class MonitoringStatusResponse(BaseModel):
    active: bool
    mode: str # LIVE, PCAP, IDLE
    capture_mode: str = "remote"
    capture_state: str = "IDLE" # AGENT_DISCONNECTED, IDLE, STARTING, RUNNING, PAUSED, STOPPING, STOPPED, FAILED
    target: Optional[str] = None
    session_id: Optional[int] = None
    is_paused: bool = False
    agent_connected: bool = False
    agent_id: Optional[str] = None
    agent_status: Optional[Dict[str, Any]] = None
    connected_agents: List[Dict[str, Any]] = []
    uptime_seconds: float = 0.0
    packet_count: int = 0
    active_flows: int = 0
    threats_detected: int = 0
    error: Optional[str] = None

# Network Statistics
class StatsSnapshot(BaseModel):
    total_packets: int = 0
    total_bytes: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    forwarded_packets: int = 0
    dropped_packets: int = 0
    active_flows: int = 0
    pps: float = 0.0
    bps: float = 0.0
    timestamp: Optional[datetime] = None

# Packet Loss & TCP Metrics
class TopLossFlow(BaseModel):
    flow: str
    segments: int = 0
    retransmissions: int = 0
    sequence_gaps: int = 0
    retransmission_rate: float = 0.0

class PacketLossMetrics(BaseModel):
    capture_source: str = "LIVE"
    total_packets: int = 0
    capture_drops: Optional[int] = None
    capture_drop_rate: Optional[float] = None
    tcp_segments: int = 0
    tcp_retransmissions: int = 0
    tcp_retransmission_rate: float = 0.0
    tcp_sequence_gaps: int = 0
    tcp_out_of_order: int = 0
    severity: str = "NORMAL"
    top_flows: List[TopLossFlow] = []

# Network Flow
class FlowSchema(BaseModel):
    flow_id: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: int
    protocol_name: str
    application: str
    sni: str = ""
    packets_in: int = 0
    packets_out: int = 0
    total_packets: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    total_bytes: int = 0
    duration_sec: float = 0.0
    state: str = "ACTIVE"
    threat_score: int = 0
    threat_level: str = "NORMAL"
    attack_type: str = "BENIGN"
    rationale: str = ""

# Security Threat / Alert
class AlertSchema(BaseModel):
    id: Optional[int] = None
    threat_category: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    detection_method: str = "Hybrid (Rule + ML)"
    threat_score: int
    severity: str
    decision: str = "ALLOW"
    rationale: str = ""
    xai_drivers: List[str] = []
    timestamp: datetime = Field(default_factory=datetime.utcnow)

# PCAP Job
class PcapJobStatus(BaseModel):
    job_id: str
    filename: str
    file_size_bytes: int
    status: str # QUEUED, PROCESSING, COMPLETED, FAILED
    progress_percentage: float = 0.0
    total_packets: int = 0
    total_bytes: int = 0
    active_flows: int = 0
    threats_detected: int = 0
    error_message: Optional[str] = None
    report_json_url: Optional[str] = None
    report_csv_url: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

class PcapJobResults(BaseModel):
    job: PcapJobStatus
    stats: StatsSnapshot
    packet_loss: PacketLossMetrics
    app_distribution: Dict[str, int]
    flows: List[FlowSchema]
    alerts: List[AlertSchema]
