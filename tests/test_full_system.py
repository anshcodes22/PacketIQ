import os
import sys
import json
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.main import app

client = TestClient(app)

def test_root():
    res = client.get("/")
    assert res.status_code == 200
    data = res.json()
    assert data["name"] == "PacketIQ"
    assert "engine_status" in data

def test_interfaces(monkeypatch):
    from backend.app.core.config import settings

    # In remote mode with no agent connected, backend must NOT leak host interfaces
    monkeypatch.setattr(settings, "CAPTURE_MODE", "remote")
    res = client.get("/api/interfaces")
    assert res.status_code == 200
    data = res.json()
    assert data["mode"] == "remote"
    assert data["agent_connected"] is False
    assert data["interfaces"] == []

    # In local mode, backend still enumerates local host interfaces
    monkeypatch.setattr(settings, "CAPTURE_MODE", "local")
    res_local = client.get("/api/interfaces")
    assert res_local.status_code == 200
    local_data = res_local.json()
    assert local_data["mode"] == "local"
    names = [i["name"] for i in local_data["interfaces"]]
    assert "lo" in names or len(names) > 0

def test_monitoring_status():
    res = client.get("/api/monitoring/status")
    assert res.status_code == 200
    data = res.json()
    assert "active" in data
    assert "mode" in data

def test_stats():
    res = client.get("/api/stats")
    assert res.status_code == 200
    data = res.json()
    assert "total_packets" in data
    assert "tcp_packets" in data
    assert "udp_packets" in data

def test_packet_loss():
    res = client.get("/api/packet-loss")
    assert res.status_code == 200
    data = res.json()
    assert "capture_source" in data
    assert "tcp_retransmission_rate" in data
    assert "measurement_notes" in data
    assert "difference" in data["measurement_notes"]

def test_settings():
    res = client.get("/api/settings")
    assert res.status_code == 200
    settings = res.json()
    assert "threat_threshold" in settings
    assert "worker_threads" in settings

    res = client.post("/api/settings", json={
        "threat_threshold": 75,
        "worker_threads": 4,
        "stats_interval_sec": 1,
        "loss_warning_threshold_pct": 3.0,
        "loss_critical_threshold_pct": 8.0,
        "blocked_ips": ["10.0.0.99"],
        "blocked_domains": ["malware.test"],
        "blocked_apps": ["BITTORRENT"],
        "blocked_ports": [4444]
    })
    assert res.status_code == 200
    updated = res.json()
    assert updated["threat_threshold"] == 75
    assert "10.0.0.99" in updated["blocked_ips"]

def test_websocket_stream():
    with client.websocket_connect("/ws/monitoring") as websocket:
        data = websocket.receive_json()
        assert data["type"] == "init"
        assert "status" in data
        assert "stats" in data
        assert "packet_loss" in data

def test_pcap_upload_and_analyze(tmp_path):
    pcap_path = "test_dpi.pcap"
    if not os.path.exists(pcap_path):
        pcap_path = "data/pcaps/test_dpi.pcap"
    if not os.path.exists(pcap_path):
        # Generate a valid test PCAP file using generate_test_pcap helper
        import generate_test_pcap
        pcap_path = str(tmp_path / "test_dpi.pcap")
        writer = generate_test_pcap.PCAPWriter(pcap_path)
        eth = generate_test_pcap.create_ethernet_header("00:11:22:33:44:55", "66:77:88:99:aa:bb")
        dns_data = generate_test_pcap.create_dns_query("example.com")
        udp = generate_test_pcap.create_udp_header(54321, 53, len(dns_data))
        ip = generate_test_pcap.create_ip_header("192.168.1.10", "8.8.8.8", 17, len(udp) + len(dns_data))
        writer.write_packet(eth + ip + udp + dns_data)
        writer.close()

    assert os.path.exists(pcap_path), f"PCAP file {pcap_path} not found"

    with open(pcap_path, "rb") as f:
        upload_res = client.post(
            "/api/pcap/upload",
            files={"file": ("test_dpi.pcap", f, "application/vnd.tcpdump.pcap")}
        )
    assert upload_res.status_code == 200
    upload_data = upload_res.json()
    job_id = upload_data["job_id"]
    assert upload_data["status"] in ("QUEUED", "UPLOADED")

    analyze_res = client.post(f"/api/pcap/analyze/{job_id}")
    assert analyze_res.status_code == 200

    import time
    for _ in range(15):
        status_res = client.get(f"/api/pcap/status/{job_id}")
        assert status_res.status_code == 200
        st = status_res.json()
        if st["status"] in ("COMPLETED", "FAILED"):
            break
        time.sleep(0.5)

    assert st["status"] == "COMPLETED"
    assert st["progress_percentage"] == 100

    results_res = client.get(f"/api/pcap/results/{job_id}")
    assert results_res.status_code == 200
    results = results_res.json()
    assert results["summary"]["total_packets"] > 0
    assert "packet_loss" in results
    assert results["packet_loss"]["capture_drops"] is None or results["packet_loss"]["capture_drop_rate"] is None

    rep_json_res = client.get(f"/api/reports/download/{job_id}/json")
    assert rep_json_res.status_code == 200
    assert "application/json" in rep_json_res.headers["content-type"]

    rep_csv_res = client.get(f"/api/reports/download/{job_id}/csv")
    assert rep_csv_res.status_code == 200
    assert "text/csv" in rep_csv_res.headers["content-type"]


def test_pcapng_and_invalid_pcap_rejection(tmp_path):
    import struct
    import time
    import generate_test_pcap

    # 1. Plain text renamed to .pcap must be rejected with 400
    bad_file = tmp_path / "fake.pcap"
    bad_file.write_text("plain text content not a capture")
    with open(bad_file, "rb") as f:
        bad_res = client.post(
            "/api/pcap/upload",
            files={"file": ("fake.pcap", f, "application/vnd.tcpdump.pcap")},
        )
    assert bad_res.status_code == 400
    assert "Invalid capture file header" in bad_res.json()["detail"]

    # 2. Valid .pcapng file must be accepted and analyzed
    raw_pcap = tmp_path / "src.pcap"
    w = generate_test_pcap.PCAPWriter(str(raw_pcap))
    eth = generate_test_pcap.create_ethernet_header("00:11:22:33:44:55", "66:77:88:99:aa:bb")
    dns = generate_test_pcap.create_dns_query("example.org")
    udp = generate_test_pcap.create_udp_header(55555, 53, len(dns))
    ip = generate_test_pcap.create_ip_header("192.168.1.15", "8.8.8.8", 17, len(udp) + len(dns))
    pkt = eth + ip + udp + dns
    w.write_packet(pkt)
    w.close()

    def block(btype: int, body: bytes) -> bytes:
        total = 12 + len(body)
        return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

    pad = pkt + (b"\x00" * ((4 - len(pkt) % 4) % 4))
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    epb = block(0x00000006, struct.pack("<IIIII", 0, 0, 1000, len(pkt), len(pkt)) + pad)

    ng_file = tmp_path / "sample.pcapng"
    ng_file.write_bytes(shb + idb + epb)

    with open(ng_file, "rb") as f:
        up_res = client.post(
            "/api/pcap/upload",
            files={"file": ("sample.pcapng", f, "application/octet-stream")},
        )
    assert up_res.status_code == 200
    job_id = up_res.json()["job_id"]
    assert client.post(f"/api/pcap/analyze/{job_id}").status_code == 200

    st = {}
    for _ in range(20):
        st = client.get(f"/api/pcap/status/{job_id}").json()
        if st["status"] in ("COMPLETED", "FAILED"):
            break
        time.sleep(0.25)

    assert st["status"] == "COMPLETED"
    results = client.get(f"/api/pcap/results/{job_id}").json()
    assert results["summary"]["total_packets"] == 1

if __name__ == "__main__":
    pytest.main(["-v", __file__])
