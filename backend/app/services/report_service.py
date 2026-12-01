import os
import json
import csv
from typing import Dict, Any, List, Tuple
from backend.app.core.config import settings

class ReportService:
    @staticmethod
    def generate_pcap_report(job_id: str,
                             filename: str,
                             stats: Dict[str, Any],
                             packet_loss: Dict[str, Any],
                             flows: List[Dict[str, Any]],
                             alerts: List[Dict[str, Any]],
                             app_distribution: Dict[str, int]) -> Tuple[str, str]:
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        json_filename = f"report_{job_id}.json"
        csv_filename = f"report_{job_id}.csv"
        json_path = os.path.join(settings.REPORTS_DIR, json_filename)
        csv_path = os.path.join(settings.REPORTS_DIR, csv_filename)

        report_data = {
            "job_id": job_id,
            "filename": filename,
            "summary": stats,
            "packet_loss": packet_loss,
            "app_distribution": app_distribution,
            "alerts_count": len(alerts),
            "flows": flows,
            "alerts": alerts
        }

        # Write JSON
        with open(json_path, "w") as f:
            json.dump(report_data, f, indent=2)

        # Write CSV
        with open(csv_path, "w", newline="") as f:
            fieldnames = [
                "flow_id", "src_ip", "src_port", "dst_ip", "dst_port",
                "protocol", "protocol_name", "application", "sni",
                "total_packets", "total_bytes", "duration_sec",
                "state", "threat_score", "threat_level", "attack_type", "rationale"
            ]
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for flow in flows:
                writer.writerow(flow)

        return json_path, csv_path

from typing import Tuple
report_service = ReportService()
