import os
import uuid
import aiofiles
from fastapi import APIRouter, UploadFile, File, BackgroundTasks, HTTPException, Depends
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from backend.app.core.config import settings
from backend.app.database.session import get_db
from backend.app.models.pcap_job import PcapAnalysisJob
from backend.app.services.engine_manager import engine_manager
from backend.app.schemas.schemas import PcapJobStatus, PcapJobResults, StatsSnapshot, PacketLossMetrics

router = APIRouter(prefix="/pcap", tags=["pcap"])

@router.post("/upload")
async def upload_pcap(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not (file.filename.endswith(".pcap") or file.filename.endswith(".pcapng")):
        raise HTTPException(status_code=400, detail="Invalid file type. Only .pcap and .pcapng files are supported.")

    job_id = str(uuid.uuid4())
    save_filename = f"{job_id}_{file.filename}"
    file_path = os.path.join(settings.UPLOAD_DIR, save_filename)

    file_size = 0
    header_bytes = b""
    async with aiofiles.open(file_path, "wb") as out_file:
        while content := await file.read(1024 * 64):
            if len(header_bytes) < 4:
                header_bytes += content[: 4 - len(header_bytes)]
            file_size += len(content)
            await out_file.write(content)

    valid_magics = (
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    )
    if len(header_bytes) < 4 or header_bytes[:4] not in valid_magics:
        try:
            os.remove(file_path)
        except OSError:
            pass
        raise HTTPException(
            status_code=400,
            detail="Invalid capture file header: file is not a valid PCAP or PCAPNG capture.",
        )

    job = PcapAnalysisJob(
        id=job_id,
        filename=file.filename,
        file_path=file_path,
        file_size_bytes=file_size,
        status="QUEUED",
        progress=0.0
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    return {
        "job_id": job.id,
        "filename": job.filename,
        "file_size_bytes": job.file_size_bytes,
        "status": job.status
    }

@router.post("/analyze/{job_id}")
async def analyze_pcap(job_id: str, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    job = db.query(PcapAnalysisJob).filter(PcapAnalysisJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    if job.status == "PROCESSING":
        return {"message": "Job is already processing", "job_id": job.id}

    background_tasks.add_task(engine_manager.analyze_pcap_job, job.id, job.file_path)
    return {"message": "Analysis started", "job_id": job.id, "status": "PROCESSING"}

@router.get("/status/{job_id}")
async def get_job_status(job_id: str, db: Session = Depends(get_db)):
    job = db.query(PcapAnalysisJob).filter(PcapAnalysisJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    return {
        "job_id": job.id,
        "filename": job.filename,
        "file_size_bytes": job.file_size_bytes,
        "status": job.status,
        "progress_percentage": job.progress,
        "total_packets": job.total_packets,
        "total_bytes": job.total_bytes,
        "active_flows": job.active_flows,
        "threats_detected": job.threats_detected,
        "error_message": job.error_message,
        "report_json_url": f"/api/reports/download/{job.id}/json" if job.report_json_path else None,
        "report_csv_url": f"/api/reports/download/{job.id}/csv" if job.report_csv_path else None,
        "created_at": job.created_at,
        "completed_at": job.completed_at
    }

@router.get("/results/{job_id}")
async def get_job_results(job_id: str, db: Session = Depends(get_db)):
    job = db.query(PcapAnalysisJob).filter(PcapAnalysisJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    if job.status != "COMPLETED" or not job.report_json_path or not os.path.exists(job.report_json_path):
        return {
            "status": job.status,
            "progress": job.progress,
            "message": "Results not yet ready or job failed"
        }

    import json
    with open(job.report_json_path, "r") as f:
        data = json.load(f)

    return data

@router.get("/jobs")
async def list_jobs(db: Session = Depends(get_db)):
    jobs = db.query(PcapAnalysisJob).order_by(PcapAnalysisJob.created_at.desc()).limit(20).all()
    return [
        {
            "job_id": j.id,
            "filename": j.filename,
            "file_size_bytes": j.file_size_bytes,
            "status": j.status,
            "progress_percentage": j.progress,
            "total_packets": j.total_packets,
            "created_at": j.created_at,
            "completed_at": j.completed_at
        } for j in jobs
    ]
