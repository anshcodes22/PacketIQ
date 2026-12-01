import os
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from backend.app.core.config import settings

router = APIRouter(prefix="/reports", tags=["reports"])

@router.get("/download/{job_id}/{format}")
async def download_report(job_id: str, format: str):
    format = format.lower()
    if format not in ("json", "csv"):
        raise HTTPException(status_code=400, detail="Invalid format. Supported: json, csv")

    filename = f"report_{job_id}.{format}"
    file_path = os.path.join(settings.REPORTS_DIR, filename)

    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail=f"Report file {filename} not found")

    media_type = "application/json" if format == "json" else "text/csv"
    return FileResponse(file_path, media_type=media_type, filename=filename)
