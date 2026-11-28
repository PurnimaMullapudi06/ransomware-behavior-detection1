"""
Forensic Report Management and PDF Download API Endpoints.
"""

import os
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import ReportRecord
from app.schemas.schemas import ReportResponse

router = APIRouter(prefix="/reports", tags=["Reports"])

@router.get("", response_model=list[ReportResponse])
def list_reports(db: Session = Depends(get_db)):
    """Lists all generated forensic and threat analysis reports."""
    return db.query(ReportRecord).order_by(ReportRecord.created_at.desc()).all()

@router.get("/{id}", response_model=ReportResponse)
def get_report_metadata(id: str, db: Session = Depends(get_db)):
    """Retrieves report metadata by numeric ID or report UUID."""
    report = db.query(ReportRecord).filter(
        (ReportRecord.report_uuid == id) | (ReportRecord.id == (int(id) if id.isdigit() else -1))
    ).first()
    if not report:
        raise HTTPException(status_code=404, detail="Forensic report not found.")

    return report

@router.get("/download/{id}")
def download_pdf_report(id: str, db: Session = Depends(get_db)):
    """Streams the generated ReportLab PDF document for direct download."""
    report = db.query(ReportRecord).filter(
        (ReportRecord.report_uuid == id) | (ReportRecord.id == (int(id) if id.isdigit() else -1))
    ).first()
    if not report:
        raise HTTPException(status_code=404, detail="Forensic report not found.")

    if not os.path.exists(report.file_path):
        raise HTTPException(status_code=404, detail="PDF report file does not exist on storage.")

    filename = os.path.basename(report.file_path)
    return FileResponse(
        path=report.file_path,
        media_type="application/pdf",
        filename=filename
    )
