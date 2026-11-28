"""
APK Upload and Analysis API Endpoints.
Handles file uploads, static disassembly, dynamic telemetry fusion,
classification scoring, and analysis record management.
"""

import os
import shutil
import hashlib
import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import APKUpload, AnalysisRecord, ReportRecord
from app.schemas.schemas import APKUploadResponse, AnalysisResultResponse
from app.analysis.behavior_analysis import analyze_full_application_behavior
from app.reports.report_generator import generate_pdf_report
from app.core.config import settings

router = APIRouter(prefix="/apk", tags=["APK Analysis"])

@router.post("/upload", response_model=APKUploadResponse)
async def upload_apk(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    Uploads an Android APK or application package.
    Calculates cryptographic SHA-256 digest and initializes security record.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename cannot be empty.")

    safe_filename = os.path.basename(file.filename)
    target_dir = settings.UPLOADS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    temp_file_path = target_dir / f"temp_{uuid.uuid4().hex[:8]}_{safe_filename}"

    # Write file to disk and calculate SHA-256
    sha256_hash = hashlib.sha256()
    file_size = 0

    with open(temp_file_path, "wb") as buffer:
        while chunk := await file.read(65536):
            buffer.write(chunk)
            sha256_hash.update(chunk)
            file_size += len(chunk)

    file_sha256 = sha256_hash.hexdigest()
    final_file_path = target_dir / f"{file_sha256}_{safe_filename}"

    if os.path.exists(final_file_path):
        os.remove(temp_file_path)
    else:
        os.rename(temp_file_path, final_file_path)

    # Check for existing upload
    existing_apk = db.query(APKUpload).filter(APKUpload.sha256 == file_sha256).first()
    if existing_apk:
        if existing_apk.file_path != str(final_file_path):
            existing_apk.file_path = str(final_file_path)
            db.commit()
            db.refresh(existing_apk)
        return existing_apk

    apk_record = APKUpload(
        filename=safe_filename,
        file_path=str(final_file_path),
        file_size_bytes=file_size,
        sha256=file_sha256,
        status="pending"
    )
    db.add(apk_record)
    db.commit()
    db.refresh(apk_record)

    return apk_record

@router.post("/analyze", response_model=AnalysisResultResponse)
def analyze_uploaded_apk(
    apk_id: int = Form(...),
    simulate_dynamic: bool = Form(True),
    db: Session = Depends(get_db)
):
    """
    Executes comprehensive multi-factor behavioral analysis on an uploaded APK.
    Runs static parsing, behavioral feature extraction, classification scoring,
    and automatically generates a downloadable PDF forensic report.
    """
    apk = db.query(APKUpload).filter(APKUpload.id == apk_id).first()
    if not apk:
        raise HTTPException(status_code=404, detail="Target APK record not found.")

    if not os.path.exists(apk.file_path):
        raise HTTPException(status_code=400, detail="APK physical file missing from storage.")

    # Execute full analysis engine
    try:
        analysis_res = analyze_full_application_behavior(
            apk.file_path,
            simulate_dynamic=simulate_dynamic
        )
    except ValueError as ve:
        apk.status = "failed"
        db.commit()
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        apk.status = "failed"
        db.commit()
        raise HTTPException(status_code=500, detail=f"APK analysis engine error: {str(exc)}")

    # Update APK metadata
    apk.package_name = analysis_res["package_name"]
    apk.app_label = analysis_res["app_label"]
    apk.target_sdk = analysis_res["target_sdk"]
    apk.status = "analyzed"

    # Create or update Analysis Record in DB
    existing_analysis = db.query(AnalysisRecord).filter(AnalysisRecord.apk_id == apk_id).first()
    if not existing_analysis:
        existing_analysis = AnalysisRecord(apk_id=apk_id)
        db.add(existing_analysis)

    existing_analysis.permissions = analysis_res["permissions"]
    existing_analysis.sensitive_apis = analysis_res["extracted_apis"]
    existing_analysis.activities = analysis_res["activities"]
    existing_analysis.services = analysis_res["services"]
    existing_analysis.receivers = analysis_res["receivers"]
    existing_analysis.dex_classes_count = analysis_res["dex_classes_count"]
    existing_analysis.dynamic_indicators = analysis_res["dynamic_indicators"]
    existing_analysis.system_call_patterns = analysis_res["dynamic_indicators"].get("system_calls", {})
    existing_analysis.file_access_patterns = {
        "write_rate": analysis_res["dynamic_indicators"].get("file_write_rate_per_sec", 0),
        "renamed_count": analysis_res["dynamic_indicators"].get("files_renamed_count", 0)
    }
    existing_analysis.encryption_activity = {
        "entropy": analysis_res["dynamic_indicators"].get("average_write_entropy", 0.0),
        "cipher_invoked": any("Cipher" in api for api in analysis_res["extracted_apis"])
    }
    existing_analysis.network_traffic = analysis_res["network_traffic"]
    existing_analysis.risk_score = analysis_res["risk_score"]
    existing_analysis.classification = analysis_res["classification"]
    existing_analysis.confidence = analysis_res["confidence"]
    existing_analysis.suspicious_indicators = analysis_res["suspicious_indicators"]
    existing_analysis.mitre_techniques = analysis_res["mitre_techniques"]
    existing_analysis.analysis_type = analysis_res["analysis_type"]

    # Generate PDF Forensic Report
    report_uuid = f"rep-{apk.sha256[:10]}-{uuid.uuid4().hex[:6]}"
    report_path = generate_pdf_report(analysis_res, report_uuid=report_uuid)
    report_record = ReportRecord(
        report_uuid=report_uuid,
        apk_id=apk.id,
        title=f"Ransomware Forensic Report - {apk.package_name or apk.filename}",
        generated_by="Automated Federated Threat Defense Engine",
        file_path=report_path,
        risk_score=analysis_res["risk_score"],
        classification=analysis_res["classification"],
        summary=f"Analysis of {apk.filename}: {analysis_res['classification']} with risk score {analysis_res['risk_score']}."
    )
    db.add(report_record)

    db.commit()
    db.refresh(existing_analysis)
    db.refresh(report_record)

    return {
        "id": existing_analysis.id,
        "apk_id": apk.id,
        "package_name": apk.package_name,
        "app_label": apk.app_label,
        "target_sdk": apk.target_sdk,
        "sha256": apk.sha256,
        "dex_classes_count": existing_analysis.dex_classes_count,
        "risk_score": existing_analysis.risk_score,
        "classification": existing_analysis.classification,
        "confidence": existing_analysis.confidence,
        "model_version": existing_analysis.model_version,
        "permissions": existing_analysis.permissions,
        "sensitive_apis": existing_analysis.sensitive_apis,
        "suspicious_indicators": existing_analysis.suspicious_indicators,
        "mitre_techniques": existing_analysis.mitre_techniques,
        "system_call_patterns": existing_analysis.system_call_patterns,
        "file_access_patterns": existing_analysis.file_access_patterns,
        "encryption_activity": existing_analysis.encryption_activity,
        "network_traffic": existing_analysis.network_traffic,
        "analysis_type": existing_analysis.analysis_type,
        "report_id": report_record.id,
        "report_uuid": report_record.report_uuid,
        "created_at": existing_analysis.created_at
    }


SAMPLE_MAP = {
    "wannalocker": "Android_WannaLocker_Payload.apk",
    "police": "FederalPenalty_Locker.apk",
    "calculator": "ScientificCalculator_v2.4.apk",
}


@router.post("/sample/{sample_key}", response_model=AnalysisResultResponse)
def analyze_sample_apk(
    sample_key: str,
    simulate_dynamic: bool = Form(True),
    db: Session = Depends(get_db)
):
    """
    Loads a real built-in sample APK from datasets/raw/samples/, registers it if needed,
    and executes the full analysis pipeline on it.
    """
    filename = SAMPLE_MAP.get(sample_key)
    if not filename:
        raise HTTPException(status_code=404, detail=f"Unknown sample key: {sample_key}")

    sample_path = settings.DATASETS_DIR / "raw" / "samples" / filename
    if not sample_path.exists():
        raise HTTPException(status_code=404, detail=f"Sample APK file not found on disk: {sample_path}")

    sha256_hash = hashlib.sha256()
    with open(sample_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256_hash.update(chunk)
    file_sha256 = sha256_hash.hexdigest()

    apk = db.query(APKUpload).filter(APKUpload.sha256 == file_sha256).first()
    if not apk:
        apk = APKUpload(
            filename=filename,
            file_path=str(sample_path),
            file_size_bytes=sample_path.stat().st_size,
            sha256=file_sha256,
            status="pending"
        )
        db.add(apk)
        db.commit()
        db.refresh(apk)
    elif apk.file_path != str(sample_path):
        apk.file_path = str(sample_path)
        db.commit()
        db.refresh(apk)

    return analyze_uploaded_apk(apk_id=apk.id, simulate_dynamic=simulate_dynamic, db=db)

@router.get("/history", response_model=List[APKUploadResponse])
def get_apk_history(db: Session = Depends(get_db)):
    """Retrieves all past uploaded applications and their current analysis status."""
    return db.query(APKUpload).order_by(APKUpload.uploaded_at.desc()).all()

@router.get("/result/{id}", response_model=AnalysisResultResponse)
def get_analysis_result(id: int, db: Session = Depends(get_db)):
    """Retrieves detailed forensic and behavioral analysis result by APK upload ID."""
    apk = db.query(APKUpload).filter(APKUpload.id == id).first()
    if not apk:
        raise HTTPException(status_code=404, detail="APK record not found.")

    analysis = db.query(AnalysisRecord).filter(AnalysisRecord.apk_id == id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis record has not been generated for this APK yet.")

    return {
        "id": analysis.id,
        "apk_id": apk.id,
        "package_name": apk.package_name,
        "app_label": apk.app_label,
        "sha256": apk.sha256,
        "risk_score": analysis.risk_score,
        "classification": analysis.classification,
        "confidence": analysis.confidence,
        "model_version": analysis.model_version,
        "permissions": analysis.permissions or [],
        "sensitive_apis": analysis.sensitive_apis or [],
        "suspicious_indicators": analysis.suspicious_indicators or [],
        "mitre_techniques": analysis.mitre_techniques or [],
        "system_call_patterns": analysis.system_call_patterns or {},
        "file_access_patterns": analysis.file_access_patterns or {},
        "encryption_activity": analysis.encryption_activity or {},
        "network_traffic": analysis.network_traffic or {},
        "analysis_type": analysis.analysis_type or "Static + Dynamic",
        "created_at": analysis.created_at
    }
