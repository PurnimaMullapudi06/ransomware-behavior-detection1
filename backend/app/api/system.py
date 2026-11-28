"""
System Health, Telemetry, and Diagnostics API Endpoints.
"""

import os
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.database.session import get_db
from app.models.db_models import MarketplaceClient, FederatedRound, APKUpload, ThreatIntelligence, AnalysisRecord
from app.core.config import settings

router = APIRouter(prefix="", tags=["System"])

@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    """System health check and diagnostic overview."""
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    clients_count = db.query(MarketplaceClient).count()
    rounds_count = db.query(FederatedRound).count()
    apks_count = db.query(APKUpload).count()
    threats_count = db.query(ThreatIntelligence).count()

    classification_counts = {cls_name: 0 for cls_name in settings.CLASSES}
    for (classification,) in db.query(AnalysisRecord.classification).all():
        if classification in classification_counts:
            classification_counts[classification] += 1
        elif classification:
            classification_counts[classification] = classification_counts.get(classification, 0) + 1

    from app.federated.training import federated_manager
    status = federated_manager.get_status()

    return {
        "status": "online" if db_ok else "degraded",
        "service": settings.PROJECT_TITLE,
        "version": settings.VERSION,
        "database_connected": db_ok,
        "participating_marketplaces": clients_count,
        "federated_rounds_completed": rounds_count,
        "total_apks_processed": apks_count,
        "analyzed_apks_count": sum(classification_counts.values()),
        "classification_counts": classification_counts,
        "threat_intel_records": threats_count,
        "active_global_model": "FedAvg-MultiLayerPerceptron-v1.0",
        "federated_is_training": status["is_training"]
    }
