"""
System Health, Telemetry, and Diagnostics API Endpoints.
"""

import os
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.database.session import get_db
from app.models.db_models import MarketplaceClient, FederatedRound, APKUpload, ThreatIntelligence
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
        "threat_intel_records": threats_count,
        "active_global_model": "FedAvg-MultiLayerPerceptron-v1.0",
        "federated_is_training": status["is_training"]
    }
