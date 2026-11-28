"""
Collaborative Threat Intelligence Sharing API Endpoints.
Facilitates peer-to-peer distribution of validated ransomware signatures and IOCs
across participating marketplace clients without sharing raw proprietary datasets.
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import ThreatIntelligence, ThreatSharingHistory
from app.schemas.schemas import ThreatIntelligenceCreate, ThreatIntelligenceResponse
from app.threat_intelligence.intelligence_manager import (
    ingest_threat_intelligence, query_threat_intelligence
)

router = APIRouter(prefix="/threat-intelligence", tags=["Collaborative Threat Intelligence"])

@router.post("", response_model=ThreatIntelligenceResponse)
def submit_threat_intelligence(
    payload: ThreatIntelligenceCreate,
    db: Session = Depends(get_db)
):
    """
    Submits a validated threat intelligence record from a marketplace client.
    Enforces privacy validation rules and disseminates to all other participating clients.
    """
    try:
        ti = ingest_threat_intelligence(db, payload.dict())
        return ti
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("", response_model=List[ThreatIntelligenceResponse])
def get_threat_intelligence_feed(
    category: Optional[str] = Query(None, description="Filter by threat category"),
    client: Optional[str] = Query(None, description="Filter by reporting marketplace client"),
    min_risk: Optional[float] = Query(None, description="Minimum risk score"),
    db: Session = Depends(get_db)
):
    """Retrieves validated threat intelligence indicators shared between marketplaces."""
    return query_threat_intelligence(db, category, client, min_risk)

@router.get("/{id}")
def get_threat_detail(id: str, db: Session = Depends(get_db)):
    """Retrieves single threat intelligence record along with its multi-marketplace sharing history."""
    ti = db.query(ThreatIntelligence).filter(
        (ThreatIntelligence.threat_id == id) | (ThreatIntelligence.id == (int(id) if id.isdigit() else -1))
    ).first()
    if not ti:
        raise HTTPException(status_code=404, detail="Threat intelligence record not found.")

    history = db.query(ThreatSharingHistory).filter(ThreatSharingHistory.threat_id == ti.threat_id).all()

    return {
        "threat": {
            "threat_id": ti.threat_id,
            "malware_name": ti.malware_name,
            "threat_category": ti.threat_category,
            "ioc_type": ti.ioc_type,
            "indicator_value": ti.indicator_value,
            "risk_score": ti.risk_score,
            "detection_patterns": ti.detection_patterns or [],
            "reporting_client": ti.reporting_client,
            "validated": ti.validated,
            "confidence": ti.confidence,
            "model_version": ti.model_version,
            "created_at": ti.created_at
        },
        "sharing_history": [
            {
                "shared_by": h.shared_by_client,
                "recipients": h.recipient_clients or [],
                "status": h.sharing_status,
                "timestamp": h.timestamp
            }
            for h in history
        ]
    }
