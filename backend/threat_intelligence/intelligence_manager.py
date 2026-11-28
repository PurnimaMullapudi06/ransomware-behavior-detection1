"""
Threat Intelligence Manager Module.
Coordinates ingestion, deduplication, validation, and peer distribution
of privacy-conscious threat intelligence indicators between participating marketplaces.
"""

import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.models.db_models import ThreatIntelligence, ThreatSharingHistory, MarketplaceClient
from app.threat_intelligence.validation import validate_threat_intelligence_record

def ingest_threat_intelligence(db: Session, threat_data: Dict[str, Any]) -> ThreatIntelligence:
    """
    Validates, deduplicates, and commits a newly identified ransomware threat indicator.
    Automatically shares verified intelligence to all other participating marketplace nodes.
    """
    # 1. Privacy & Taxonomy Validation
    is_valid, reason = validate_threat_intelligence_record(threat_data)
    if not is_valid:
        raise ValueError(reason)

    # 2. Deduplication check
    existing = db.query(ThreatIntelligence).filter(
        ThreatIntelligence.indicator_value == threat_data["indicator_value"]
    ).first()
    if existing:
        return existing

    # 3. Generate unique Threat Indicator ID
    short_uuid = uuid.uuid4().hex[:6].upper()
    threat_id = f"TI-AND-2026-{short_uuid}"

    # 4. Construct Threat Intelligence Entry
    new_ti = ThreatIntelligence(
        threat_id=threat_id,
        malware_name=threat_data["malware_name"],
        threat_category=threat_data["threat_category"],
        ioc_type=threat_data["ioc_type"],
        indicator_value=threat_data["indicator_value"],
        risk_score=float(threat_data.get("risk_score", 85.0)),
        detection_patterns=threat_data.get("detection_patterns", []),
        reporting_client=threat_data["reporting_client"],
        validated=True,
        confidence=float(threat_data.get("confidence", 0.94)),
        model_version=threat_data.get("model_version", "v1.0-GlobalFedAvg")
    )
    db.add(new_ti)
    db.flush()

    # 5. Broadcast to Peer Marketplace Clients
    all_clients = db.query(MarketplaceClient).all()
    recipient_names = [c.name for c in all_clients if c.name != threat_data["reporting_client"]]

    sharing_record = ThreatSharingHistory(
        threat_id=threat_id,
        shared_by_client=threat_data["reporting_client"],
        recipient_clients=recipient_names,
        sharing_status="Validated & Broadcasted"
    )
    db.add(sharing_record)
    db.commit()
    db.refresh(new_ti)

    return new_ti

def query_threat_intelligence(
    db: Session,
    category: Optional[str] = None,
    client: Optional[str] = None,
    min_risk: Optional[float] = None
) -> List[ThreatIntelligence]:
    """Retrieves threat intelligence records matching optional filter parameters."""
    query = db.query(ThreatIntelligence)
    if category:
        query = query.filter(ThreatIntelligence.threat_category == category)
    if client:
        query = query.filter(ThreatIntelligence.reporting_client == client)
    if min_risk is not None:
        query = query.filter(ThreatIntelligence.risk_score >= min_risk)

    return query.order_by(ThreatIntelligence.created_at.desc()).all()
