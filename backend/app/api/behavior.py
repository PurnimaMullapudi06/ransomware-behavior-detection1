"""
Behavior Analysis API Endpoints.
Provides fine-grained access to multi-factor risk scores, graph topological features,
and dynamic telemetry diagnostics.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import AnalysisRecord, APKUpload
from app.schemas.schemas import BehaviorAnalyzeRequest
from app.analysis.permission_analysis import analyze_permissions
from app.analysis.api_extraction import analyze_api_calls
from app.analysis.dynamic_analysis import simulate_dynamic_telemetry_for_features
from app.analysis.behavior_analysis import calculate_composite_behavior_score, extract_ml_feature_vector
from app.graph.graph_builder import build_behavior_graph, extract_graph_topological_metrics

router = APIRouter(prefix="/behavior", tags=["Behavior Analysis"])

@router.get("/{id}")
def get_behavior_details(id: int, db: Session = Depends(get_db)):
    """Retrieves deep behavioral signals, graph topology, and risk telemetry for an APK."""
    analysis = db.query(AnalysisRecord).filter(AnalysisRecord.apk_id == id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Behavioral record not found for this APK ID.")

    apk = db.query(APKUpload).filter(APKUpload.id == id).first()

    # Construct behavior call graph dynamically for topological insights
    graph = build_behavior_graph(
        apk.package_name or "com.android.app",
        analysis.permissions or [],
        analysis.sensitive_apis or [],
        analysis.dynamic_indicators or {}
    )
    graph_metrics = extract_graph_topological_metrics(graph)

    return {
        "apk_id": id,
        "package_name": apk.package_name,
        "risk_score": analysis.risk_score,
        "classification": analysis.classification,
        "confidence": analysis.confidence,
        "permissions_count": len(analysis.permissions or []),
        "sensitive_apis_count": len(analysis.sensitive_apis or []),
        "suspicious_indicators": analysis.suspicious_indicators or [],
        "mitre_techniques": analysis.mitre_techniques or [],
        "dynamic_telemetry": analysis.dynamic_indicators or {},
        "system_calls": analysis.system_call_patterns or {},
        "graph_topology": graph_metrics
    }

@router.post("/analyze")
def analyze_custom_behavior(request: BehaviorAnalyzeRequest, db: Session = Depends(get_db)):
    """
    On-demand behavioral evaluation of specified permissions, APIs, or custom telemetry.
    Useful for interactive testing and simulated threat triage.
    """
    perms = request.permissions or []
    apis = request.api_calls or []

    perm_res = analyze_permissions(perms)
    api_res = analyze_api_calls(apis)
    dyn_res = simulate_dynamic_telemetry_for_features(perms, apis)

    composite_score = calculate_composite_behavior_score(
        perm_res["permission_risk_score"],
        api_res["api_risk_score"],
        dyn_res["dynamic_risk_score"],
        10.0
    )

    feature_vec = extract_ml_feature_vector(perms, apis, dyn_res, {"network_risk_score": 10.0})

    return {
        "permission_analysis": perm_res,
        "api_analysis": api_res,
        "dynamic_telemetry": dyn_res,
        "composite_risk_score": composite_score,
        "feature_vector_dimension": len(feature_vec)
    }
