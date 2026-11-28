"""
Comprehensive Verification and Test Suite.
Validates APK parsing, static/dynamic behavior analysis, baseline machine learning,
Federated Learning (FedAvg aggregation), Threat Intelligence sharing, and PDF reports.
"""

import os
import pytest
from pathlib import Path
import numpy as np

import app
from app.core.config import settings
from app.analysis.static_analysis import parse_apk
from app.analysis.permission_analysis import analyze_permissions
from app.analysis.api_extraction import analyze_api_calls
from app.analysis.dynamic_analysis import analyze_dynamic_telemetry
from app.analysis.behavior_analysis import analyze_full_application_behavior
from app.ml.baseline_models import get_models
from app.ml.classifier import RansomwareDetectionMLP, train_local_model, evaluate_nn_model
from app.federated.client import MarketplaceFlowerClient
from app.federated.strategy import aggregate_fedavg
from app.threat_intelligence.validation import validate_threat_intelligence_record
from app.threat_intelligence.intelligence_manager import ingest_threat_intelligence
from app.reports.report_generator import generate_pdf_report
from app.database.session import SessionLocal
from app.models.db_models import User, MarketplaceClient, FederatedRound, ThreatIntelligence

def test_static_apk_parsing():
    """Validates APK parsing on generated sample APKs."""
    sample_apk = settings.DATASETS_DIR / "raw" / "samples" / "Android_WannaLocker_Payload.apk"
    assert sample_apk.exists(), "Sample WannaLocker APK must exist"

    results = parse_apk(str(sample_apk))
    assert results["package_name"] == "com.android.security.patch.updater"
    assert "android.permission.WRITE_EXTERNAL_STORAGE" in results["permissions"]
    assert "android.permission.MANAGE_EXTERNAL_STORAGE" in results["permissions"]
    assert any("Cipher" in api for api in results["extracted_apis"])
    assert results["static_risk_score"] > 40.0

def test_permission_and_api_analysis():
    """Validates weighted scoring and MITRE mapping."""
    perms = [
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.INTERNET"
    ]
    perm_res = analyze_permissions(perms)
    assert perm_res["permission_risk_score"] >= 50.0
    assert "T1402 - Device Administrator Privilege Abuse" in perm_res["mitre_techniques"]
    assert "T1433 - Screen Overlay Attack" in perm_res["mitre_techniques"]

    apis = [
        "Ljavax/crypto/Cipher;->getInstance",
        "Ljavax/crypto/spec/SecretKeySpec;-><init>",
        "Ljava/io/File;->renameTo"
    ]
    api_res = analyze_api_calls(apis)
    assert api_res["api_risk_score"] >= 50.0
    assert len(api_res["compound_indicators"]) > 0

def test_dynamic_telemetry_analysis():
    """Validates dynamic telemetry thresholds and entropy calculations."""
    telemetry = {
        "file_write_rate_per_sec": 35.0,
        "files_renamed_count": 50,
        "average_write_entropy": 7.85,
        "overlay_created": False,
        "device_admin_locked": False,
        "ransom_note_dropped": True,
        "c2_beacons_count": 4
    }
    res = analyze_dynamic_telemetry(telemetry)
    assert res["dynamic_risk_score"] >= 70.0
    assert len(res["indicators_triggered"]) >= 3

def test_full_behavioral_classification():
    """Validates complete behavioral fusion and classification."""
    ransom_apk = settings.DATASETS_DIR / "raw" / "samples" / "Android_WannaLocker_Payload.apk"
    analysis = analyze_full_application_behavior(str(ransom_apk))

    assert analysis["classification"] == "Ransomware"
    assert analysis["confidence"] >= 0.85
    assert len(analysis["feature_vector"]) == 35

    benign_apk = settings.DATASETS_DIR / "raw" / "samples" / "ScientificCalculator_v2.4.apk"
    benign_analysis = analyze_full_application_behavior(str(benign_apk))
    assert benign_analysis["classification"] == "Benign"
    assert benign_analysis["risk_score"] < 40.0

def test_federated_averaging_aggregation():
    """Verifies that FedAvg weights aggregation calculates mathematically correct sample-weighted averages."""
    # Create mock layer parameters
    w1 = [np.array([2.0, 4.0], dtype=np.float32)]
    w2 = [np.array([4.0, 8.0], dtype=np.float32)]

    # Client 1 has 100 samples, Client 2 has 300 samples (Total: 400 samples)
    # Expected: 2.0*(100/400) + 4.0*(300/400) = 0.5 + 3.0 = 3.5
    # Expected: 4.0*(100/400) + 8.0*(300/400) = 1.0 + 6.0 = 7.0
    results = [(w1, 100), (w2, 300)]
    aggregated = aggregate_fedavg(results)

    np.testing.assert_allclose(aggregated[0], np.array([3.5, 7.0], dtype=np.float32), rtol=1e-5)

def test_threat_intelligence_privacy_validation():
    """Ensures raw binaries or excessive payload sizes are blocked from threat sharing."""
    valid_record = {
        "malware_name": "Android.Ransom.TestLocker",
        "threat_category": "Crypto Ransomware",
        "ioc_type": "Behavioral_Sequence",
        "indicator_value": "Cipher.getInstance('AES') + File.renameTo(*.crypto)",
        "risk_score": 92.0,
        "reporting_client": "Marketplace A"
    }
    is_valid, _ = validate_threat_intelligence_record(valid_record)
    assert is_valid is True

    # Test rejection of raw binary payload
    invalid_record = valid_record.copy()
    invalid_record["indicator_value"] = "A" * 3000  # Exceeds max length
    is_valid, msg = validate_threat_intelligence_record(invalid_record)
    assert is_valid is False

def test_pdf_report_generation():
    """Ensures ReportLab creates readable forensic PDF report on disk."""
    sample_apk = settings.DATASETS_DIR / "raw" / "samples" / "FederalPenalty_Locker.apk"
    analysis = analyze_full_application_behavior(str(sample_apk))

    pdf_path = generate_pdf_report(analysis)
    assert os.path.exists(pdf_path)
    assert os.path.getsize(pdf_path) > 1000

if __name__ == "__main__":
    pytest.main(["-v", __file__])
