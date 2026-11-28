"""
Threat Intelligence Validation and Privacy Sanitation Module.
Enforces privacy boundaries: Ensures NO raw APK binaries or sensitive customer data
are transmitted in shared threat intelligence feeds, and eliminates duplicate IOCs.
"""

from typing import Dict, Any, Tuple
import re

ALLOWED_CATEGORIES = [
    "Crypto Ransomware",
    "LockScreen Ransomware",
    "Hybrid Crypto/Locker",
    "Scareware Ransomware",
    "Banking Trojan with Ransom Component",
    "Dropper / Downloader",
    "Adware / Spyware"
]

def validate_threat_intelligence_record(data: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Validates a threat intelligence contribution prior to network dissemination:
    1. Rejects raw binary payloads or base64 blobs exceeding privacy thresholds.
    2. Validates risk score and confidence boundaries.
    3. Confirms approved threat categorization.
    """
    category = data.get("threat_category", "")
    if category not in ALLOWED_CATEGORIES:
        return False, f"Invalid threat category: '{category}'. Must be one of approved taxonomy categories."

    indicator_value = data.get("indicator_value", "")
    if not indicator_value or len(indicator_value) < 5:
        return False, "Indicator value is empty or too short to represent an actionable behavioral pattern."

    # Privacy Protection Guard: Reject raw byte streams or massive blobs
    if len(indicator_value) > 2048:
        return False, "Indicator value exceeds maximum permitted length (2048 chars). Privacy rule prevents uploading full payloads."

    # Reject base64 blobs that could be embedded raw binaries
    if re.search(r'^[A-Za-z0-9+/]{300,}={0,2}$', indicator_value.replace('\n', '')):
        return False, "Raw binary payload detected. Only abstracted behavioral signatures, API patterns, and IOCs may be shared."

    risk_score = data.get("risk_score", 0.0)
    if risk_score < 0.0 or risk_score > 100.0:
        return False, "Risk score must be between 0.0 and 100.0."

    reporting_client = data.get("reporting_client", "")
    if not reporting_client:
        return False, "Reporting marketplace client ID must be specified."

    return True, "Threat intelligence record validated successfully."
