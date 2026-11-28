"""
Android Permission Analysis Module for Ransomware Detection.
Evaluates static and declared permissions, calculates weighted risk scores,
and identifies MITRE ATT&CK Mobile techniques.
"""

from typing import List, Dict, Any

# Danger ratings and behavioral mappings for Android Permissions
PERMISSION_METADATA: Dict[str, Dict[str, Any]] = {
    "android.permission.BIND_DEVICE_ADMIN": {
        "risk_weight": 30.0,
        "category": "Device Administration Abuse",
        "description": "Allows application to enforce device administration policies, lock screens, and wipe storage.",
        "mitre_technique": "T1402 - Device Administrator Privilege Abuse",
        "ransomware_association": "High (Used by LockScreen and Locker variants to prevent removal)"
    },
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "risk_weight": 25.0,
        "category": "Screen Hijacking / Overlay",
        "description": "Allows application to display full-screen overlay windows on top of all other apps.",
        "mitre_technique": "T1433 - Screen Overlay Attack",
        "ransomware_association": "High (Used by LockScreen Ransomware e.g. Koler, Svpeng to block user interaction)"
    },
    "android.permission.MANAGE_EXTERNAL_STORAGE": {
        "risk_weight": 25.0,
        "category": "Broad File System Access",
        "description": "Provides unrestricted access to all files on shared storage across all directories.",
        "mitre_technique": "T1490 - Data Encrypted for Impact",
        "ransomware_association": "Critical (Prerequisite for Crypto Ransomware to scan and encrypt user files)"
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "risk_weight": 15.0,
        "category": "File Modification",
        "description": "Allows application to write to and modify files on external SD card / shared storage.",
        "mitre_technique": "T1490 - Data Encrypted for Impact",
        "ransomware_association": "High (Crypto Ransomware uses this to overwrite target user files)"
    },
    "android.permission.READ_EXTERNAL_STORAGE": {
        "risk_weight": 10.0,
        "category": "File Discovery",
        "description": "Allows reading files on external storage to identify target documents, images, and videos.",
        "mitre_technique": "T1426 - System Information Discovery",
        "ransomware_association": "Medium (Used for preliminary target enumeration)"
    },
    "android.permission.RECEIVE_BOOT_COMPLETED": {
        "risk_weight": 15.0,
        "category": "Persistence",
        "description": "Allows application to automatically execute immediately after device boot finishes.",
        "mitre_technique": "T1402 - Broadcast Receivers Persistence",
        "ransomware_association": "High (Ensures lockscreen or background ransomware survives device reboot)"
    },
    "android.permission.WAKE_LOCK": {
        "risk_weight": 10.0,
        "category": "Execution Control",
        "description": "Prevents device CPU and screen from entering low-power sleep mode.",
        "mitre_technique": "T1499 - Endpoint Denial of Service",
        "ransomware_association": "Medium (Keeps active lockscreen visible or accelerates uninterrupted encryption)"
    },
    "android.permission.KILL_BACKGROUND_PROCESSES": {
        "risk_weight": 12.0,
        "category": "Security Evasion",
        "description": "Allows application to terminate background processes and security tools.",
        "mitre_technique": "T1484 - Security Software Disabling",
        "ransomware_association": "High (Terminates mobile antivirus and task managers)"
    },
    "android.permission.DISABLE_KEYGUARD": {
        "risk_weight": 15.0,
        "category": "Lock Screen Manipulation",
        "description": "Allows disabling default Android keyguard to substitute a malicious attacker lockscreen.",
        "mitre_technique": "T1433 - Lockscreen Manipulation",
        "ransomware_association": "High (Classic Locker Ransomware indicator)"
    },
    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "risk_weight": 15.0,
        "category": "Secondary Payload Dropping",
        "description": "Allows requesting package installer to drop secondary malicious APKs.",
        "mitre_technique": "T1475 - Deliver Malicious Code",
        "ransomware_association": "Medium (Dropper behavior)"
    },
    "android.permission.INTERNET": {
        "risk_weight": 5.0,
        "category": "Network Communication",
        "description": "Allows creating network sockets for C2 beaconing and payment gateways.",
        "mitre_technique": "T1437 - Standard Application Layer Protocol",
        "ransomware_association": "Medium (Required for C2 key exchange)"
    },
    "android.permission.SEND_SMS": {
        "risk_weight": 10.0,
        "category": "Monetary / Extortion Propagation",
        "description": "Allows sending SMS without user confirmation to worm contacts or extort victims.",
        "mitre_technique": "T1444 - SMS Abuse",
        "ransomware_association": "Medium (Wormable ransomware e.g. SLocker)"
    }
}

def analyze_permissions(permissions: List[str]) -> Dict[str, Any]:
    """
    Performs comprehensive security and behavioral analysis on Android permissions.
    Returns composite score, category breakdown, and MITRE techniques.
    """
    if not permissions:
        return {
            "total_requested": 0,
            "dangerous_count": 0,
            "permission_risk_score": 0.0,
            "suspicious_permissions": [],
            "mitre_techniques": [],
            "risk_level": "Safe"
        }

    normalized = [p.strip() for p in permissions if p.strip()]
    dangerous_identified = []
    mitre_set = set()
    raw_risk_score = 0.0

    for perm in normalized:
        meta = PERMISSION_METADATA.get(perm)
        if meta:
            dangerous_identified.append({
                "permission": perm,
                "weight": meta["risk_weight"],
                "category": meta["category"],
                "description": meta["description"],
                "mitre": meta["mitre_technique"],
                "ransomware_association": meta["ransomware_association"]
            })
            mitre_set.add(meta["mitre_technique"])
            raw_risk_score += meta["risk_weight"]

    # Normalize risk score to 0 - 100 with diminishing returns curve
    # e.g. BIND_DEVICE_ADMIN (30) + SYSTEM_ALERT_WINDOW (25) + MANAGE_EXTERNAL_STORAGE (25) = 80
    normalized_risk = min(100.0, round(raw_risk_score * 0.95, 1))

    if normalized_risk >= 70.0:
        risk_level = "Critical"
    elif normalized_risk >= 45.0:
        risk_level = "High"
    elif normalized_risk >= 20.0:
        risk_level = "Moderate"
    else:
        risk_level = "Low"

    return {
        "total_requested": len(normalized),
        "dangerous_count": len(dangerous_identified),
        "permission_risk_score": normalized_risk,
        "suspicious_permissions": dangerous_identified,
        "mitre_techniques": sorted(list(mitre_set)),
        "risk_level": risk_level
    }
