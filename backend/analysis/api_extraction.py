"""
Android API Extraction and Behavioral Signature Module.
Identifies sensitive Dalvik / Java API invocations in DEX bytecode,
specifically detecting cryptographic routines, file overwriting, and lockscreen enforcement.
"""

from typing import List, Dict, Any

SENSITIVE_API_METADATA: Dict[str, Dict[str, Any]] = {
    # Cryptographic Primitives (Core to Crypto-Ransomware)
    "Ljavax/crypto/Cipher;->getInstance": {
        "category": "Cryptography Engine",
        "risk_weight": 28.0,
        "description": "Initializes symmetric or asymmetric cipher instance for payload encryption.",
        "behavior": "Data Encryption"
    },
    "Ljavax/crypto/spec/SecretKeySpec;-><init>": {
        "category": "Cryptography Engine",
        "risk_weight": 22.0,
        "description": "Constructs a secret key from byte array (e.g. AES/DES/Blowfish key generation).",
        "behavior": "Key Derivation"
    },
    "Ljavax/crypto/Cipher;->doFinal": {
        "category": "Cryptography Engine",
        "risk_weight": 25.0,
        "description": "Executes cryptographic encryption or decryption of file payload chunks.",
        "behavior": "Data Transformation"
    },
    "Ljavax/crypto/KeyGenerator;->getInstance": {
        "category": "Cryptography Engine",
        "risk_weight": 20.0,
        "description": "Generates cryptographic symmetric keys for file locking.",
        "behavior": "Key Generation"
    },

    # File System & Destruction Invocations
    "Ljava/io/File;->renameTo": {
        "category": "File Manipulation",
        "risk_weight": 22.0,
        "description": "Renames file extension (e.g., from .pdf to .locked, .wncry, or .crypto).",
        "behavior": "File Renaming / Extension Change"
    },
    "Ljava/io/File;->delete": {
        "category": "File Manipulation",
        "risk_weight": 18.0,
        "description": "Deletes original unencrypted victim documents or shadow recovery points.",
        "behavior": "Target Destruction"
    },
    "Ljava/io/FileOutputStream;->write": {
        "category": "File Manipulation",
        "risk_weight": 14.0,
        "description": "Direct byte writes to storage, indicative of overwriting victim files or writing ransom notes.",
        "behavior": "File Write / Overwrite"
    },

    # Device Administrator & Lock Enforcement (Core to Locker-Ransomware)
    "Landroid/app/admin/DevicePolicyManager;->lockNow": {
        "category": "Device Lock Enforcement",
        "risk_weight": 35.0,
        "description": "Immediately locks the Android device screen via device administrator privileges.",
        "behavior": "Screen Lock Execution"
    },
    "Landroid/app/admin/DevicePolicyManager;->resetPassword": {
        "category": "Device Lock Enforcement",
        "risk_weight": 35.0,
        "description": "Resets the user's PIN/password without existing password knowledge to lock out user.",
        "behavior": "PIN Hijack"
    },
    "Landroid/view/WindowManager$LayoutParams;->TYPE_APPLICATION_OVERLAY": {
        "category": "Screen Hijacking",
        "risk_weight": 26.0,
        "description": "Configures top-most overlay layer to trap touches and obscure navigation buttons.",
        "behavior": "System Overlay Trap"
    },

    # Native & Process Execution
    "Ljava/lang/Runtime;->exec": {
        "category": "Native Execution",
        "risk_weight": 20.0,
        "description": "Executes low-level shell commands or dropped native binaries in app context.",
        "behavior": "Command Execution"
    },
    "Ljava/lang/ProcessBuilder;->start": {
        "category": "Native Execution",
        "risk_weight": 18.0,
        "description": "Spawns child processes to run system utilities or native cryptographic routines.",
        "behavior": "Child Process Spawning"
    },

    # Network C2 & Exfiltration
    "Ljava/net/HttpURLConnection;->connect": {
        "category": "Network Communication",
        "risk_weight": 8.0,
        "description": "Establishes HTTP connection for victim notification, key exchange, or C2 polling.",
        "behavior": "C2 Communication"
    },
    "Ljava/net/Socket;->connect": {
        "category": "Network Communication",
        "risk_weight": 12.0,
        "description": "Low-level socket connection, frequently used for raw TCP beacons or TOR gateways.",
        "behavior": "Direct Socket C2"
    }
}

def analyze_api_calls(api_calls: List[str]) -> Dict[str, Any]:
    """
    Evaluates extracted API calls, correlates multi-API attack chains,
    and returns categorized risk diagnostics.
    """
    if not api_calls:
        return {
            "total_extracted": 0,
            "sensitive_count": 0,
            "api_risk_score": 0.0,
            "flagged_apis": [],
            "identified_behaviors": [],
            "compound_indicators": []
        }

    flagged = []
    raw_score = 0.0
    behaviors = set()
    found_signatures = set()

    for api in api_calls:
        api_clean = api.strip()
        for sig, meta in SENSITIVE_API_METADATA.items():
            if sig.lower() in api_clean.lower() or api_clean.lower() in sig.lower():
                if sig not in found_signatures:
                    found_signatures.add(sig)
                    flagged.append({
                        "signature": sig,
                        "category": meta["category"],
                        "behavior": meta["behavior"],
                        "risk_weight": meta["risk_weight"],
                        "description": meta["description"]
                    })
                    behaviors.add(meta["behavior"])
                    raw_score += meta["risk_weight"]

    # Compound Behavioral Indicators (Signature combinations proving intent)
    compound = []
    has_cipher = any("Cipher" in f["signature"] for f in flagged)
    has_rename = any("renameTo" in f["signature"] for f in flagged)
    has_secret_key = any("SecretKeySpec" in f["signature"] for f in flagged)
    has_lock = any("lockNow" in f["signature"] or "resetPassword" in f["signature"] for f in flagged)
    has_overlay = any("TYPE_APPLICATION_OVERLAY" in f["signature"] for f in flagged)

    if has_cipher and has_secret_key and has_rename:
        compound.append({
            "name": "Crypto-Ransomware Pipeline",
            "confidence": 0.96,
            "description": "Coordinated invocation of key generation, block cipher encryption, and target file renaming."
        })
        raw_score += 25.0

    if has_lock and has_overlay:
        compound.append({
            "name": "Locker-Ransomware Screen Hijack",
            "confidence": 0.94,
            "description": "Device administration lockNow combined with fullscreen untappable overlay."
        })
        raw_score += 25.0

    normalized_score = min(100.0, round(raw_score * 0.9, 1))

    return {
        "total_extracted": len(api_calls),
        "sensitive_count": len(flagged),
        "api_risk_score": normalized_score,
        "flagged_apis": flagged,
        "identified_behaviors": sorted(list(behaviors)),
        "compound_indicators": compound
    }
