"""
Application Configuration and Constants.
Project: Ransomware Behavior Detection and Classification via Federated Learning
for Collaborative Threat Intelligence Sharing, Applied to Android Mobile Application Marketplaces
"""

import os
import sys
from pathlib import Path
from typing import List, Dict, Any

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
BACKEND_DIR = BASE_DIR / "backend"

# Ensure both project root and backend are on Python sys.path
for p in [str(BASE_DIR), str(BACKEND_DIR)]:
    if p not in sys.path:
        sys.path.insert(0, p)

IS_VERCEL = os.getenv("VERCEL") == "1"
RUNTIME_WRITABLE_DIR = Path("/tmp/ransomware_detection") if IS_VERCEL else BASE_DIR

DATASETS_DIR = (
    (BASE_DIR / "datasets")
    if (BASE_DIR / "datasets").exists()
    else (BACKEND_DIR / "datasets")
)
MODELS_DIR = (RUNTIME_WRITABLE_DIR / "models" / "saved") if IS_VERCEL else (BASE_DIR / "models" / "saved")
REPORTS_DIR = (RUNTIME_WRITABLE_DIR / "reports" / "generated") if IS_VERCEL else (BASE_DIR / "reports" / "generated")
UPLOADS_DIR = (RUNTIME_WRITABLE_DIR / "uploads") if IS_VERCEL else (BASE_DIR / "datasets" / "raw" / "uploads")

# Ensure runtime directories exist
for directory in [MODELS_DIR, REPORTS_DIR, UPLOADS_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

class Settings:
    BASE_DIR: Path = BASE_DIR
    BACKEND_DIR: Path = BACKEND_DIR
    DATASETS_DIR: Path = DATASETS_DIR
    MODELS_DIR: Path = MODELS_DIR
    REPORTS_DIR: Path = REPORTS_DIR
    UPLOADS_DIR: Path = UPLOADS_DIR

    PROJECT_TITLE: str = (
        "Ransomware Behavior Detection and Classification via Federated Learning "
        "for Collaborative Threat Intelligence Sharing, Applied to Android Mobile Application Marketplaces"
    )
    PROJECT_SHORT_NAME: str = "FedAndroidRansomware"
    VERSION: str = "1.0.0"
    API_PREFIX: str = "/api"
    SECRET_KEY: str = os.getenv("SECRET_KEY", "fed_malware_defense_super_secret_key_2026_final_year_project")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24

    # Database
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{RUNTIME_WRITABLE_DIR / 'ransomware_intelligence.db'}"
        if IS_VERCEL
        else f"sqlite:///{BACKEND_DIR / 'app' / 'database' / 'ransomware_intelligence.db'}"
    )

    # Classification Classes
    CLASSES: List[str] = ["Benign", "Ransomware", "Other Malware", "Suspicious"]
    NUM_CLASSES: int = 4

    # Participating Simulated Marketplace Clients
    MARKETPLACE_CLIENTS: List[Dict[str, Any]] = [
        {"id": "client_1", "name": "Marketplace A", "org": "Global App Store Network", "dataset_size": 1200, "bias": "balanced"},
        {"id": "client_2", "name": "Marketplace B", "org": "Regional Mobile Hub - Asia", "dataset_size": 950, "bias": "ransomware_heavy"},
        {"id": "client_3", "name": "Marketplace C", "org": "Enterprise App Exchange", "dataset_size": 1100, "bias": "benign_heavy"},
        {"id": "client_4", "name": "Marketplace D", "org": "Third-Party Dev Market", "dataset_size": 800, "bias": "other_malware_heavy"},
        {"id": "client_5", "name": "Marketplace E", "org": "Open Mobile Consortium", "dataset_size": 1050, "bias": "non_iid_extreme"}
    ]

    # Key Behavioral Feature Dimensions (aligned with CICMalDroid2020 & DREBIN)
    PERMISSIONS_FEATURES: List[str] = [
        "android.permission.INTERNET",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.WAKE_LOCK",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.READ_PHONE_STATE",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.KILL_BACKGROUND_PROCESSES",
        "android.permission.DISABLE_KEYGUARD"
    ]

    SENSITIVE_API_FEATURES: List[str] = [
        "Ljavax/crypto/Cipher;->getInstance",
        "Ljavax/crypto/spec/SecretKeySpec;-><init>",
        "Ljava/io/File;->renameTo",
        "Ljava/io/File;->delete",
        "Ljava/io/FileOutputStream;->write",
        "Landroid/app/admin/DevicePolicyManager;->lockNow",
        "Landroid/app/admin/DevicePolicyManager;->resetPassword",
        "Landroid/view/WindowManager$LayoutParams;->TYPE_APPLICATION_OVERLAY",
        "Ljava/lang/Runtime;->exec",
        "Ljava/lang/ProcessBuilder;->start",
        "Landroid/telephony/TelephonyManager;->getDeviceId",
        "Ljava/net/HttpURLConnection;->connect",
        "Ljava/net/Socket;->connect"
    ]

    DYNAMIC_BEHAVIOR_INDICATORS: List[str] = [
        "high_file_write_rate",
        "unusual_file_renaming",
        "mass_file_encryption_activity",
        "screen_lock_overlay_created",
        "device_admin_requested",
        "shadow_copy_deletion_attempt",
        "ransom_note_dropped",
        "c2_beaconing_detected",
        "high_entropy_data_generated",
        "boot_persistence_established"
    ]

    NETWORK_INDICATORS: List[str] = [
        "tor_or_proxy_connection",
        "dns_tunneling_pattern",
        "burst_encrypted_flow",
        "high_entropy_payload",
        "connection_to_untrusted_ip",
        "rapid_connection_failures"
    ]

settings = Settings()
