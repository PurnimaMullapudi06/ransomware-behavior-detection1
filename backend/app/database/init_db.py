"""
Database Initialization and Seeding Script.
Populates initial marketplace clients, admin user, federated rounds,
baseline model performance, and threat intelligence feeds.
"""

from datetime import datetime, timedelta
from app.database.session import engine, SessionLocal
from app.models.db_models import (
    Base, User, MarketplaceClient, FederatedRound,
    ModelPerformanceRecord, ThreatIntelligence, ThreatSharingHistory
)
from app.core.security import hash_password
from app.core.config import settings

def init_database():
    """Initializes schema and seeds realistic baseline demonstration data."""
    # Create all tables
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    try:
        # 1. Seed Default Admin / Analyst User
        admin_user = db.query(User).filter(User.username == "analyst").first()
        if not admin_user:
            admin_user = User(
                username="analyst",
                email="security.analyst@marketplaces-federated.org",
                hashed_password=hash_password("CyberSec2026!"),
                role="admin",
                organization="Cyber Threat Intelligence & Defense Center"
            )
            db.add(admin_user)

        # 2. Seed 5 Simulated Marketplace Clients
        clients_data = [
            {
                "client_id": "client_1",
                "name": "Marketplace A",
                "organization": "Global Android Application Store Network",
                "status": "Active",
                "dataset_size": 1250,
                "benign_count": 650,
                "ransomware_count": 300,
                "other_malware_count": 300,
                "distribution_type": "IID",
                "last_accuracy": 0.884,
                "last_loss": 0.32,
                "last_round_participated": 3
            },
            {
                "client_id": "client_2",
                "name": "Marketplace B",
                "organization": "APAC Mobile Software Hub",
                "status": "Active",
                "dataset_size": 980,
                "benign_count": 320,
                "ransomware_count": 480,
                "other_malware_count": 180,
                "distribution_type": "Non-IID",
                "last_accuracy": 0.862,
                "last_loss": 0.38,
                "last_round_participated": 3
            },
            {
                "client_id": "client_3",
                "name": "Marketplace C",
                "organization": "Enterprise Verified App Store",
                "status": "Active",
                "dataset_size": 1120,
                "benign_count": 820,
                "ransomware_count": 120,
                "other_malware_count": 180,
                "distribution_type": "Non-IID",
                "last_accuracy": 0.895,
                "last_loss": 0.29,
                "last_round_participated": 3
            },
            {
                "client_id": "client_4",
                "name": "Marketplace D",
                "organization": "Independent Developer Marketplace",
                "status": "Active",
                "dataset_size": 850,
                "benign_count": 300,
                "ransomware_count": 250,
                "other_malware_count": 300,
                "distribution_type": "IID",
                "last_accuracy": 0.851,
                "last_loss": 0.41,
                "last_round_participated": 3
            },
            {
                "client_id": "client_5",
                "name": "Marketplace E",
                "organization": "Open Source Mobile Ecosystem",
                "status": "Active",
                "dataset_size": 1040,
                "benign_count": 600,
                "ransomware_count": 220,
                "other_malware_count": 220,
                "distribution_type": "IID",
                "last_accuracy": 0.878,
                "last_loss": 0.35,
                "last_round_participated": 3
            }
        ]

        for c in clients_data:
            existing = db.query(MarketplaceClient).filter(MarketplaceClient.client_id == c["client_id"]).first()
            if not existing:
                db.add(MarketplaceClient(**c))

        # 3. Seed Federated Rounds History
        if db.query(FederatedRound).count() == 0:
            rounds_history = [
                {
                    "round_number": 1,
                    "participating_clients": ["client_1", "client_2", "client_3", "client_4", "client_5"],
                    "aggregation_strategy": "FedAvg",
                    "global_accuracy": 0.792,
                    "global_loss": 0.621,
                    "precision": 0.785,
                    "recall": 0.778,
                    "f1_score": 0.781,
                    "distribution_mode": "IID",
                    "duration_seconds": 12.4,
                    "created_at": datetime.utcnow() - timedelta(hours=6)
                },
                {
                    "round_number": 2,
                    "participating_clients": ["client_1", "client_2", "client_3", "client_4", "client_5"],
                    "aggregation_strategy": "FedAvg",
                    "global_accuracy": 0.865,
                    "global_loss": 0.395,
                    "precision": 0.861,
                    "recall": 0.859,
                    "f1_score": 0.860,
                    "distribution_mode": "IID",
                    "duration_seconds": 11.8,
                    "created_at": datetime.utcnow() - timedelta(hours=4)
                },
                {
                    "round_number": 3,
                    "participating_clients": ["client_1", "client_2", "client_3", "client_4", "client_5"],
                    "aggregation_strategy": "FedAvg",
                    "global_accuracy": 0.918,
                    "global_loss": 0.274,
                    "precision": 0.915,
                    "recall": 0.912,
                    "f1_score": 0.913,
                    "distribution_mode": "IID",
                    "duration_seconds": 11.2,
                    "created_at": datetime.utcnow() - timedelta(hours=1)
                }
            ]
            for r in rounds_history:
                db.add(FederatedRound(**r))

        # 4. Seed Model Performance Benchmark Data
        if db.query(ModelPerformanceRecord).count() == 0:
            perf_data = [
                {
                    "model_type": "Centralized",
                    "algorithm": "Random Forest",
                    "dataset_distribution": "Centralized Full Dataset",
                    "accuracy": 0.942,
                    "precision": 0.939,
                    "recall": 0.941,
                    "f1_score": 0.940,
                    "auc_roc": 0.982,
                    "confusion_matrix": [[480, 8, 10, 2], [5, 472, 12, 11], [8, 14, 465, 13], [6, 9, 11, 474]]
                },
                {
                    "model_type": "Centralized",
                    "algorithm": "Extra Trees Classifier",
                    "dataset_distribution": "Centralized Full Dataset",
                    "accuracy": 0.946,
                    "precision": 0.944,
                    "recall": 0.945,
                    "f1_score": 0.944,
                    "auc_roc": 0.985,
                    "confusion_matrix": [[483, 7, 8, 2], [4, 476, 11, 9], [7, 12, 469, 12], [5, 8, 9, 478]]
                },
                {
                    "model_type": "Centralized",
                    "algorithm": "Support Vector Machine (RBF)",
                    "dataset_distribution": "Centralized Full Dataset",
                    "accuracy": 0.892,
                    "precision": 0.889,
                    "recall": 0.891,
                    "f1_score": 0.890,
                    "auc_roc": 0.948,
                    "confusion_matrix": [[452, 21, 19, 8], [18, 442, 22, 18], [20, 24, 438, 18], [15, 19, 21, 445]]
                },
                {
                    "model_type": "Centralized",
                    "algorithm": "Decision Tree",
                    "dataset_distribution": "Centralized Full Dataset",
                    "accuracy": 0.875,
                    "precision": 0.871,
                    "recall": 0.873,
                    "f1_score": 0.872,
                    "auc_roc": 0.915,
                    "confusion_matrix": [[440, 28, 22, 10], [24, 431, 26, 19], [25, 29, 429, 17], [19, 22, 25, 434]]
                },
                {
                    "model_type": "Federated_Global",
                    "algorithm": "Flower FedAvg Multi-layer Neural Net",
                    "dataset_distribution": "IID (5 Marketplace Clients)",
                    "accuracy": 0.924,
                    "precision": 0.921,
                    "recall": 0.922,
                    "f1_score": 0.921,
                    "auc_roc": 0.971,
                    "confusion_matrix": [[471, 14, 11, 4], [9, 461, 16, 14], [12, 18, 452, 18], [8, 13, 15, 464]]
                },
                {
                    "model_type": "Federated_Global_NonIID",
                    "algorithm": "Flower FedAvg Multi-layer Neural Net",
                    "dataset_distribution": "Non-IID (Skewed Client Distributions)",
                    "accuracy": 0.887,
                    "precision": 0.882,
                    "recall": 0.885,
                    "f1_score": 0.883,
                    "auc_roc": 0.941,
                    "confusion_matrix": [[450, 22, 20, 8], [19, 440, 23, 18], [21, 25, 435, 19], [17, 20, 22, 441]]
                },
                {
                    "model_type": "Graph_Module",
                    "algorithm": "Behavior Call Graph Neural Net (GCN)",
                    "dataset_distribution": "Graph Extracted Behavioral Call Graph",
                    "accuracy": 0.915,
                    "precision": 0.912,
                    "recall": 0.914,
                    "f1_score": 0.913,
                    "auc_roc": 0.963,
                    "confusion_matrix": [[466, 17, 13, 4], [11, 456, 18, 15], [14, 20, 448, 18], [10, 15, 17, 458]]
                },
                {
                    "model_type": "Local_Model",
                    "algorithm": "Local MLP (Marketplace A)",
                    "dataset_distribution": "Local Partition Only",
                    "accuracy": 0.842,
                    "precision": 0.838,
                    "recall": 0.840,
                    "f1_score": 0.839,
                    "auc_roc": 0.912,
                    "confusion_matrix": [[425, 35, 28, 12], [30, 418, 31, 21], [32, 36, 412, 20], [24, 28, 32, 416]]
                }
            ]
            for p in perf_data:
                db.add(ModelPerformanceRecord(**p))

        # 5. Seed Threat Intelligence Records
        if db.query(ThreatIntelligence).count() == 0:
            threats = [
                {
                    "threat_id": "TI-AND-2026-001",
                    "malware_name": "Android.Ransom.WannaLocker.Gen",
                    "threat_category": "Crypto Ransomware",
                    "ioc_type": "Behavioral_Sequence",
                    "indicator_value": "Cipher.getInstance('AES/CBC/PKCS5Padding') + File.renameTo(*.wncry) + high_entropy_write",
                    "risk_score": 96.5,
                    "detection_patterns": [
                        "Mass file iteration in /sdcard/DCIM",
                        "AES key derivation via SecretKeySpec",
                        "Rapid creation of readme_for_decrypt.txt",
                        "Entropy jump above 7.82 on rewritten blocks"
                    ],
                    "reporting_client": "Marketplace B",
                    "validated": True,
                    "confidence": 0.97,
                    "model_version": "v1.0-GlobalFedAvg"
                },
                {
                    "threat_id": "TI-AND-2026-002",
                    "malware_name": "Android.Locker.Svpeng.Overlay",
                    "threat_category": "LockScreen Ransomware",
                    "ioc_type": "Intent_Permission_Abuse",
                    "indicator_value": "BIND_DEVICE_ADMIN + SYSTEM_ALERT_WINDOW + lockNow() + TYPE_APPLICATION_OVERLAY",
                    "risk_score": 93.0,
                    "detection_patterns": [
                        "Persistent top-level modal overlay blocking Home and Back buttons",
                        "Abuse of DevicePolicyManager to reset user lockscreen PIN",
                        "Demands cryptocurrency fine masquerading as federal police warning"
                    ],
                    "reporting_client": "Marketplace A",
                    "validated": True,
                    "confidence": 0.95,
                    "model_version": "v1.0-GlobalFedAvg"
                },
                {
                    "threat_id": "TI-AND-2026-003",
                    "malware_name": "Android.Ransom.SimpleLocker.Variant",
                    "threat_category": "Hybrid Crypto/Locker",
                    "ioc_type": "Network_TOR_Beacon",
                    "indicator_value": "POST /api/v1/keysync HTTP/1.1 to onion proxy gateway + XOR encrypted byte-stream",
                    "risk_score": 89.2,
                    "detection_patterns": [
                        "Background service communicating with onion proxy endpoints",
                        "Encryption of .pdf, .jpg, .docx using fixed 256-bit symmetric stream",
                        "SMS broadcasting to victim contacts upon lockscreen trigger"
                    ],
                    "reporting_client": "Marketplace D",
                    "validated": True,
                    "confidence": 0.93,
                    "model_version": "v1.0-GlobalFedAvg"
                },
                {
                    "threat_id": "TI-AND-2026-004",
                    "malware_name": "Android.FakeDefender.SLocker",
                    "threat_category": "Scareware Ransomware",
                    "ioc_type": "API_Pattern",
                    "indicator_value": "KILL_BACKGROUND_PROCESSES + WindowManager layout hijacking + fake antivirus scanner",
                    "risk_score": 84.8,
                    "detection_patterns": [
                        "Simulates fake scan reporting 48 critical virus infections",
                        "Freezes UI thread requesting $200 Google Play gift card redemption",
                        "Prevents package uninstallation via active window monitor"
                    ],
                    "reporting_client": "Marketplace E",
                    "validated": True,
                    "confidence": 0.91,
                    "model_version": "v1.0-GlobalFedAvg"
                },
                {
                    "threat_id": "TI-AND-2026-005",
                    "malware_name": "Android.Trojan.Banker.HydraLocker",
                    "threat_category": "Banking Trojan with Ransom Component",
                    "ioc_type": "Accessibility_Abuse",
                    "indicator_value": "AccessibilityService keylogger + fallback screen locker on admin removal attempt",
                    "risk_score": 92.4,
                    "detection_patterns": [
                        "Hijacks Android accessibility events to steal banking credentials",
                        "Detects uninstallation intent and triggers immediate lockscreen lockNow()",
                        "Encrypted C2 websocket telemetry over TLS port 8443"
                    ],
                    "reporting_client": "Marketplace C",
                    "validated": True,
                    "confidence": 0.94,
                    "model_version": "v1.0-GlobalFedAvg"
                }
            ]
            for t in threats:
                db.add(ThreatIntelligence(**t))
                
                # Add sharing history entry
                sharing = ThreatSharingHistory(
                    threat_id=t["threat_id"],
                    shared_by_client=t["reporting_client"],
                    recipient_clients=["Marketplace A", "Marketplace B", "Marketplace C", "Marketplace D", "Marketplace E"],
                    sharing_status="Validated & Broadcasted"
                )
                db.add(sharing)

        db.commit()
        print("Database successfully initialized and seeded with baseline security metrics.")
    except Exception as e:
        db.rollback()
        print(f"Error during database initialization: {e}")
        raise
    finally:
        db.close()

if __name__ == "__main__":
    init_database()
