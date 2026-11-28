"""
SQLAlchemy ORM Database Models.
Covers: Users, APK Uploads, Extracted Features, Behavior Analysis,
Classification Results, Marketplace Clients, Federated Rounds,
Model Performance, Threat Intelligence, Sharing History, and Reports.
"""

from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, Text, DateTime, ForeignKey, JSON
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, index=True, nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(50), default="analyst")  # admin, analyst, marketplace_operator
    organization = Column(String(150), default="Android Security Research Lab")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class APKUpload(Base):
    __tablename__ = "apk_uploads"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    file_path = Column(String(500), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    sha256 = Column(String(64), unique=True, index=True, nullable=False)
    package_name = Column(String(255), nullable=True)
    app_label = Column(String(255), nullable=True)
    target_sdk = Column(Integer, nullable=True)
    status = Column(String(50), default="pending")  # pending, analyzed, failed
    uploaded_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    analysis = relationship("AnalysisRecord", back_populates="apk", uselist=False, cascade="all, delete-orphan")
    reports = relationship("ReportRecord", back_populates="apk", cascade="all, delete-orphan")

class AnalysisRecord(Base):
    __tablename__ = "analysis_records"

    id = Column(Integer, primary_key=True, index=True)
    apk_id = Column(Integer, ForeignKey("apk_uploads.id"), nullable=False, unique=True)
    
    # Static Analysis Data
    permissions = Column(JSON, default=list)
    sensitive_apis = Column(JSON, default=list)
    activities = Column(JSON, default=list)
    services = Column(JSON, default=list)
    receivers = Column(JSON, default=list)
    dex_classes_count = Column(Integer, default=0)

    # Dynamic / Behavioral Telemetry Data
    dynamic_indicators = Column(JSON, default=dict)
    system_call_patterns = Column(JSON, default=dict)
    file_access_patterns = Column(JSON, default=dict)
    encryption_activity = Column(JSON, default=dict)
    network_traffic = Column(JSON, default=dict)

    # Risk & Classification Results
    risk_score = Column(Float, default=0.0)  # 0 to 100
    classification = Column(String(50), default="Benign")  # Benign, Ransomware, Other Malware, Suspicious
    confidence = Column(Float, default=0.0)  # 0.0 to 1.0
    model_version = Column(String(50), default="v1.0-GlobalFedAvg")
    suspicious_indicators = Column(JSON, default=list)
    mitre_techniques = Column(JSON, default=list)
    analysis_type = Column(String(50), default="Static + Simulated Dynamic Telemetry")

    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationship
    apk = relationship("APKUpload", back_populates="analysis")

class MarketplaceClient(Base):
    __tablename__ = "marketplace_clients"

    id = Column(Integer, primary_key=True, index=True)
    client_id = Column(String(50), unique=True, index=True, nullable=False)
    name = Column(String(100), nullable=False)
    organization = Column(String(200), nullable=False)
    status = Column(String(50), default="Active")  # Active, Training, Offline, Synchronizing
    dataset_size = Column(Integer, default=1000)
    benign_count = Column(Integer, default=500)
    ransomware_count = Column(Integer, default=250)
    other_malware_count = Column(Integer, default=250)
    distribution_type = Column(String(50), default="IID")  # IID or Non-IID
    last_accuracy = Column(Float, default=0.0)
    last_loss = Column(Float, default=0.0)
    last_round_participated = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class FederatedRound(Base):
    __tablename__ = "federated_rounds"

    id = Column(Integer, primary_key=True, index=True)
    round_number = Column(Integer, nullable=False, unique=True, index=True)
    participating_clients = Column(JSON, default=list)  # list of client_ids
    aggregation_strategy = Column(String(50), default="FedAvg")
    global_accuracy = Column(Float, default=0.0)
    global_loss = Column(Float, default=0.0)
    precision = Column(Float, default=0.0)
    recall = Column(Float, default=0.0)
    f1_score = Column(Float, default=0.0)
    model_weights_hash = Column(String(64), nullable=True)
    duration_seconds = Column(Float, default=0.0)
    distribution_mode = Column(String(50), default="IID")
    created_at = Column(DateTime, default=datetime.utcnow)

class ModelPerformanceRecord(Base):
    __tablename__ = "model_performance_records"

    id = Column(Integer, primary_key=True, index=True)
    model_type = Column(String(50), nullable=False)  # Centralized, Federated_Global, Local_Client_1, etc.
    algorithm = Column(String(100), nullable=False)  # FedAvg-MLP, Random Forest, SVM, Decision Tree, Extra Trees, GCN
    dataset_distribution = Column(String(50), default="IID")
    accuracy = Column(Float, nullable=False)
    precision = Column(Float, nullable=False)
    recall = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    auc_roc = Column(Float, default=0.0)
    confusion_matrix = Column(JSON, default=list)
    recorded_at = Column(DateTime, default=datetime.utcnow)

class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    threat_id = Column(String(50), unique=True, index=True, nullable=False)
    malware_name = Column(String(150), nullable=False)
    threat_category = Column(String(100), nullable=False)  # LockScreen Ransomware, Crypto Ransomware, FakeDefender, etc.
    ioc_type = Column(String(50), nullable=False)  # Behavioral_Pattern, API_Sequence, Network_Beacon, Package_Pattern
    indicator_value = Column(Text, nullable=False)
    risk_score = Column(Float, default=85.0)
    detection_patterns = Column(JSON, default=list)
    reporting_client = Column(String(100), nullable=False)
    validated = Column(Boolean, default=True)
    confidence = Column(Float, default=0.92)
    model_version = Column(String(50), default="v1.0-GlobalFedAvg")
    created_at = Column(DateTime, default=datetime.utcnow)

class ThreatSharingHistory(Base):
    __tablename__ = "threat_sharing_history"

    id = Column(Integer, primary_key=True, index=True)
    threat_id = Column(String(50), ForeignKey("threat_intelligence.threat_id"), nullable=False)
    shared_by_client = Column(String(50), nullable=False)
    recipient_clients = Column(JSON, default=list)
    sharing_status = Column(String(50), default="Verified & Disseminated")
    timestamp = Column(DateTime, default=datetime.utcnow)

class ReportRecord(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    report_uuid = Column(String(64), unique=True, index=True, nullable=False)
    apk_id = Column(Integer, ForeignKey("apk_uploads.id"), nullable=True)
    title = Column(String(255), nullable=False)
    generated_by = Column(String(100), default="Automated Threat Analysis Engine")
    file_path = Column(String(500), nullable=False)
    risk_score = Column(Float, default=0.0)
    classification = Column(String(50), default="Unknown")
    summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationship
    apk = relationship("APKUpload", back_populates="reports")
