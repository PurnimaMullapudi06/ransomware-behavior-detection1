"""
Pydantic Data Schemas for API Request/Response validation.
"""

from typing import List, Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, EmailStr, Field

# User & Auth
class UserRegister(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(..., min_length=6)
    organization: Optional[str] = "Marketplace Security Center"
    role: Optional[str] = "analyst"

class UserLogin(BaseModel):
    username: str
    password: str

class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    role: str
    organization: str
    created_at: datetime

    class Config:
        from_attributes = True

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse

# APK & Analysis
class APKUploadResponse(BaseModel):
    id: int
    filename: str
    file_size_bytes: int
    sha256: str
    package_name: Optional[str] = None
    app_label: Optional[str] = None
    status: str
    uploaded_at: datetime

    class Config:
        from_attributes = True

class AnalysisResultResponse(BaseModel):
    id: int
    apk_id: int
    package_name: Optional[str] = None
    app_label: Optional[str] = None
    target_sdk: Optional[int] = None
    sha256: Optional[str] = None
    dex_classes_count: Optional[int] = 0
    risk_score: float
    classification: str
    confidence: float
    model_version: str
    permissions: List[str] = []
    sensitive_apis: List[str] = []
    suspicious_indicators: List[str] = []
    mitre_techniques: List[str] = []
    system_call_patterns: Dict[str, Any] = {}
    file_access_patterns: Dict[str, Any] = {}
    encryption_activity: Dict[str, Any] = {}
    network_traffic: Dict[str, Any] = {}
    analysis_type: str
    report_id: Optional[int] = None
    report_uuid: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True

class BehaviorAnalyzeRequest(BaseModel):
    apk_id: Optional[int] = None
    simulate_dynamic: bool = True
    package_name: Optional[str] = None
    permissions: Optional[List[str]] = None
    api_calls: Optional[List[str]] = None

# Federated Learning
class MarketplaceClientSchema(BaseModel):
    client_id: str
    name: str
    organization: str
    status: str
    dataset_size: int
    benign_count: int
    ransomware_count: int
    other_malware_count: int
    distribution_type: str
    last_accuracy: float
    last_loss: float
    last_round_participated: int

    class Config:
        from_attributes = True

class FederatedStartRequest(BaseModel):
    rounds: int = Field(default=3, ge=1, le=20)
    distribution_mode: str = Field(default="IID", pattern="^(IID|Non-IID)$")  
    strategy: str = Field(default="FedAvg")
    participating_clients: Optional[List[str]] = None
    local_epochs: int = Field(default=2, ge=1, le=10)
    learning_rate: float = Field(default=0.01, ge=0.0001, le=0.1)

class FederatedRoundResponse(BaseModel):
    round_number: int
    participating_clients: List[str]
    aggregation_strategy: str
    global_accuracy: float
    global_loss: float
    precision: float
    recall: float
    f1_score: float
    distribution_mode: str
    duration_seconds: float
    created_at: datetime

    class Config:
        from_attributes = True

class FederatedStatusResponse(BaseModel):
    is_training: bool
    current_round: int
    total_rounds: int
    aggregation_strategy: str
    active_clients: int
    latest_global_accuracy: float
    latest_global_loss: float
    rounds_history: List[FederatedRoundResponse] = []

# Threat Intelligence
class ThreatIntelligenceCreate(BaseModel):
    malware_name: str
    threat_category: str
    ioc_type: str
    indicator_value: str
    risk_score: float = Field(default=80.0, ge=0.0, le=100.0)
    detection_patterns: List[str] = []
    reporting_client: str

class ThreatIntelligenceResponse(BaseModel):
    id: int
    threat_id: str
    malware_name: str
    threat_category: str
    ioc_type: str
    indicator_value: str
    risk_score: float
    detection_patterns: List[str]
    reporting_client: str
    validated: bool
    confidence: float
    model_version: str
    created_at: datetime

    class Config:
        from_attributes = True

# Model Performance
class ModelPerformanceResponse(BaseModel):
    model_type: str
    algorithm: str
    dataset_distribution: str
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    auc_roc: float
    confusion_matrix: List[List[int]]

    class Config:
        from_attributes = True

# Reports
class ReportResponse(BaseModel):
    id: int
    report_uuid: str
    title: str
    apk_id: Optional[int]
    file_path: str
    risk_score: float
    classification: str
    summary: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True
