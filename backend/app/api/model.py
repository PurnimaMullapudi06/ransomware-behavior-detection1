"""
Machine Learning Model Management API Endpoints.
Provides training triggers for baseline classifiers and global federated neural networks,
performance metrics comparison, and inference predictions.
"""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import ModelPerformanceRecord, AnalysisRecord, APKUpload
from app.schemas.schemas import ModelPerformanceResponse
from app.ml.baseline_models import train_and_evaluate_baselines
from app.ml.classifier import predict_single_sample, RansomwareDetectionMLP
from app.analysis.behavior_analysis import extract_ml_feature_vector
from app.core.config import settings
from datasets.dataset_loader import load_centralized_data

router = APIRouter(prefix="/model", tags=["Machine Learning"])

@router.post("/train")
def train_models(
    model_family: str = "baselines",  # "baselines" or "centralized_nn"
    background_tasks: BackgroundTasks = None,
    db: Session = Depends(get_db)
):
    """
    Triggers automated model training.
    Trains Random Forest, Extra Trees, Decision Tree, and SVM on centralized dataset.
    """
    try:
        results = train_and_evaluate_baselines()
        return {
            "message": "Baseline models successfully trained and evaluated.",
            "models_trained": list(results.keys()),
            "evaluation_metrics": results
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Training failure: {str(e)}")

@router.get("/performance", response_model=List[ModelPerformanceResponse])
def get_model_performance(db: Session = Depends(get_db)):
    """Retrieves all evaluated model performance metrics and confusion matrices."""
    return db.query(ModelPerformanceRecord).all()

@router.get("/predict/{id}")
def predict_apk_classification(id: int, db: Session = Depends(get_db)):
    """Executes global neural network inference on an uploaded and analyzed APK."""
    analysis = db.query(AnalysisRecord).filter(AnalysisRecord.apk_id == id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis record not found for this APK ID.")

    apk = db.query(APKUpload).filter(APKUpload.id == id).first()

    # Reconstruct 35-dim feature vector
    vector = extract_ml_feature_vector(
        analysis.permissions or [],
        analysis.sensitive_apis or [],
        analysis.dynamic_indicators or {},
        analysis.network_traffic or {}
    )

    # Use global federated model
    from app.federated.training import federated_manager
    res = predict_single_sample(federated_manager.server.global_model, vector)

    return {
        "apk_id": id,
        "package_name": apk.package_name,
        "predicted_class": res["classification"],
        "confidence": res["confidence"],
        "class_probabilities": res["class_probabilities"],
        "model_version": "Global-FedAvg-MultiLayerNet"
    }
