"""
Federated Learning API Endpoints.
Coordinates simulated marketplace client rounds, parameter aggregation via FedAvg,
retrieves round convergence telemetry, and tracks privacy boundaries.
"""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import MarketplaceClient, FederatedRound, ModelPerformanceRecord
from app.schemas.schemas import (
    FederatedStartRequest, FederatedStatusResponse,
    MarketplaceClientSchema, FederatedRoundResponse
)
from app.federated.training import federated_manager

router = APIRouter(prefix="/federated", tags=["Federated Learning"])

@router.post("/start")
def start_federated_training(
    request: FederatedStartRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """
    Initiates collaborative Federated Learning rounds across the 5 marketplace clients.
    Uses FedAvg aggregation. Raw datasets and APKs never leave the simulated client boundaries.
    """
    if federated_manager.is_training:
        raise HTTPException(status_code=400, detail="Federated training is already currently executing.")

    # Run in background task or immediately if 1-3 rounds
    background_tasks.add_task(
        federated_manager.run_federated_rounds,
        num_rounds=request.rounds,
        distribution_mode=request.distribution_mode,
        local_epochs=request.local_epochs,
        lr=request.learning_rate,
        selected_clients=request.participating_clients
    )

    return {
        "message": f"Successfully initiated {request.rounds} rounds of Federated Learning with {request.distribution_mode} distribution.",
        "aggregation_strategy": request.strategy,
        "rounds": request.rounds,
        "distribution_mode": request.distribution_mode
    }

@router.get("/status", response_model=FederatedStatusResponse)
def get_federated_status():
    """Retrieves live status, current round progress, and round history metrics."""
    return federated_manager.get_status()

@router.get("/clients", response_model=List[MarketplaceClientSchema])
def get_marketplace_clients(db: Session = Depends(get_db)):
    """Retrieves the five simulated participating Android marketplace clients and their local stats."""
    return db.query(MarketplaceClient).all()

@router.get("/rounds", response_model=List[FederatedRoundResponse])
def get_federated_rounds_history(db: Session = Depends(get_db)):
    """Retrieves all completed federated aggregation rounds with loss and accuracy curves."""
    return db.query(FederatedRound).order_by(FederatedRound.round_number.asc()).all()

@router.get("/performance")
def get_federated_performance_comparison(db: Session = Depends(get_db)):
    """
    Returns comparative evaluation metrics:
    Centralized vs. Local Client Models vs. Federated Global Model (IID & Non-IID).
    """
    records = db.query(ModelPerformanceRecord).all()
    return [
        {
            "model_type": r.model_type,
            "algorithm": r.algorithm,
            "dataset_distribution": r.dataset_distribution,
            "accuracy": r.accuracy,
            "precision": r.precision,
            "recall": r.recall,
            "f1_score": r.f1_score,
            "auc_roc": r.auc_roc,
            "confusion_matrix": r.confusion_matrix
        }
        for r in records
    ]
