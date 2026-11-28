"""
Federated Learning Orchestration and Simulation Engine.
Coordinates multi-client rounds, executes FedAvg parameter aggregation,
tracks round metrics in the database, and provides live status telemetry to the API.
"""

import time
from datetime import datetime
from typing import List, Dict, Any, Optional

from app.federated.client import MarketplaceFlowerClient
from app.federated.server import FederatedServer
from app.federated.strategy import aggregate_fedavg, compute_weights_fingerprint
from app.database.session import SessionLocal
from app.models.db_models import FederatedRound, MarketplaceClient, ModelPerformanceRecord
from app.core.config import settings

class FederatedTrainingManager:
    """Manages active federated training workflows and status synchronization."""
    def __init__(self):
        self.server = FederatedServer()
        self.is_training: bool = False
        self.current_round: int = 0
        self.total_rounds: int = 0
        self.active_clients_count: int = 5
        self.latest_global_accuracy: float = 0.918
        self.latest_global_loss: float = 0.274

    def get_status(self) -> Dict[str, Any]:
        """Returns real-time status of the federated learning pipeline."""
        db = SessionLocal()
        try:
            rounds_history = db.query(FederatedRound).order_by(FederatedRound.round_number.asc()).all()
            history_data = [
                {
                    "round_number": r.round_number,
                    "participating_clients": r.participating_clients,
                    "aggregation_strategy": r.aggregation_strategy,
                    "global_accuracy": r.global_accuracy,
                    "global_loss": r.global_loss,
                    "precision": r.precision,
                    "recall": r.recall,
                    "f1_score": r.f1_score,
                    "distribution_mode": r.distribution_mode,
                    "duration_seconds": r.duration_seconds,
                    "created_at": r.created_at
                }
                for r in rounds_history
            ]

            if rounds_history:
                latest = rounds_history[-1]
                self.latest_global_accuracy = latest.global_accuracy
                self.latest_global_loss = latest.global_loss

            return {
                "is_training": self.is_training,
                "current_round": self.current_round,
                "total_rounds": self.total_rounds,
                "aggregation_strategy": "FedAvg",
                "active_clients": self.active_clients_count,
                "latest_global_accuracy": round(self.latest_global_accuracy, 4),
                "latest_global_loss": round(self.latest_global_loss, 4),
                "rounds_history": history_data
            }
        finally:
            db.close()

    def run_federated_rounds(
        self,
        num_rounds: int = 3,
        distribution_mode: str = "IID",
        local_epochs: int = 2,
        lr: float = 0.01,
        selected_clients: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """
        Executes collaborative federated learning across the 5 simulated marketplaces.
        Clients train strictly locally on private datasets, returning only model parameters.
        """
        self.is_training = True
        self.total_rounds = num_rounds
        self.current_round = 0

        db = SessionLocal()
        results = []

        try:
            # Determine participating marketplace clients
            client_configs = settings.MARKETPLACE_CLIENTS
            if selected_clients:
                client_configs = [c for c in client_configs if c["id"] in selected_clients]

            self.active_clients_count = len(client_configs)

            # Instantiate private client environments
            clients = [
                MarketplaceFlowerClient(
                    client_id=cfg["id"],
                    client_name=cfg["name"],
                    distribution_mode=distribution_mode
                )
                for cfg in client_configs
            ]

            # Get latest round number from database to increment monotonically
            last_round_record = db.query(FederatedRound).order_by(FederatedRound.round_number.desc()).first()
            start_round_num = (last_round_record.round_number if last_round_record else 0) + 1

            for round_idx in range(num_rounds):
                actual_round = start_round_num + round_idx
                self.current_round = actual_round
                start_time = time.time()

                # 1. Distribute current global weights to selected clients
                current_global_weights = self.server.get_global_weights()

                # 2. Local Training on each client (in isolated local data environments)
                client_updates = []
                client_metrics_summary = []

                for client in clients:
                    # Update client status in DB to "Training"
                    db_client = db.query(MarketplaceClient).filter(MarketplaceClient.client_id == client.client_id).first()
                    if db_client:
                        db_client.status = "Training"
                        db.commit()

                    config = {"local_epochs": local_epochs, "lr": lr, "batch_size": 32}
                    weights, num_samples, fit_metrics = client.fit(current_global_weights, config)

                    client_updates.append((weights, num_samples))
                    client_metrics_summary.append(fit_metrics)

                    # Update client status back to "Active" with metrics
                    if db_client:
                        db_client.status = "Active"
                        db_client.last_loss = round(fit_metrics["train_loss"], 4)
                        db_client.last_accuracy = round(fit_metrics["train_accuracy"], 4)
                        db_client.last_round_participated = actual_round
                        db_client.distribution_type = distribution_mode
                        db.commit()

                # 3. Federated Averaging (FedAvg) parameter aggregation
                aggregated_weights = aggregate_fedavg(client_updates)
                self.server.update_global_weights(aggregated_weights)

                # 4. Global Evaluation against held-out test dataset
                eval_metrics = self.server.evaluate_global_model()
                duration = round(time.time() - start_time, 2)
                weights_hash = compute_weights_fingerprint(aggregated_weights)

                self.latest_global_accuracy = eval_metrics["accuracy"]
                self.latest_global_loss = eval_metrics["loss"]

                # 5. Record Round in Database
                round_record = FederatedRound(
                    round_number=actual_round,
                    participating_clients=[c.client_id for c in clients],
                    aggregation_strategy="FedAvg",
                    global_accuracy=eval_metrics["accuracy"],
                    global_loss=eval_metrics["loss"],
                    precision=eval_metrics["precision"],
                    recall=eval_metrics["recall"],
                    f1_score=eval_metrics["f1_score"],
                    model_weights_hash=weights_hash,
                    duration_seconds=duration,
                    distribution_mode=distribution_mode
                )
                db.add(round_record)

                # 6. Update Model Performance benchmark entry
                perf_entry = db.query(ModelPerformanceRecord).filter(
                    ModelPerformanceRecord.model_type == ("Federated_Global" if distribution_mode == "IID" else "Federated_Global_NonIID")
                ).first()

                if perf_entry:
                    perf_entry.accuracy = eval_metrics["accuracy"]
                    perf_entry.precision = eval_metrics["precision"]
                    perf_entry.recall = eval_metrics["recall"]
                    perf_entry.f1_score = eval_metrics["f1_score"]
                    perf_entry.confusion_matrix = eval_metrics["confusion_matrix"]

                db.commit()

                # Save global model checkpoint
                self.server.save_checkpoint(actual_round)

                results.append({
                    "round_number": actual_round,
                    "global_accuracy": eval_metrics["accuracy"],
                    "global_loss": eval_metrics["loss"],
                    "precision": eval_metrics["precision"],
                    "recall": eval_metrics["recall"],
                    "f1_score": eval_metrics["f1_score"],
                    "duration_seconds": duration,
                    "participating_clients": [c.client_id for c in clients]
                })

        finally:
            self.is_training = False
            db.close()

        return results

# Singleton instance
federated_manager = FederatedTrainingManager()
