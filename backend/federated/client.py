"""
Federated Learning Client for Simulated Android Marketplaces.
Implements Flower NumPyClient interface with local dataset training and weight updates.
Guarantees privacy: Raw APKs and datasets remain strictly localized on the client.
"""

from typing import List, Dict, Tuple, Any
import numpy as np
try:
    import flwr as flwr
    from flwr.common import NDArrays, Scalar
    _NumPyClientBase = flwr.client.NumPyClient
except ImportError:
    NDArrays = List[np.ndarray]
    Scalar = Any
    class _NumPyClientBase:
        pass

from app.ml.classifier import RansomwareDetectionMLP, train_local_model, evaluate_nn_model
from datasets.dataset_loader import load_marketplace_client_data

class MarketplaceFlowerClient(_NumPyClientBase):
    """
    Simulates an individual Android Application Marketplace participating in Federated Learning.
    Each client owns a local, isolated dataset representing its private store catalog.
    """
    def __init__(self, client_id: str, client_name: str, distribution_mode: str = "IID"):
        self.client_id = client_id
        self.client_name = client_name
        self.distribution_mode = distribution_mode
        self.model = RansomwareDetectionMLP(input_dim=35, num_classes=4)

        # Load isolated local dataset
        self.X_train, self.y_train, self.X_val, self.y_val = load_marketplace_client_data(client_id)
        self.num_samples = len(self.X_train)

    def get_parameters(self, config: Dict[str, Scalar]) -> NDArrays:
        """Returns local model weights to the federated coordinator."""
        return self.model.get_weights()

    def fit(self, parameters: NDArrays, config: Dict[str, Scalar]) -> Tuple[NDArrays, int, Dict[str, Scalar]]:
        """
        Receives global weights, applies them locally, executes local epochs,
        and returns updated weights without exposing raw application telemetry.
        """
        self.model.set_weights(parameters)

        epochs = int(config.get("local_epochs", 2))
        batch_size = int(config.get("batch_size", 32))
        lr = float(config.get("lr", 0.01))

        # Local private model training
        loss, accuracy = train_local_model(
            self.model, self.X_train, self.y_train,
            epochs=epochs, batch_size=batch_size, lr=lr
        )

        metrics = {
            "client_id": self.client_id,
            "client_name": self.client_name,
            "train_loss": float(loss),
            "train_accuracy": float(accuracy),
            "num_samples": self.num_samples
        }

        # Return updated parameters and sample count
        return self.model.get_weights(), self.num_samples, metrics

    def evaluate(self, parameters: NDArrays, config: Dict[str, Scalar]) -> Tuple[float, int, Dict[str, Scalar]]:
        """Evaluates received parameters on client's local validation set."""
        self.model.set_weights(parameters)
        eval_metrics = evaluate_nn_model(self.model, self.X_val, self.y_val)

        return (
            float(eval_metrics["loss"]),
            len(self.X_val),
            {
                "accuracy": float(eval_metrics["accuracy"]),
                "precision": float(eval_metrics["precision"]),
                "recall": float(eval_metrics["recall"]),
                "f1_score": float(eval_metrics["f1_score"])
            }
        )
