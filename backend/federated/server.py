"""
Federated Learning Server Coordinator.
Manages global model state, parameter distribution, and evaluation against held-out test data.
"""

from pathlib import Path
from typing import Dict, Any, List, Optional
import numpy as np
try:
    import torch
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False

from app.core.config import settings
from app.ml.classifier import RansomwareDetectionMLP, evaluate_nn_model
from datasets.dataset_loader import load_centralized_data

class FederatedServer:
    """Coordinates federated learning cycles and maintains the authoritative global model."""
    def __init__(self):
        self.global_model = RansomwareDetectionMLP(input_dim=35, num_classes=4)
        self.current_round = 0
        self.weights_history: List[List[np.ndarray]] = []

        # Load held-out evaluation test set
        _, _, self.X_test, self.y_test = load_centralized_data()

    def get_global_weights(self) -> List[np.ndarray]:
        """Returns current global model weights."""
        return self.global_model.get_weights()

    def update_global_weights(self, new_weights: List[np.ndarray]):
        """Updates global model with newly aggregated parameters."""
        self.global_model.set_weights(new_weights)
        self.weights_history.append(new_weights)

    def evaluate_global_model(self) -> Dict[str, Any]:
        """Evaluates global model on the global held-out evaluation dataset."""
        return evaluate_nn_model(self.global_model, self.X_test, self.y_test)

    def save_checkpoint(self, round_num: int, filename: Optional[str] = None):
        """Saves global model state dict and NumPy weights to disk."""
        target_dir = settings.MODELS_DIR
        target_dir.mkdir(parents=True, exist_ok=True)

        pt_file = target_dir / (filename or f"global_fedavg_round_{round_num}.pt")
        latest_file = target_dir / "global_fedavg_model.pt"

        if TORCH_AVAILABLE:
            torch.save(self.global_model.state_dict(), pt_file)
            torch.save(self.global_model.state_dict(), latest_file)
        else:
            np.savez(str(pt_file) + ".npz", *self.global_model.get_weights())
            np.savez(str(latest_file) + ".npz", *self.global_model.get_weights())

    def load_checkpoint(self, filepath: Path):
        """Loads a pre-trained global model checkpoint from disk."""
        if filepath.exists() and TORCH_AVAILABLE:
            state = torch.load(filepath)
            self.global_model.load_state_dict(state)
