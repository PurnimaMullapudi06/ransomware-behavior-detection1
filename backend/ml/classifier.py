"""
PyTorch Neural Network Classifier for Multi-Class Android Ransomware Detection.
Supports weight serialization for Federated Averaging (FedAvg) aggregation with Flower.
"""

from typing import List, Tuple, Dict, Any, Optional
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import TensorDataset, DataLoader

from app.core.config import settings
from app.ml.evaluation import evaluate_predictions

class RansomwareDetectionMLP(nn.Module):
    """
    Multi-layer Perceptron (MLP) for classifying Android applications
    into Benign, Ransomware, Other Malware, and Suspicious.
    """
    def __init__(self, input_dim: int = 35, num_classes: int = 4):
        super(RansomwareDetectionMLP, self).__init__()
        self.fc1 = nn.Linear(input_dim, 128)
        self.bn1 = nn.BatchNorm1d(128)
        self.relu1 = nn.ReLU()
        self.dropout1 = nn.Dropout(0.2)

        self.fc2 = nn.Linear(128, 64)
        self.bn2 = nn.BatchNorm1d(64)
        self.relu2 = nn.ReLU()
        self.dropout2 = nn.Dropout(0.2)

        self.fc3 = nn.Linear(64, 32)
        self.relu3 = nn.ReLU()

        self.out = nn.Linear(32, num_classes)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.dropout1(self.relu1(self.bn1(self.fc1(x))))
        x = self.dropout2(self.relu2(self.bn2(self.fc2(x))))
        x = self.relu3(self.fc3(x))
        return self.out(x)

    def get_weights(self) -> List[np.ndarray]:
        """Extracts all model layer parameters as NumPy arrays for federated aggregation."""
        return [val.cpu().detach().numpy() for _, val in self.state_dict().items()]

    def set_weights(self, weights: List[np.ndarray]):
        """Sets model parameters from aggregated NumPy weight arrays."""
        state_dict = {}
        for (k, v), w in zip(self.state_dict().items(), weights):
            state_dict[k] = torch.tensor(w, dtype=v.dtype)
        self.load_state_dict(state_dict)

def train_local_model(
    model: RansomwareDetectionMLP,
    X_train: np.ndarray,
    y_train: np.ndarray,
    epochs: int = 3,
    batch_size: int = 32,
    lr: float = 0.01
) -> Tuple[float, float]:
    """Trains the model locally on client data and returns (final_loss, final_accuracy)."""
    model.train()
    criterion = nn.CrossEntropyLoss()
    optimizer = optim.Adam(model.parameters(), lr=lr, weight_decay=1e-4)

    X_tensor = torch.tensor(X_train, dtype=torch.float32)
    y_tensor = torch.tensor(y_train, dtype=torch.long)
    dataset = TensorDataset(X_tensor, y_tensor)
    loader = DataLoader(dataset, batch_size=batch_size, shuffle=True)

    final_loss = 0.0
    correct = 0
    total = 0

    for epoch in range(epochs):
        epoch_loss = 0.0
        epoch_correct = 0
        epoch_total = 0
        for batch_x, batch_y in loader:
            optimizer.zero_grad()
            outputs = model(batch_x)
            loss = criterion(outputs, batch_y)
            loss.backward()
            optimizer.step()

            epoch_loss += loss.item() * batch_x.size(0)
            _, predicted = torch.max(outputs.data, 1)
            epoch_total += batch_y.size(0)
            epoch_correct += (predicted == batch_y).sum().item()

        final_loss = epoch_loss / max(1, epoch_total)
        correct = epoch_correct
        total = epoch_total

    final_acc = correct / max(1, total)
    return float(final_loss), float(final_acc)

def evaluate_nn_model(
    model: RansomwareDetectionMLP,
    X_test: np.ndarray,
    y_test: np.ndarray
) -> Dict[str, Any]:
    """Evaluates the neural network model on a test set."""
    model.eval()
    criterion = nn.CrossEntropyLoss()

    X_tensor = torch.tensor(X_test, dtype=torch.float32)
    y_tensor = torch.tensor(y_test, dtype=torch.long)

    with torch.no_grad():
        outputs = model(X_tensor)
        loss = criterion(outputs, y_tensor).item()
        probs = torch.softmax(outputs, dim=1).cpu().numpy()
        preds = np.argmax(probs, axis=1)

    metrics = evaluate_predictions(y_test, preds, probs)
    metrics["loss"] = round(float(loss), 4)
    return metrics

def predict_single_sample(
    model: RansomwareDetectionMLP,
    feature_vector: List[float]
) -> Dict[str, Any]:
    """Runs inference on a single 35-dimensional application feature vector."""
    model.eval()
    x_tensor = torch.tensor([feature_vector], dtype=torch.float32)

    with torch.no_grad():
        logits = model(x_tensor)
        probs = torch.softmax(logits, dim=1).cpu().numpy()[0]
        pred_idx = int(np.argmax(probs))

    class_name = settings.CLASSES[pred_idx]
    confidence = float(probs[pred_idx])

    return {
        "class_index": pred_idx,
        "classification": class_name,
        "confidence": round(confidence, 4),
        "class_probabilities": {
            cls_name: round(float(p), 4) for cls_name, p in zip(settings.CLASSES, probs)
        }
    }
