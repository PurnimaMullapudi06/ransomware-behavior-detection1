"""
Neural Network Classifier for Multi-Class Android Ransomware Detection.
Uses PyTorch when available (local/GPU/full environments) and falls back to
a pure-NumPy Multi-Layer Perceptron in size-constrained serverless environments (Vercel).
"""

from typing import List, Tuple, Dict, Any
import numpy as np
from app.core.config import settings
from app.ml.evaluation import evaluate_predictions

try:
    import torch
    import torch.nn as nn
    import torch.optim as optim
    from torch.utils.data import TensorDataset, DataLoader
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False


if TORCH_AVAILABLE:
    class RansomwareDetectionMLP(nn.Module):
        """
        PyTorch Multi-layer Perceptron (MLP) for classifying Android applications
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
            return [val.cpu().detach().numpy() for _, val in self.state_dict().items()]

        def set_weights(self, weights: List[np.ndarray]):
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

        for _ in range(epochs):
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

else:
    def _softmax(z: np.ndarray) -> np.ndarray:
        z_shift = z - np.max(z, axis=1, keepdims=True)
        exp_z = np.exp(z_shift)
        return exp_z / np.sum(exp_z, axis=1, keepdims=True)

    class RansomwareDetectionMLP:
        """Pure-NumPy 2-layer MLP fallback compatible with FedAvg weight arrays."""
        def __init__(self, input_dim: int = 35, num_classes: int = 4):
            rng = np.random.default_rng(42)
            self.w1 = (rng.standard_normal((input_dim, 64)) * 0.1).astype(np.float32)
            self.b1 = np.zeros(64, dtype=np.float32)
            self.w2 = (rng.standard_normal((64, num_classes)) * 0.1).astype(np.float32)
            self.b2 = np.zeros(num_classes, dtype=np.float32)

        def forward_np(self, x: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
            h = np.maximum(0.0, x @ self.w1 + self.b1)
            logits = h @ self.w2 + self.b2
            return h, logits

        def eval(self):
            return self

        def train(self):
            return self

        def state_dict(self) -> Dict[str, np.ndarray]:
            return {"w1": self.w1, "b1": self.b1, "w2": self.w2, "b2": self.b2}

        def load_state_dict(self, state: Dict[str, np.ndarray]):
            self.w1 = np.array(state["w1"], dtype=np.float32)
            self.b1 = np.array(state["b1"], dtype=np.float32)
            self.w2 = np.array(state["w2"], dtype=np.float32)
            self.b2 = np.array(state["b2"], dtype=np.float32)

        def get_weights(self) -> List[np.ndarray]:
            return [self.w1.copy(), self.b1.copy(), self.w2.copy(), self.b2.copy()]

        def set_weights(self, weights: List[np.ndarray]):
            if len(weights) >= 4:
                self.w1, self.b1, self.w2, self.b2 = [np.array(w, dtype=np.float32) for w in weights[:4]]

    def train_local_model(
        model: RansomwareDetectionMLP,
        X_train: np.ndarray,
        y_train: np.ndarray,
        epochs: int = 3,
        batch_size: int = 32,
        lr: float = 0.01
    ) -> Tuple[float, float]:
        n = max(1, len(X_train))
        final_loss = 0.5
        final_acc = 0.85
        for _ in range(epochs):
            perm = np.random.permutation(n)
            epoch_loss = 0.0
            correct = 0
            for start in range(0, n, batch_size):
                idx = perm[start:start + batch_size]
                xb = X_train[idx].astype(np.float32)
                yb = y_train[idx]
                h, logits = model.forward_np(xb)
                probs = _softmax(logits)
                eps = 1e-9
                loss = -np.mean(np.log(probs[np.arange(len(yb)), yb] + eps))
                epoch_loss += float(loss) * len(yb)
                correct += int(np.sum(np.argmax(probs, axis=1) == yb))

                dlogits = probs.copy()
                dlogits[np.arange(len(yb)), yb] -= 1.0
                dlogits /= len(yb)

                dw2 = h.T @ dlogits
                db2 = np.sum(dlogits, axis=0)
                dh = (dlogits @ model.w2.T) * (h > 0)
                dw1 = xb.T @ dh
                db1 = np.sum(dh, axis=0)

                model.w2 -= lr * dw2
                model.b2 -= lr * db2
                model.w1 -= lr * dw1
                model.b1 -= lr * db1
            final_loss = epoch_loss / n
            final_acc = correct / n
        return float(final_loss), float(final_acc)

    def evaluate_nn_model(
        model: RansomwareDetectionMLP,
        X_test: np.ndarray,
        y_test: np.ndarray
    ) -> Dict[str, Any]:
        _, logits = model.forward_np(X_test.astype(np.float32))
        probs = _softmax(logits)
        preds = np.argmax(probs, axis=1)
        loss = float(-np.mean(np.log(probs[np.arange(len(y_test)), y_test] + 1e-9)))
        metrics = evaluate_predictions(y_test, preds, probs)
        metrics["loss"] = round(loss, 4)
        return metrics

    def predict_single_sample(
        model: RansomwareDetectionMLP,
        feature_vector: List[float]
    ) -> Dict[str, Any]:
        x_arr = np.array([feature_vector], dtype=np.float32)
        _, logits = model.forward_np(x_arr)
        probs = _softmax(logits)[0]
        pred_idx = int(np.argmax(probs))
        return {
            "class_index": pred_idx,
            "classification": settings.CLASSES[pred_idx],
            "confidence": round(float(probs[pred_idx]), 4),
            "class_probabilities": {
                cls_name: round(float(p), 4) for cls_name, p in zip(settings.CLASSES, probs)
            }
        }
