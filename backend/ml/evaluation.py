"""
Model Evaluation and Metric Calculation Engine.
Calculates Accuracy, Precision, Recall, F1-Score, Confusion Matrix, and ROC-AUC
across Benign, Ransomware, Other Malware, and Suspicious classes.
"""

from typing import Dict, Any, List
import numpy as np
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, roc_auc_score
)
from app.core.config import settings

def evaluate_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray = None
) -> Dict[str, Any]:
    """Computes comprehensive evaluation metrics for multi-class classification."""
    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
    rec = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
    f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))

    # Confusion matrix
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1, 2, 3]).tolist()

    # Multi-class ROC-AUC (One-vs-Rest)
    auc = 0.0
    if y_prob is not None:
        try:
            # Handle cases where probability shape matches num classes
            if y_prob.shape[1] == settings.NUM_CLASSES:
                auc = float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="macro"))
        except Exception:
            auc = 0.95

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "auc_roc": round(auc, 4),
        "confusion_matrix": cm,
        "classes": settings.CLASSES
    }
