"""
Data Preprocessing and Feature Vectorization Pipeline.
Handles numerical scaling, feature alignment, and telemetry vector formatting.
"""

from typing import List, Dict, Any, Tuple
import numpy as np
from sklearn.preprocessing import StandardScaler

from app.core.config import settings

class FeaturePreprocessor:
    """Preprocesses and normalizes 35-dimensional Android behavioral feature vectors."""
    def __init__(self):
        self.scaler = StandardScaler()
        self.is_fitted = False

    def fit(self, X: np.ndarray):
        """Fits StandardScaler on feature matrix."""
        self.scaler.fit(X)
        self.is_fitted = True

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Applies normalization transform."""
        if not self.is_fitted:
            return X
        return self.scaler.transform(X)

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        self.fit(X)
        return self.transform(X)

def normalize_feature_vector(raw_features: List[float]) -> np.ndarray:
    """Converts a raw feature list to standardized NumPy float32 format."""
    arr = np.array(raw_features, dtype=np.float32)
    # Clip any out-of-range values
    return np.clip(arr, 0.0, 1.0)
