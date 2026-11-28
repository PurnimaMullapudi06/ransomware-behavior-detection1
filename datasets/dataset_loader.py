"""
Dataset Loader Utility for Centralized, Local, and Federated Training.
Loads partitioned CSV datasets and returns standardized NumPy arrays.
Uses pandas when available and falls back to Python's built-in csv module.
"""

import csv
from typing import Tuple
import numpy as np
from app.core.config import settings

try:
    import pandas as pd
    PANDAS_AVAILABLE = True
except ImportError:
    PANDAS_AVAILABLE = False


def _read_csv_xy(csv_path) -> Tuple[np.ndarray, np.ndarray]:
    if PANDAS_AVAILABLE:
        df = pd.read_csv(csv_path)
        X = df.drop(columns=["label"]).values.astype(np.float32)
        y = df["label"].values.astype(np.int64)
        return X, y

    with open(csv_path, "r", newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader)
        label_idx = header.index("label")
        rows_x, rows_y = [], []
        for row in reader:
            if not row:
                continue
            rows_y.append(int(float(row[label_idx])))
            rows_x.append([float(v) for i, v in enumerate(row) if i != label_idx])
    return np.array(rows_x, dtype=np.float32), np.array(rows_y, dtype=np.int64)


def ensure_datasets_exist():
    """Checks whether dataset files exist, generating them automatically if missing."""
    master_path = settings.DATASETS_DIR / "processed" / "master_centralized_dataset.csv"
    if not master_path.exists():
        from datasets.dataset_generator import build_all_marketplace_datasets
        build_all_marketplace_datasets()


def load_centralized_data() -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Loads master centralized dataset and returns (X_train, y_train, X_test, y_test)."""
    ensure_datasets_exist()
    master_path = settings.DATASETS_DIR / "processed" / "master_centralized_dataset.csv"
    eval_path = settings.DATASETS_DIR / "processed" / "global_evaluation_test_set.csv"

    X_train, y_train = _read_csv_xy(master_path)
    X_test, y_test = _read_csv_xy(eval_path)
    return X_train, y_train, X_test, y_test


def load_marketplace_client_data(client_id: str) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Loads local training data for a designated simulated marketplace client."""
    ensure_datasets_exist()
    client_mapping = {
        "client_1": "marketplace_a",
        "client_2": "marketplace_b",
        "client_3": "marketplace_c",
        "client_4": "marketplace_d",
        "client_5": "marketplace_e"
    }

    dir_name = client_mapping.get(client_id, "marketplace_a")
    client_csv = settings.DATASETS_DIR / "marketplaces" / dir_name / "local_dataset.csv"
    X_all, y_all = _read_csv_xy(client_csv)

    split_idx = int(len(X_all) * 0.8)
    return X_all[:split_idx], y_all[:split_idx], X_all[split_idx:], y_all[split_idx:]


def get_feature_names() -> list:
    """Returns the ordered list of 35 behavioral feature names."""
    from datasets.dataset_generator import FEATURE_COLUMNS
    return FEATURE_COLUMNS
