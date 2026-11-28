"""
Dataset Loader Utility for Centralized, Local, and Federated Training.
Loads partitioned CSV datasets and returns standardized NumPy arrays or PyTorch DataLoaders.
"""

import os
from pathlib import Path
from typing import Tuple, Dict, Any, Optional
import pandas as pd
import numpy as np
from app.core.config import settings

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

    train_df = pd.read_csv(master_path)
    test_df = pd.read_csv(eval_path)

    X_train = train_df.drop(columns=["label"]).values.astype(np.float32)
    y_train = train_df["label"].values.astype(np.int64)

    X_test = test_df.drop(columns=["label"]).values.astype(np.float32)
    y_test = test_df["label"].values.astype(np.int64)

    return X_train, y_train, X_test, y_test

def load_marketplace_client_data(client_id: str) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """
    Loads local training data for a designated simulated marketplace client.
    Client IDs: client_1 (Marketplace A), client_2 (Marketplace B), etc.
    """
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
    eval_path = settings.DATASETS_DIR / "processed" / "global_evaluation_test_set.csv"

    df = pd.read_csv(client_csv)
    test_df = pd.read_csv(eval_path)

    # 80/20 train/val split within local client dataset
    split_idx = int(len(df) * 0.8)
    train_slice = df.iloc[:split_idx]
    val_slice = df.iloc[split_idx:]

    X_train = train_slice.drop(columns=["label"]).values.astype(np.float32)
    y_train = train_slice["label"].values.astype(np.int64)

    X_val = val_slice.drop(columns=["label"]).values.astype(np.float32)
    y_val = val_slice["label"].values.astype(np.int64)

    return X_train, y_train, X_val, y_val

def get_feature_names() -> list:
    """Returns the ordered list of 35 behavioral feature names."""
    from datasets.dataset_generator import FEATURE_COLUMNS
    return FEATURE_COLUMNS
