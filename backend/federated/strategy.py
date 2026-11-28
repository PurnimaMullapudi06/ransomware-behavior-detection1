"""
Federated Averaging (FedAvg) Aggregation Strategy.
Implements parameter aggregation weighted by client local dataset size,
verifies parameter integrity, and manages model weight checkpoints.
"""

from typing import List, Tuple, Dict, Any, Optional
import hashlib
import numpy as np
try:
    from flwr.common import NDArrays, Parameters, Scalar
except ImportError:
    NDArrays = List[np.ndarray]
    Parameters = Any
    Scalar = Any

def aggregate_fedavg(results: List[Tuple[NDArrays, int]]) -> NDArrays:
    """
    Standard Federated Averaging (McMahan et al.):
    Computes sample-weighted average of model parameters: w = sum(n_k / n * w_k).
    """
    if not results:
        return []

    # Calculate total samples across participating clients
    total_samples = sum(num_samples for _, num_samples in results)
    if total_samples == 0:
        return results[0][0]

    # Initialize zero arrays matching shapes of first client's parameters
    first_weights = results[0][0]
    weighted_weights = [np.zeros_like(w, dtype=np.float32) for w in first_weights]

    for client_weights, num_samples in results:
        weight_factor = num_samples / total_samples
        for i, layer_weights in enumerate(client_weights):
            weighted_weights[i] += layer_weights * weight_factor

    return weighted_weights

def compute_weights_fingerprint(weights: NDArrays) -> str:
    """Generates a cryptographic SHA256 digest of model weights for version control."""
    hasher = hashlib.sha256()
    for w in weights:
        hasher.update(w.tobytes())
    return hasher.hexdigest()[:16]
