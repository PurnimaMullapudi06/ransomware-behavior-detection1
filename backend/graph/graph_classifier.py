"""
Graph Neural Network (GCN) Classifier Module.
Implements spectral Graph Convolutional Network layers (Kipf & Welling formulation)
in PyTorch to classify Android application behavior call graphs.
"""

from typing import Dict, Any, List
import numpy as np
import torch
import torch.nn as nn
import networkx as nx
from app.graph.graph_builder import build_behavior_graph, extract_graph_topological_metrics
from app.core.config import settings

class GraphConvolutionLayer(nn.Module):
    """Spectral Graph Convolution Layer: H' = ReLU(D^(-1/2) * (A + I) * D^(-1/2) * H * W)."""
    def __init__(self, in_features: int, out_features: int):
        super(GraphConvolutionLayer, self).__init__()
        self.weight = nn.Parameter(torch.FloatTensor(in_features, out_features))
        self.bias = nn.Parameter(torch.FloatTensor(out_features))
        self.reset_parameters()

    def reset_parameters(self):
        nn.init.xavier_uniform_(self.weight)
        nn.init.zeros_(self.bias)

    def forward(self, x: torch.Tensor, adj: torch.Tensor) -> torch.Tensor:
        # Support = H * W
        support = torch.mm(x, self.weight)
        # Output = A_hat * Support + b
        output = torch.mm(adj, support) + self.bias
        return torch.relu(output)

class BehaviorGraphGCN(nn.Module):
    """
    Two-layer Graph Convolutional Network with Global Mean Pooling
    for classifying Android behavior call graphs into 4 malware categories.
    """
    def __init__(self, node_feat_dim: int = 16, hidden_dim: int = 32, num_classes: int = 4):
        super(BehaviorGraphGCN, self).__init__()
        self.gcn1 = GraphConvolutionLayer(node_feat_dim, hidden_dim)
        self.gcn2 = GraphConvolutionLayer(hidden_dim, hidden_dim)
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim, 16),
            nn.ReLU(),
            nn.Linear(16, num_classes)
        )

    def forward(self, x: torch.Tensor, adj: torch.Tensor) -> torch.Tensor:
        h1 = self.gcn1(x, adj)
        h2 = self.gcn2(h1, adj)
        # Global mean pooling across graph nodes
        graph_embedding = torch.mean(h2, dim=0, keepdim=True)
        return self.classifier(graph_embedding)

def normalize_adjacency_matrix(adj_matrix: np.ndarray) -> torch.Tensor:
    """Computes symmetrically normalized adjacency matrix with self-loops: D^(-0.5) * (A + I) * D^(-0.5)."""
    N = adj_matrix.shape[0]
    A_tilde = adj_matrix + np.eye(N)
    degrees = np.sum(A_tilde, axis=1)
    degrees[degrees == 0] = 1e-6
    d_inv_sqrt = np.power(degrees, -0.5)
    D_inv_sqrt = np.diag(d_inv_sqrt)
    A_hat = D_inv_sqrt.dot(A_tilde).dot(D_inv_sqrt)
    return torch.tensor(A_hat, dtype=torch.float32)

def evaluate_graph_classification(
    graph: nx.DiGraph,
    feature_vector: List[float]
) -> Dict[str, Any]:
    """
    Executes GCN forward pass over the provided behavior graph.
    Returns predicted class, confidence, and topological metrics.
    """
    metrics = extract_graph_topological_metrics(graph)
    N = max(1, graph.number_of_nodes())

    # Build node features from graph structure and vector
    adj = nx.to_numpy_array(graph) if N > 0 else np.zeros((1, 1))
    if adj.shape[0] == 0:
        adj = np.eye(1)

    adj_tensor = normalize_adjacency_matrix(adj)

    # 16-dim node feature matrix
    node_feats = np.zeros((N, 16), dtype=np.float32)
    # Seed node features from first 16 dimensions of behavioral vector
    seed_feats = np.array(feature_vector[:16], dtype=np.float32)
    for i in range(N):
        node_feats[i] = seed_feats * ((i + 1) / N)

    x_tensor = torch.tensor(node_feats, dtype=torch.float32)

    model = BehaviorGraphGCN(node_feat_dim=16, hidden_dim=32, num_classes=4)
    model.eval()

    with torch.no_grad():
        out = model(x_tensor, adj_tensor)
        probs = torch.softmax(out, dim=1).numpy()[0]
        pred_idx = int(np.argmax(probs))

    return {
        "graph_nodes": metrics["num_nodes"],
        "graph_edges": metrics["num_edges"],
        "graph_density": metrics["density"],
        "hub_node": metrics["hub_node"],
        "predicted_class": settings.CLASSES[pred_idx],
        "confidence": round(float(probs[pred_idx]), 4),
        "class_probabilities": {
            cls_name: round(float(p), 4) for cls_name, p in zip(settings.CLASSES, probs)
        }
    }
