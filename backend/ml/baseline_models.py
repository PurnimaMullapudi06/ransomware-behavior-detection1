"""
Baseline Machine Learning Classifiers.
Implements Random Forest, Extra Trees, Decision Tree, and Support Vector Machine (SVM).
Includes automated training, metric evaluation, model persistence, and database recording.
"""

import os
from pathlib import Path
from typing import Dict, Any
import numpy as np
try:
    import joblib
    from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.svm import SVC
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

from app.core.config import settings
from app.ml.evaluation import evaluate_predictions
from datasets.dataset_loader import load_centralized_data
from app.database.session import SessionLocal
from app.models.db_models import ModelPerformanceRecord

def get_models() -> Dict[str, Any]:
    """Returns initialized scikit-learn baseline model instances."""
    if not SKLEARN_AVAILABLE:
        raise RuntimeError("scikit-learn is not installed in this lightweight serverless environment.")
    return {
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            min_samples_split=4,
            random_state=42,
            n_jobs=-1
        ),
        "Extra Trees": ExtraTreesClassifier(
            n_estimators=100,
            max_depth=15,
            min_samples_split=4,
            random_state=42,
            n_jobs=-1
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=12,
            min_samples_split=6,
            random_state=42
        ),
        "Support Vector Machine": SVC(
            kernel="rbf",
            C=1.5,
            probability=True,
            random_state=42
        )
    }

def train_and_evaluate_baselines() -> Dict[str, Any]:
    """
    Trains all baseline models on the centralized dataset, saves the models,
    evaluates performance, and logs records to the database.
    """
    X_train, y_train, X_test, y_test = load_centralized_data()
    models = get_models()
    results = {}
    db = SessionLocal()

    models_dir = settings.MODELS_DIR
    models_dir.mkdir(parents=True, exist_ok=True)

    try:
        for name, clf in models.items():
            print(f"Training Baseline Model: {name}...")
            clf.fit(X_train, y_train)

            # Predict and evaluate
            y_pred = clf.predict(X_test)
            y_prob = clf.predict_proba(X_test) if hasattr(clf, "predict_proba") else None
            metrics = evaluate_predictions(y_test, y_pred, y_prob)

            # Save model to disk
            safe_name = name.lower().replace(" ", "_")
            model_file = models_dir / f"{safe_name}_model.pkl"
            joblib.dump(clf, model_file)

            # Save / update in database
            perf_record = db.query(ModelPerformanceRecord).filter(
                ModelPerformanceRecord.algorithm == name,
                ModelPerformanceRecord.model_type == "Centralized"
            ).first()

            if not perf_record:
                perf_record = ModelPerformanceRecord(
                    model_type="Centralized",
                    algorithm=name,
                    dataset_distribution="Centralized Master Dataset",
                    accuracy=metrics["accuracy"],
                    precision=metrics["precision"],
                    recall=metrics["recall"],
                    f1_score=metrics["f1_score"],
                    auc_roc=metrics["auc_roc"],
                    confusion_matrix=metrics["confusion_matrix"]
                )
                db.add(perf_record)
            else:
                perf_record.accuracy = metrics["accuracy"]
                perf_record.precision = metrics["precision"]
                perf_record.recall = metrics["recall"]
                perf_record.f1_score = metrics["f1_score"]
                perf_record.auc_roc = metrics["auc_roc"]
                perf_record.confusion_matrix = metrics["confusion_matrix"]

            results[name] = metrics

        db.commit()
    except Exception as e:
        db.rollback()
        raise e
    finally:
        db.close()

    return results

def load_baseline_model(model_name: str = "random_forest"):
    """Loads a pre-trained baseline classifier from disk."""
    model_file = settings.MODELS_DIR / f"{model_name}_model.pkl"
    if model_file.exists():
        return joblib.load(model_file)
    return None

if __name__ == "__main__":
    train_and_evaluate_baselines()
