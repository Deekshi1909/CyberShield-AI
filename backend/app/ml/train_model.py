"""Train and evaluate Random Forest (primary) and XGBoost (comparison) IDS models on CICIDS2017."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from app.config import settings
from app.ml.feature_schema import CLASS_LABELS, FEATURE_COLUMNS


def compute_false_positive_rate(cm: np.ndarray, benign_idx: int = 0) -> Dict[str, float]:
    """Compute overall BENIGN->Attack false positive rate and per-class FPR."""
    total_benign = int(cm[benign_idx].sum())
    benign_false_alarms = int(total_benign - cm[benign_idx, benign_idx])
    benign_fpr = float(benign_false_alarms / total_benign) if total_benign > 0 else 0.0

    per_class_fpr: Dict[str, float] = {}
    total_all = int(cm.sum())
    for idx, label in enumerate(CLASS_LABELS):
        fp = int(cm[:, idx].sum() - cm[idx, idx])
        tn = int(total_all - cm[idx, :].sum() - cm[:, idx].sum() + cm[idx, idx])
        denom = fp + tn
        per_class_fpr[label] = round(float(fp / denom) if denom > 0 else 0.0, 6)

    return {
        "overall_fpr": round(benign_fpr, 6),
        "per_class_fpr": per_class_fpr,
    }


def oversample_minority_train_split(
    X_train: pd.DataFrame, y_train: np.ndarray, min_samples: int = 400, seed: int = 42
) -> Tuple[pd.DataFrame, np.ndarray]:
    """Strictly on the training split only, bootstrap minority classes with tiny 1% jitter
    so rare CICIDS2017 classes (like SQL Injection with ~17 train rows) are well-learned
    without touching or leaking into the held-out test set.
    """
    rng = np.random.default_rng(seed)
    X_parts = [X_train.reset_index(drop=True)]
    y_parts = [y_train]

    feature_stds = X_train.std(numeric_only=True).replace(0, 1.0).fillna(1.0).to_numpy()

    for cls_idx in np.unique(y_train):
        mask = y_train == cls_idx
        count = int(mask.sum())
        if count < min_samples:
            needed = min_samples - count
            cls_X = X_train.iloc[mask].to_numpy(dtype=float)
            chosen_indices = rng.integers(0, count, size=needed)
            sampled = cls_X[chosen_indices]
            noise = rng.normal(loc=0.0, scale=0.015 * feature_stds, size=sampled.shape)
            jittered = np.maximum(0.0, sampled + noise)
            # Keep port numbers exact integers from real samples
            jittered[:, 0] = cls_X[chosen_indices, 0]
            X_parts.append(pd.DataFrame(jittered, columns=FEATURE_COLUMNS))
            y_parts.append(np.full(needed, cls_idx, dtype=y_train.dtype))

    X_aug = pd.concat(X_parts, ignore_index=True)
    y_aug = np.concatenate(y_parts)
    perm = rng.permutation(len(y_aug))
    return X_aug.iloc[perm].reset_index(drop=True), y_aug[perm]


def evaluate_model(model, X_test: pd.DataFrame, y_test: np.ndarray) -> Dict:
    y_pred = model.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    p_w, r_w, f1_w, _ = precision_recall_fscore_support(
        y_test, y_pred, average="weighted", zero_division=0
    )
    p_m, r_m, f1_m, _ = precision_recall_fscore_support(
        y_test, y_pred, average="macro", zero_division=0
    )
    cm = confusion_matrix(y_test, y_pred, labels=list(range(len(CLASS_LABELS))))
    fpr_info = compute_false_positive_rate(cm, benign_idx=0)
    cls_report = classification_report(
        y_test,
        y_pred,
        labels=list(range(len(CLASS_LABELS))),
        target_names=CLASS_LABELS,
        output_dict=True,
        zero_division=0,
    )

    return {
        "accuracy": round(acc, 4),
        "precision_weighted": round(float(p_w), 4),
        "recall_weighted": round(float(r_w), 4),
        "f1_weighted": round(float(f1_w), 4),
        "precision_macro": round(float(p_m), 4),
        "recall_macro": round(float(r_m), 4),
        "f1_macro": round(float(f1_m), 4),
        "false_positive_rate": fpr_info["overall_fpr"],
        "per_class_fpr": fpr_info["per_class_fpr"],
        "confusion_matrix": cm.tolist(),
        "classification_report": cls_report,
    }


def train_and_save(dataset_path: Path | None = None, model_dir: Path | None = None) -> Dict:
    dataset_file = dataset_path or (settings.resolved_dataset_dir / "cicids2017_cybershield.csv")
    if not dataset_file.exists():
        raise FileNotFoundError(
            f"Dataset not found at {dataset_file}. Run app.ml.prepare_dataset first."
        )

    out_dir = model_dir or settings.resolved_model_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(dataset_file)
    label_to_idx = {label: idx for idx, label in enumerate(CLASS_LABELS)}
    df = df[df["target"].isin(label_to_idx)].copy()

    X = df[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan)
    y = df["target"].map(label_to_idx).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    X_train_bal, y_train_bal = oversample_minority_train_split(X_train, y_train, min_samples=400)

    rf_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=180,
                    max_depth=18,
                    min_samples_leaf=2,
                    class_weight="balanced_subsample",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )

    xgb_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            (
                "classifier",
                XGBClassifier(
                    n_estimators=180,
                    max_depth=7,
                    learning_rate=0.1,
                    subsample=0.85,
                    colsample_bytree=0.85,
                    random_state=42,
                    eval_metric="mlogloss",
                    n_jobs=-1,
                ),
            ),
        ]
    )

    print(f"[Train] Fitting RandomForest on {len(X_train_bal)} training samples...")
    rf_pipeline.fit(X_train_bal, y_train_bal)
    rf_metrics = evaluate_model(rf_pipeline, X_test, y_test)
    print(
        f"[Eval] RandomForest -> Accuracy: {rf_metrics['accuracy']:.4f}, "
        f"F1(weighted): {rf_metrics['f1_weighted']:.4f}, FPR: {rf_metrics['false_positive_rate']:.6f}"
    )

    print(f"[Train] Fitting XGBoost on {len(X_train_bal)} training samples...")
    xgb_pipeline.fit(X_train_bal, y_train_bal)
    xgb_metrics = evaluate_model(xgb_pipeline, X_test, y_test)
    print(
        f"[Eval] XGBoost      -> Accuracy: {xgb_metrics['accuracy']:.4f}, "
        f"F1(weighted): {xgb_metrics['f1_weighted']:.4f}, FPR: {xgb_metrics['false_positive_rate']:.6f}"
    )

    rf_path = out_dir / "rf_pipeline.joblib"
    xgb_path = out_dir / "xgb_pipeline.joblib"
    joblib.dump(rf_pipeline, rf_path)
    joblib.dump(xgb_pipeline, xgb_path)

    test_dist = {CLASS_LABELS[int(k)]: int(v) for k, v in zip(*np.unique(y_test, return_counts=True))}
    train_dist = {CLASS_LABELS[int(k)]: int(v) for k, v in zip(*np.unique(y_train, return_counts=True))}

    metadata = {
        "dataset": "CICIDS2017 (c01dsnap/CIC-IDS2017)",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "primary_model": "RandomForestClassifier",
        "comparison_model": "XGBClassifier",
        "class_labels": CLASS_LABELS,
        "feature_columns": FEATURE_COLUMNS,
        "total_samples": int(len(df)),
        "train_samples_original": int(len(X_train)),
        "train_samples_balanced": int(len(X_train_bal)),
        "test_samples": int(len(X_test)),
        "train_distribution": train_dist,
        "test_distribution": test_dist,
        "models": {
            "random_forest": rf_metrics,
            "xgboost": xgb_metrics,
        },
    }

    meta_path = out_dir / "model_metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"[Train] Saved pipelines and metadata to {out_dir}")
    return metadata


if __name__ == "__main__":
    train_and_save()
