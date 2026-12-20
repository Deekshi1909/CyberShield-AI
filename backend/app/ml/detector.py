"""Runtime ML Intrusion Detection Engine loading saved Random Forest and XGBoost pipelines."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Optional

import joblib
import numpy as np

from app.config import settings
from app.ml.feature_schema import CLASS_LABELS, FEATURE_COLUMNS, extract_features_from_record


class IntrusionDetector:
    def __init__(self, model_dir: Optional[Path] = None) -> None:
        self.model_dir = Path(model_dir) if model_dir else settings.resolved_model_dir
        self.rf_pipeline = None
        self.xgb_pipeline = None
        self.metadata: Dict = {}
        self.loaded = False

    def load(self) -> None:
        rf_path = self.model_dir / "rf_pipeline.joblib"
        xgb_path = self.model_dir / "xgb_pipeline.joblib"
        meta_path = self.model_dir / "model_metadata.json"

        if not rf_path.exists():
            raise FileNotFoundError(
                f"Trained model not found at {rf_path}. Run python -m app.ml.train_model first."
            )

        self.rf_pipeline = joblib.load(rf_path)
        if xgb_path.exists():
            self.xgb_pipeline = joblib.load(xgb_path)
        if meta_path.exists():
            self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        self.loaded = True

    def ensure_loaded(self) -> None:
        if not self.loaded:
            self.load()

    def predict(self, record: Dict) -> Dict:
        """Predict traffic class and probabilities from a network flow record."""
        self.ensure_loaded()
        features_df = extract_features_from_record(record)

        rf_probs = self.rf_pipeline.predict_proba(features_df)[0]
        pred_idx = int(np.argmax(rf_probs))
        predicted_label = CLASS_LABELS[pred_idx]
        confidence = float(rf_probs[pred_idx])

        prob_map = {
            CLASS_LABELS[i]: round(float(rf_probs[i]), 4)
            for i in range(len(CLASS_LABELS))
        }

        xgb_prediction = None
        xgb_confidence = None
        if self.xgb_pipeline is not None:
            xgb_probs = self.xgb_pipeline.predict_proba(features_df)[0]
            xgb_idx = int(np.argmax(xgb_probs))
            xgb_prediction = CLASS_LABELS[xgb_idx]
            xgb_confidence = round(float(xgb_probs[xgb_idx]), 4)

        return {
            "predicted_label": predicted_label,
            "predicted_index": pred_idx,
            "is_attack": predicted_label != "BENIGN",
            "confidence": round(confidence, 4),
            "class_probabilities": prob_map,
            "xgb_prediction": xgb_prediction,
            "xgb_confidence": xgb_confidence,
            "features_df": features_df,
            "feature_values": {
                col: round(float(features_df.iloc[0][col]), 4)
                for col in FEATURE_COLUMNS
            },
        }

    def get_model_metrics(self) -> Dict:
        self.ensure_loaded()
        return self.metadata


detector = IntrusionDetector()
