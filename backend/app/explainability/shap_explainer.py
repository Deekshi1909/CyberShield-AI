"""Real SHAP Explainable AI engine for Random Forest intrusion predictions."""

from __future__ import annotations

from typing import Dict, List
import numpy as np
import pandas as pd
import shap

from app.ml.detector import IntrusionDetector, detector
from app.ml.feature_schema import CLASS_LABELS, FEATURE_COLUMNS, FEATURE_DISPLAY_NAMES


class ShapExplainerService:
    """Computes genuine TreeExplainer SHAP values for each model prediction."""

    def __init__(self, ids_detector: IntrusionDetector) -> None:
        self._detector = ids_detector
        self._explainer: shap.TreeExplainer | None = None

    def _ensure_explainer(self) -> None:
        self._detector.ensure_loaded()
        if self._explainer is None:
            rf_clf = self._detector.rf_pipeline.named_steps["classifier"]
            self._explainer = shap.TreeExplainer(rf_clf)

    def explain(
        self,
        features_df: pd.DataFrame,
        predicted_index: int,
        predicted_label: str,
        confidence: float,
        top_k: int = 8,
    ) -> Dict:
        self._ensure_explainer()
        preprocessor = self._detector.rf_pipeline[:-1]
        X_transformed = preprocessor.transform(features_df)
        raw_shap = self._explainer.shap_values(X_transformed)

        # Normalize SHAP output across SHAP versions:
        # Either list[n_classes] of (n_samples, n_features) or ndarray(n_samples, n_features, n_classes)
        if isinstance(raw_shap, list):
            class_shap = np.asarray(raw_shap[predicted_index][0], dtype=float)
        else:
            arr = np.asarray(raw_shap, dtype=float)
            if arr.ndim == 3:
                class_shap = arr[0, :, predicted_index]
            elif arr.ndim == 2:
                class_shap = arr[0, :]
            else:
                raise ValueError(f"Unexpected SHAP array shape: {arr.shape}")

        expected_val = self._explainer.expected_value
        if isinstance(expected_val, (list, np.ndarray)):
            base_value = float(np.asarray(expected_val).ravel()[predicted_index])
        else:
            base_value = float(expected_val)

        contributions: List[Dict] = []
        raw_row = features_df.iloc[0]
        for idx, col in enumerate(FEATURE_COLUMNS):
            val = float(class_shap[idx])
            contributions.append(
                {
                    "feature": col,
                    "display_name": FEATURE_DISPLAY_NAMES.get(col, col),
                    "feature_value": round(float(raw_row[col]), 4),
                    "shap_value": round(val, 6),
                    "abs_shap_value": round(abs(val), 6),
                    "direction": "POSITIVE" if val >= 0 else "NEGATIVE",
                }
            )

        contributions.sort(key=lambda item: item["abs_shap_value"], reverse=True)
        top_features = contributions[:top_k]

        positive_factors = [c for c in top_features if c["shap_value"] > 0][:4]
        negative_factors = [c for c in top_features if c["shap_value"] < 0][:4]

        pos_summary = ", ".join(
            f"{c['display_name']}={c['feature_value']:g} (+{c['shap_value']:.3f})"
            for c in positive_factors
        )
        summary_text = (
            f"Classified as {predicted_label} with {confidence * 100:.1f}% confidence. "
            f"Primary supporting drivers: {pos_summary or 'balanced baseline flow profile'}."
        )

        return {
            "predicted_label": predicted_label,
            "confidence": round(float(confidence), 4),
            "base_value": round(base_value, 6),
            "summary": summary_text,
            "top_features": top_features,
            "all_contributions": contributions,
            "positive_factors": positive_factors,
            "negative_factors": negative_factors,
            "explainer_type": "SHAP TreeExplainer (RandomForestClassifier)",
        }


shap_service = ShapExplainerService(detector)
