from app.explainability.shap_explainer import shap_service
from app.ml.detector import detector
from app.simulator.traffic_simulator import NetworkTrafficSimulator, TRAFFIC_CATEGORIES


def test_detector_and_shap_all_categories():
    detector.load()
    sim = NetworkTrafficSimulator(seed=101)
    for category in TRAFFIC_CATEGORIES:
        rec = sim.generate_record(forced_scenario=category)
        pred = detector.predict(rec)
        assert pred["predicted_label"] == category
        assert 0.0 <= pred["confidence"] <= 1.0
        assert sum(pred["class_probabilities"].values()) > 0.99

        exp = shap_service.explain(
            features_df=pred["features_df"],
            predicted_index=pred["predicted_index"],
            predicted_label=pred["predicted_label"],
            confidence=pred["confidence"],
        )
        assert exp["predicted_label"] == category
        assert len(exp["top_features"]) == 8
        assert any(abs(f["shap_value"]) > 0 for f in exp["top_features"])
