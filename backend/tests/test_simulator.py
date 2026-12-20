from app.simulator.traffic_simulator import (
    NetworkTrafficSimulator,
    TRAFFIC_CATEGORIES,
)


def test_simulator_generates_all_categories():
    sim = NetworkTrafficSimulator(seed=42)
    for category in TRAFFIC_CATEGORIES:
        rec = sim.generate_record(forced_scenario=category)
        assert rec["simulated_category"] == category
        assert rec["is_simulated"] is True
        assert rec["packet_count"] >= 1
        assert rec["flow_duration"] > 0
        assert rec["src_ip"] and rec["dst_ip"]
        assert 1 <= rec["dst_port"] <= 65535


def test_simulator_config_updates():
    sim = NetworkTrafficSimulator(seed=7)
    status = sim.update_config(interval_seconds=2.5, attack_probability=0.6, manual_scenario="DOS")
    assert status["interval_seconds"] == 2.5
    assert status["attack_probability"] == 0.6
    assert status["manual_scenario"] == "DOS"

    rec = sim.generate_record()
    assert rec["simulated_category"] == "DOS"
