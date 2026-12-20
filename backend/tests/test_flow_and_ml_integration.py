import time
from app.explainability.shap_explainer import shap_service
from app.ml.detector import detector
from app.sensor.flow_aggregator import BidirectionalFlowAggregator
from app.sensor.packet_capture import CapturedPacket


def test_flow_aggregation_and_existing_ml_pipeline():
    detector.load()
    agg = BidirectionalFlowAggregator(
        idle_timeout_sec=1.0,
        active_timeout_sec=4.0,
        port_scan_threshold=6,
        dos_flow_rate_threshold=15,
    )
    target_ip = "10.55.32.209"
    base_ts = time.time()

    # 1. Normal bidirectional HTTP flow
    pkts_normal = [
        CapturedPacket(base_ts, "10.55.32.50", target_ip, 52001, 80, "TCP", 60, 0, syn_flag=1, tcp_window=64240),
        CapturedPacket(base_ts + 0.002, target_ip, "10.55.32.50", 80, 52001, "TCP", 60, 0, syn_flag=1, ack_flag=1, tcp_window=65535),
        CapturedPacket(base_ts + 0.004, "10.55.32.50", target_ip, 52001, 80, "TCP", 140, 88, psh_flag=1, ack_flag=1, tcp_window=64240),
        CapturedPacket(base_ts + 0.012, target_ip, "10.55.32.50", 80, 52001, "TCP", 260, 208, psh_flag=1, ack_flag=1, tcp_window=65535),
        CapturedPacket(base_ts + 0.020, "10.55.32.50", target_ip, 52001, 80, "TCP", 52, 0, fin_flag=1, ack_flag=1, tcp_window=64240),
    ]
    normal_flows = []
    for p in pkts_normal:
        normal_flows.extend(agg.add_packet(p, target_ip=target_ip))
    assert len(normal_flows) == 1
    nf = normal_flows[0]
    assert nf["fwd_packets"] == 3
    assert nf["bwd_packets"] == 2
    assert nf["evidence_source"] == "PACKET_CAPTURE"
    assert nf["is_simulated"] is False

    pred_norm = detector.predict(nf)
    exp_norm = shap_service.explain(
        pred_norm["features_df"], pred_norm["predicted_index"], pred_norm["predicted_label"], pred_norm["confidence"]
    )
    print(f"\n[ML on Real Normal HTTP Flow] pred={pred_norm['predicted_label']} conf={pred_norm['confidence']}")
    assert len(exp_norm["top_features"]) == 8

    # 2. Port scan across 8 distinct ports
    scan_flows = []
    for idx, port in enumerate([21, 22, 80, 443, 445, 3306, 5432, 8080]):
        t = base_ts + 1.0 + idx * 0.05
        scan_flows.extend(
            agg.add_packet(
                CapturedPacket(t, "10.55.32.50", target_ip, 53000 + idx, port, "TCP", 60, 0, syn_flag=1, tcp_window=1024),
                target_ip=target_ip,
            )
        )
        scan_flows.extend(
            agg.add_packet(
                CapturedPacket(t + 0.001, target_ip, "10.55.32.50", port, 53000 + idx, "TCP", 40, 0, rst_flag=1, ack_flag=1, tcp_window=0),
                target_ip=target_ip,
            )
        )
    assert len(scan_flows) == 8
    last_scan = scan_flows[-1]
    pred_scan = detector.predict(last_scan)
    print(
        f"[ML on Real PortScan Flow] pred={pred_scan['predicted_label']} conf={pred_scan['confidence']} | "
        f"flow_indicators={last_scan['flow_derived_evidence']['indicators']}"
    )
    assert any(ind["category"] == "PORT SCAN" for ind in last_scan["flow_derived_evidence"]["indicators"])

    # 3. UDP flow with missing TCP window (tests NaN handling without inventing values)
    udp_flows = []
    agg.add_packet(CapturedPacket(base_ts + 3.0, "10.55.32.50", target_ip, 54000, 53, "UDP", 72, 44), target_ip=target_ip)
    udp_flows.extend(agg.flush_expired(now=base_ts + 6.0))
    assert len(udp_flows) == 1
    assert udp_flows[0]["init_win_bytes_fwd"] is None
    pred_udp = detector.predict(udp_flows[0])
    assert pred_udp["predicted_label"] in ("BENIGN", "PORT SCAN", "BRUTE FORCE", "SQL INJECTION", "DOS")
