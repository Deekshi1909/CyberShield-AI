import time
from scapy.all import IP, TCP, UDP

from app.sensor.packet_capture import (
    CapturedPacket,
    NetworkPacketSensor,
    get_capture_capabilities,
    list_network_interfaces,
    parse_ipv4_packet_bytes,
    scapy_packet_to_captured,
)


def test_interface_discovery_and_capabilities():
    ifaces = list_network_interfaces()
    assert len(ifaces) >= 1
    assert any(i["ip"] == "127.0.0.1" for i in ifaces)

    caps = get_capture_capabilities()
    assert "scapy_available" in caps
    assert "npcap_installed" in caps
    assert "is_admin" in caps
    assert "live_capture_ready" in caps


def test_raw_bytes_and_scapy_packet_parsing():
    raw_scapy = IP(src="10.55.32.50", dst="10.55.32.209", id=1234) / TCP(
        sport=54321, dport=8001, flags="S", window=64240, seq=9001
    ) / b"GET / HTTP/1.1\r\n"
    parsed_scapy = scapy_packet_to_captured(raw_scapy)
    assert parsed_scapy is not None
    assert parsed_scapy.src_ip == "10.55.32.50"
    assert parsed_scapy.dst_ip == "10.55.32.209"
    assert parsed_scapy.dst_port == 8001
    assert parsed_scapy.syn_flag == 1
    assert parsed_scapy.tcp_window == 64240
    assert parsed_scapy.payload_len == len(b"GET / HTTP/1.1\r\n")

    parsed_bytes = parse_ipv4_packet_bytes(bytes(raw_scapy), timestamp=1700000000.0)
    assert parsed_bytes is not None
    assert parsed_bytes.src_ip == "10.55.32.50"
    assert parsed_bytes.dst_port == 8001
    assert parsed_bytes.payload_len == len(b"GET / HTTP/1.1\r\n")
    assert parsed_bytes.tcp_window == 64240

    udp_pkt = IP(src="10.55.32.50", dst="10.55.32.209") / UDP(sport=44444, dport=53) / b"dns"
    parsed_udp = parse_ipv4_packet_bytes(bytes(udp_pkt))
    assert parsed_udp is not None
    assert parsed_udp.protocol == "UDP"
    assert parsed_udp.tcp_window is None


def test_packet_filtering_and_deduplication():
    received = []
    sensor = NetworkPacketSensor(on_packet=received.append)
    sensor.interface_ip = "10.55.32.209"

    now = time.time()
    pkt_valid = CapturedPacket(
        timestamp=now,
        src_ip="10.55.32.50",
        dst_ip="10.55.32.209",
        src_port=50000,
        dst_port=8001,
        protocol="TCP",
        total_len=60,
        payload_len=0,
        syn_flag=1,
        tcp_window=64240,
        ip_id=77,
        seq_num=100,
    )
    pkt_other_host = CapturedPacket(
        timestamp=now,
        src_ip="10.55.32.50",
        dst_ip="10.55.32.99",
        src_port=50001,
        dst_port=80,
        protocol="TCP",
        total_len=60,
        payload_len=0,
    )
    pkt_internal_db = CapturedPacket(
        timestamp=now,
        src_ip="10.55.32.209",
        dst_ip="10.55.32.209",
        src_port=51234,
        dst_port=5432,
        protocol="TCP",
        total_len=60,
        payload_len=0,
    )

    assert sensor.ingest_packet(pkt_valid) is True
    assert sensor.ingest_packet(pkt_valid) is False  # duplicate dropped
    assert sensor.ingest_packet(pkt_other_host) is False  # not Device 1
    assert sensor.ingest_packet(pkt_internal_db) is False  # ignored internal DB port
    assert len(received) == 1
    assert sensor.duplicates_dropped == 1
    assert sensor.packets_matched == 1
