"""
tests/test_network_collector.py -- Unit tests for offline network collector.
Verifies PCAP/PCAPNG parsing via dpkt, flow aggregation, per-packet mode,
PSH/URG TCP flags, filename collision prevention, and malformed capture resilience.
"""
import os
import shutil
import tempfile
from pathlib import Path
import pytest
from collectors.network_collector import (
    NetworkCollector,
    _parse_pcap_dpkt,
    _tcp_flags_str,
)


@pytest.fixture
def network_samples_dir():
    return Path(__file__).resolve().parent.parent / "test_data" / "network_samples"


def test_parse_valid_synthetic_pcap(network_samples_dir):
    """Test dpkt extracts expected packet metadata from generated PCAP."""
    pcap_path = str(network_samples_dir / "sample_traffic.pcap")
    assert os.path.exists(pcap_path), "sample_traffic.pcap must exist"

    packets = list(_parse_pcap_dpkt(pcap_path))
    assert len(packets) == 5

    dns_pkt = packets[0]
    assert dns_pkt["protocol"] == "UDP"
    assert dns_pkt["dst_port"] == 53
    assert "forensics.local" in dns_pkt["dns_query"]

    syn_pkt = packets[1]
    assert syn_pkt["protocol"] == "TCP"
    assert syn_pkt["dst_port"] == 80
    assert "SYN" in syn_pkt["tcp_flags"]


def test_tcp_flags_includes_psh_and_urg():
    """Test _tcp_flags_str decodes SYN, ACK, FIN, RST, PSH, and URG."""
    import dpkt
    all_flags = (
        dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK | dpkt.tcp.TH_FIN
        | dpkt.tcp.TH_RST | dpkt.tcp.TH_PUSH | dpkt.tcp.TH_URG
    )
    decoded = _tcp_flags_str(all_flags)
    for flag in ("SYN", "ACK", "FIN", "RST", "PSH", "URG"):
        assert flag in decoded


def test_parse_empty_pcap(network_samples_dir):
    """Test parsing an empty PCAP file returns 0 packets without crashing."""
    empty_pcap = str(network_samples_dir / "sample_empty.pcap")
    packets = list(_parse_pcap_dpkt(empty_pcap))
    assert len(packets) == 0


def test_parse_malformed_pcap(network_samples_dir):
    """Test parsing a truncated or corrupted PCAP handles errors gracefully."""
    malformed_pcap = str(network_samples_dir / "sample_malformed.pcap")
    packets = list(_parse_pcap_dpkt(malformed_pcap))
    assert len(packets) == 0


@pytest.mark.django_db
def test_network_collector_flow_aggregation(network_samples_dir):
    """Test NetworkCollector aggregates packets into NetworkFlow and network_flow Event records."""
    pcap_path = str(network_samples_dir / "sample_traffic.pcap")
    collector = NetworkCollector({
        "project_root": str(Path(__file__).resolve().parent.parent),
        "flow_aggregation": True,
        "per_packet_events": False,
    })
    collector.initialize()

    count = collector.import_pcap(pcap_path)
    assert count == 3

    from database_app.models import Event, EvidenceFile, NetworkFlow
    evidence = EvidenceFile.objects.filter(original_filename="sample_traffic.pcap").first()
    assert evidence is not None
    assert evidence.evidence_type == "pcap"
    assert len(evidence.sha256_hash) == 64

    flows = NetworkFlow.objects.filter(evidence=evidence)
    assert flows.count() == 3

    events = Event.objects.filter(collector_name="NetworkCollector", event_type="network_flow")
    assert events.count() == 3
    for ev in events:
        assert ev.evidence == evidence
        assert ev.device is not None
        assert ev.device.device_type == "network_endpoint"
        assert "src_ip" in ev.metadata

    # Immediate re-import within burst window deduplicates
    reimport_count = collector.import_pcap(pcap_path)
    assert reimport_count == 0


@pytest.mark.django_db
def test_network_collector_per_packet_and_hash_isolation(network_samples_dir):
    """Test per-packet mode and that two differently hashed PCAPs with same name don't collide."""
    pcap_src = network_samples_dir / "sample_traffic.pcap"
    collector = NetworkCollector({
        "project_root": str(Path(__file__).resolve().parent.parent),
        "flow_aggregation": False,
        "per_packet_events": True,
    })
    collector.initialize()

    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        p1 = Path(d1) / "capture.pcap"
        p2 = Path(d2) / "capture.pcap"
        shutil.copy2(pcap_src, p1)
        # Modify one byte in p2? Keep valid PCAP by copying sample_empty or appending trailer bytes
        shutil.copy2(pcap_src, p2)
        with open(p2, "ab") as f:
            f.write(b"\x00" * 4)

        c1 = collector.import_pcap(str(p1))
        c2 = collector.import_pcap(str(p2))
        assert c1 == 5
        assert c2 == 5

        from database_app.models import Event
        assert Event.objects.filter(collector_name="NetworkCollector", event_type="network_packet").count() == 10
