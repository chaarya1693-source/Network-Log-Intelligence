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
    assert count == 2

    from database_app.models import Event, EvidenceFile, NetworkFlow
    evidence = EvidenceFile.objects.filter(original_filename="sample_traffic.pcap").first()
    assert evidence is not None
    assert evidence.evidence_type == "pcap"
    assert len(evidence.sha256_hash) == 64

    flows = NetworkFlow.objects.filter(evidence=evidence)
    assert flows.count() == 2
    tcp_flow = flows.filter(protocol="TCP").first()
    assert tcp_flow is not None
    assert tcp_flow.packets_fwd > 0 and tcp_flow.packets_bwd > 0
    assert tcp_flow.bytes_fwd > 0 and tcp_flow.bytes_bwd > 0

    events = Event.objects.filter(collector_name="NetworkCollector", event_type="network_flow")
    assert events.count() == 2
    for ev in events:
        assert ev.evidence == evidence
        assert ev.device is not None
        assert ev.device.device_type == "network_host"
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


def test_build_flows_bidirectional_and_mac_dns():
    """Verify request/response pair produces one flow with fwd & bwd > 0, MACs, and DNS."""
    from datetime import datetime, timedelta, timezone
    from collectors.network_collector import _build_flows

    t0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
    packets = [
        {
            "frame_number": 1,
            "timestamp": t0,
            "src_ip": "192.168.137.10",
            "dst_ip": "93.184.216.34",
            "src_mac": "aa:bb:cc:dd:ee:01",
            "dst_mac": "aa:bb:cc:dd:ee:ff",
            "src_port": 51000,
            "dst_port": 80,
            "protocol": "TCP",
            "packet_length": 74,
            "tcp_flags": "SYN",
            "dns_query": "example.com",
        },
        {
            "frame_number": 2,
            "timestamp": t0 + timedelta(milliseconds=25),
            "src_ip": "93.184.216.34",
            "dst_ip": "192.168.137.10",
            "src_mac": "aa:bb:cc:dd:ee:ff",
            "dst_mac": "aa:bb:cc:dd:ee:01",
            "src_port": 80,
            "dst_port": 51000,
            "protocol": "TCP",
            "packet_length": 150,
            "tcp_flags": "SYN,ACK",
            "dns_query": "",
        },
        {
            "frame_number": 3,
            "timestamp": t0 + timedelta(milliseconds=50),
            "src_ip": "192.168.137.10",
            "dst_ip": "93.184.216.34",
            "src_mac": "aa:bb:cc:dd:ee:01",
            "dst_mac": "aa:bb:cc:dd:ee:ff",
            "src_port": 51000,
            "dst_port": 80,
            "protocol": "TCP",
            "packet_length": 66,
            "tcp_flags": "ACK",
            "dns_query": "",
        },
    ]

    flows = _build_flows(packets)
    assert len(flows) == 1
    f = flows[0]
    assert f["src_ip"] == "192.168.137.10"
    assert f["dst_ip"] == "93.184.216.34"
    assert f["packets_fwd"] == 2
    assert f["bytes_fwd"] == 140
    assert f["packets_bwd"] == 1
    assert f["bytes_bwd"] == 150
    assert f["bwd_packet_len_mean"] == 150.0
    assert f["src_mac"] == "aa:bb:cc:dd:ee:01"
    assert f["dst_mac"] == "aa:bb:cc:dd:ee:ff"
    assert "example.com" in f["dns_queries"]


@pytest.mark.django_db
def test_interface_allowlist_and_ring_pcap_preservation(tmp_path, monkeypatch):
    """Verify interface allow-list enforcement, rolling cmd, and ring PCAP vault preservation."""
    from evidence import vault
    from collectors.network_collector import preserve_ring_pcap
    from database_app.models import CustodyEntry, SecurityAlert

    monkeypatch.setattr(vault, "_project_root", lambda: tmp_path)

    nc = NetworkCollector({
        "project_root": str(tmp_path),
        "allowed_interfaces": ["lo", "Local Area Connection* 10"],
        "live_interface": "eth0-unlisted",
        "live_capture_enabled": True,
        "rolling_seconds": 10,
        "ring_files": 50,
    })
    assert nc._is_interface_allowed("lo") is True
    assert nc._is_interface_allowed("Local Area Connection* 10") is True
    assert nc._is_interface_allowed("eth0-unlisted") is False

    # Refuses unlisted interface
    nc._live_capture_cycle()
    assert nc.total_errors >= 1
    assert "allowed_interfaces" in (nc.last_error or "")

    # Rolling tshark command format (snaplen=1500 when http bodies off)
    nc._tshark = "tshark"
    cmd = nc._build_rolling_cmd("Local Area Connection* 10", tmp_path / "capture.pcap")
    assert "-s" in cmd and "1500" in cmd
    assert "duration:10" in cmd and "files:50" in cmd

    # Preserve ring PCAP on alert
    ring_pcap = tmp_path / "capture_00001.pcap"
    ring_pcap.write_bytes((Path(__file__).resolve().parent.parent / "test_data" / "network_samples" / "sample_traffic.pcap").read_bytes())
    alert = SecurityAlert.objects.create(alert_type="ANOMALY_INDICATOR", detector="test", reason="Test")
    ev = preserve_ring_pcap(ring_pcap, alert=alert)
    assert ev is not None
    alert.refresh_from_db()
    assert ev.evidence_id in alert.linked_evidence_ids
    assert CustodyEntry.objects.filter(evidence=ev, action="acquired").exists()


def test_parse_http_and_tls_sample_pcap(network_samples_dir):
    """Verify DNS, TLS SNI, and sanitized plaintext HTTP metadata extraction from sample_http_tls.pcap."""
    from collectors.network_collector import _build_flows

    pcap_path = network_samples_dir / "sample_http_tls.pcap"
    assert pcap_path.exists(), "sample_http_tls.pcap must exist"

    packets = list(_parse_pcap_dpkt(str(pcap_path)))
    flows = _build_flows(packets)

    all_dns = {d for f in flows for d in f.get("dns_queries", [])}
    all_sni = {s for f in flows for s in f.get("tls_sni", [])}
    all_http = [h for f in flows for h in f.get("http_metadata", [])]

    assert "lab.example.test" in all_dns
    assert "secure.example.test" in all_sni
    req = next((h for h in all_http if h.get("method") == "POST"), None)
    assert req is not None
    assert req["host"] == "portal.example.test"
    assert "secret123" not in req["uri"]
    assert "token=REDACTED" in req["uri"]
    assert req["user_agent"] == "ForensicsTest/1.0"
    resp = next((h for h in all_http if h.get("status_code") == 404), None)
    assert resp is not None
    assert resp["content_type"] == "text/html"


def test_redact_http_payload_and_retention(tmp_path):
    """Verify sensitive header/field redaction, truncation, and retention cleanup."""
    from collectors.network_collector import cleanup_expired_http_bodies, redact_http_payload

    raw = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: portal.example.test\r\n"
        b"Authorization: Bearer abc123secret\r\n"
        b"Cookie: session=xyz\r\n"
        b"Set-Cookie: sid=999\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        b"user=alice&password=MySuperPassword&otp=123456&note=hello"
    ) + (b"x" * 6000)

    out = redact_http_payload(raw, max_bytes=4096)
    assert len(out) <= 4096
    decoded = out.decode("utf-8", errors="replace")
    assert "abc123secret" not in decoded
    assert "session=xyz" not in decoded
    assert "sid=999" not in decoded
    assert "MySuperPassword" not in decoded
    assert "123456" not in decoded
    assert "user=alice" in decoded
    assert "[REDACTED]" in decoded

    old_file = tmp_path / "old.http"
    new_file = tmp_path / "new.http"
    old_file.write_bytes(b"old")
    new_file.write_bytes(b"new")
    old_ts = 1000
    os.utime(old_file, (old_ts, old_ts))
    removed = cleanup_expired_http_bodies(tmp_path, retention_days=7)
    assert removed == 1
    assert not old_file.exists()
    assert new_file.exists()


@pytest.mark.django_db
def test_network_collector_stores_http_sni_and_optional_body(tmp_path, network_samples_dir, monkeypatch):
    """Verify NetworkFlow stores DNS/TLS SNI/HTTP metadata and vault body when capture_http_bodies=True."""
    from evidence import vault
    from database_app.models import NetworkFlow

    monkeypatch.setattr(vault, "_project_root", lambda: tmp_path)
    pcap_path = str(network_samples_dir / "sample_http_tls.pcap")
    collector = NetworkCollector({
        "project_root": str(tmp_path),
        "flow_aggregation": True,
        "per_packet_events": False,
        "capture_http_bodies": True,
        "http_body_max_bytes": 4096,
        "http_body_retention_days": 7,
    })
    collector.initialize()
    count = collector.import_pcap(pcap_path)
    assert count >= 3

    http_flow = NetworkFlow.objects.filter(dst_port=80).first()
    assert http_flow is not None
    assert http_flow.http_metadata
    assert any(h.get("body_evidence_id") for h in http_flow.http_metadata)
    assert any("token=REDACTED" in (h.get("uri") or "") for h in http_flow.http_metadata)

    tls_flow = NetworkFlow.objects.filter(dst_port=443).first()
    assert tls_flow is not None
    assert "secure.example.test" in tls_flow.tls_sni
    assert not tls_flow.http_metadata  # Never parse port 443 as HTTP


def test_ring_buffer_imports_newest_first_and_skips_seeded(tmp_path, monkeypatch):
    """_process_completed_ring_files imports newest completed capture first and skips seeded files."""
    ring = tmp_path / "ring"
    ring.mkdir()
    old_f = ring / "capture_old.pcap"
    mid_f = ring / "capture_mid.pcap"
    active_f = ring / "capture_active.pcap"
    for idx, f in enumerate((old_f, mid_f, active_f)):
        f.write_bytes(b"pcap")
        os.utime(f, (1000 + idx * 10, 1000 + idx * 10))

    nc = NetworkCollector({"project_root": str(tmp_path), "ring_buffer_dir": str(ring)})
    imported = []
    monkeypatch.setattr(nc, "import_pcap", lambda path, acquire_vault=False: imported.append(Path(path).name) or 1)

    nc._process_completed_ring_files()
    assert imported == ["capture_mid.pcap", "capture_old.pcap"]

    # Seeded file is skipped
    imported.clear()
    new_active = ring / "capture_newest.pcap"
    new_active.write_bytes(b"pcap")
    os.utime(new_active, (2000, 2000))
    nc._process_completed_ring_files()
    assert imported == ["capture_active.pcap"]
