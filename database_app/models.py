"""
database_app/models.py -- Core ORM models for ForensicsOS.
"""
import uuid
from django.db import models


def generate_event_id():
    return f"EVT-{uuid.uuid4().hex[:12].upper()}"


def generate_evidence_id():
    return f"EVD-{uuid.uuid4().hex[:12].upper()}"


# Retained for historical migration 0001_initial compatibility.
def generate_case_id():
    return f"CASE-{uuid.uuid4().hex[:10].upper()}"


def generate_finding_id():
    return f"FND-{uuid.uuid4().hex[:10].upper()}"


def generate_correlation_id():
    return f"COR-{uuid.uuid4().hex[:10].upper()}"


def generate_prediction_id():
    return f"PRD-{uuid.uuid4().hex[:10].upper()}"


def generate_alert_id():
    return f"ALT-{uuid.uuid4().hex[:10].upper()}"


def generate_mitigation_id():
    return f"MIT-{uuid.uuid4().hex[:10].upper()}"


class Device(models.Model):
    """Represents a physical or virtual device observed during monitoring."""
    device_id = models.CharField(max_length=512, unique=True, db_index=True)
    device_type = models.CharField(max_length=100, default='unknown')
    vendor_id = models.CharField(max_length=20, blank=True, default='')
    product_id = models.CharField(max_length=20, blank=True, default='')
    description = models.TextField(blank=True, default='')
    health_score = models.FloatField(default=100.0)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        db_table = 'devices'
        ordering = ['-last_seen']
        indexes = [
            models.Index(fields=['device_type']),
        ]

    def __str__(self):
        return f"{self.device_type}: {self.device_id[:40]}"


class DeviceIdentifier(models.Model):
    """Links MAC, IP, ADB serial, or USB serial identifiers to a single Device."""
    KIND_CHOICES = [
        ('mac', 'MAC Address'),
        ('ip', 'IP Address'),
        ('adb_serial', 'ADB Serial'),
        ('usb_serial', 'USB Serial'),
    ]
    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name='identifiers')
    kind = models.CharField(max_length=20, choices=KIND_CHOICES)
    value = models.CharField(max_length=255, db_index=True)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(db_index=True)

    class Meta:
        db_table = 'device_identifiers'
        unique_together = [('device', 'kind', 'value')]
        indexes = [
            models.Index(fields=['kind', 'value']),
        ]

    def __str__(self):
        return f"{self.kind}={self.value} -> {self.device.device_id}"


class EvidenceFile(models.Model):
    """
    Chain-of-custody record for every file or PCAP analyzed.

    Vault layout (all paths relative to project root):
      original_path   -- vault copy under evidence/original_logs/<evidence_id>/
      working_path    -- working copy under evidence/processed/<evidence_id>/
      (file_path kept for backward compatibility -- legacy original path before vault)
    """
    EVIDENCE_TYPES = [
        ('pcap', 'PCAP/PCAPNG Network Capture'),
        ('apk', 'Android APK File'),
        ('pdf', 'PDF Document'),
        ('log', 'Log File'),
        ('event_log', 'Windows Event Log Export'),
        ('file', 'Observed File'),
        ('other', 'Other'),
    ]
    evidence_id = models.CharField(
        max_length=32, unique=True, default=generate_evidence_id, editable=False, db_index=True
    )
    original_filename = models.CharField(max_length=512)
    # Legacy path field: live source path (not the vault copy)
    file_path = models.TextField(blank=True, default='')
    # Vault paths (populated after acquire())
    vault_path = models.TextField(blank=True, default='',
                                  help_text='Read-only original in evidence/original_logs/')
    working_path = models.TextField(blank=True, default='',
                                    help_text='Working copy in evidence/processed/')
    evidence_type = models.CharField(max_length=20, choices=EVIDENCE_TYPES, default='file')
    sha256_hash = models.CharField(max_length=64, db_index=True)
    file_size = models.BigIntegerField(default=0)
    acquisition_timestamp = models.DateTimeField()
    source_description = models.TextField(blank=True, default='')
    acquisition_method = models.CharField(max_length=100, default='automatic')
    collector_name = models.CharField(max_length=100, default='')
    timezone_info = models.CharField(max_length=50, default='Asia/Kolkata')
    is_verified = models.BooleanField(default=False)
    verification_timestamp = models.DateTimeField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'evidence_files'
        ordering = ['-acquisition_timestamp']
        indexes = [
            models.Index(fields=['evidence_type']),
            models.Index(fields=['sha256_hash']),
        ]

    def __str__(self):
        return f"{self.evidence_id}: {self.original_filename}"


class CustodyEntry(models.Model):
    """
    Immutable chain-of-custody log entry for an EvidenceFile.
    Every acquisition, verification, access, analysis, and export appends a row.
    Rows are NEVER updated or deleted.
    """
    ACTION_CHOICES = [
        ('acquired', 'Acquired'),
        ('verified', 'Verified'),
        ('accessed', 'Accessed'),
        ('analyzed', 'Analyzed'),
        ('exported', 'Exported'),
        ('tampered', 'Tamper detected'),
    ]
    RESULT_CHOICES = [
        ('ok', 'OK'),
        ('hash_mismatch', 'Hash mismatch'),
        ('missing', 'File missing'),
        ('error', 'Error'),
    ]
    evidence = models.ForeignKey(
        EvidenceFile, on_delete=models.CASCADE, related_name='custody_entries'
    )
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.CharField(max_length=200, default='system',
                             help_text='Collector name, user, or service that caused this entry')
    action = models.CharField(max_length=20, choices=ACTION_CHOICES)
    detail = models.TextField(blank=True, default='')
    hash_at_time = models.CharField(max_length=64, blank=True, default='',
                                    help_text='SHA-256 measured at this point in custody')
    result = models.CharField(max_length=20, choices=RESULT_CHOICES, default='ok')

    class Meta:
        db_table = 'custody_entries'
        ordering = ['timestamp']

    def __str__(self):
        return f"{self.evidence.evidence_id} [{self.action}] @ {self.timestamp}"


class HashRecord(models.Model):
    """
    Per-algorithm hash verification record for an EvidenceFile.
    Appended on every verify(); never overwritten.
    """
    TARGET_CHOICES = [
        ('original', 'Vault original (read-only copy)'),
        ('working', 'Working copy'),
        ('source', 'Source file (before acquisition)'),
    ]
    RESULT_CHOICES = [
        ('match', 'Hash matches'),
        ('mismatch', 'Hash mismatch'),
        ('missing', 'File not found'),
        ('error', 'Computation error'),
    ]
    evidence = models.ForeignKey(
        EvidenceFile, on_delete=models.CASCADE, related_name='hash_records'
    )
    algorithm = models.CharField(max_length=20, default='sha256')
    value = models.CharField(max_length=128)
    verified_at = models.DateTimeField(auto_now_add=True)
    result = models.CharField(max_length=20, choices=RESULT_CHOICES)
    target = models.CharField(max_length=20, choices=TARGET_CHOICES, default='original')

    class Meta:
        db_table = 'hash_records'
        ordering = ['-verified_at']

    def __str__(self):
        return f"{self.evidence.evidence_id} {self.algorithm}={self.value[:16]}... [{self.result}]"


class NetworkFlow(models.Model):
    """
    Aggregated network flow record (5-tuple + statistics).
    Populated by the network collector when flow aggregation is enabled.
    """
    STATE_CHOICES = [
        ('established', 'Established'),
        ('syn_sent', 'SYN Sent'),
        ('fin_wait', 'FIN Wait'),
        ('closed', 'Closed'),
        ('unknown', 'Unknown'),
    ]
    flow_id = models.CharField(
        max_length=32, unique=True, default=generate_evidence_id, editable=False, db_index=True
    )
    # 5-tuple + MACs
    src_ip = models.GenericIPAddressField(null=True, blank=True, unpack_ipv4=True)
    dst_ip = models.GenericIPAddressField(null=True, blank=True, unpack_ipv4=True)
    src_mac = models.CharField(max_length=32, blank=True, default='', db_index=True)
    dst_mac = models.CharField(max_length=32, blank=True, default='', db_index=True)
    src_port = models.IntegerField(null=True, blank=True)
    dst_port = models.IntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=20, default='unknown')
    # Timing
    flow_start = models.DateTimeField(db_index=True)
    flow_end = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.FloatField(default=0.0)
    # Statistics
    packets_fwd = models.IntegerField(default=0)
    packets_bwd = models.IntegerField(default=0)
    bytes_fwd = models.BigIntegerField(default=0)
    bytes_bwd = models.BigIntegerField(default=0)
    tcp_flags = models.CharField(max_length=50, blank=True, default='')
    state = models.CharField(max_length=20, choices=STATE_CHOICES, default='unknown')
    # Domain & plaintext HTTP visibility (HTTPS payloads are never decrypted)
    dns_queries = models.JSONField(default=list, blank=True)
    tls_sni = models.JSONField(default=list, blank=True)
    http_metadata = models.JSONField(default=list, blank=True)
    # Links
    device = models.ForeignKey(
        Device, null=True, blank=True, on_delete=models.SET_NULL, related_name='network_flows'
    )
    evidence = models.ForeignKey(
        EvidenceFile, null=True, blank=True, on_delete=models.SET_NULL, related_name='flows'
    )
    collector_name = models.CharField(max_length=100, default='')
    source_pcap = models.CharField(max_length=512, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'network_flows'
        ordering = ['-flow_start']
        indexes = [
            models.Index(fields=['src_ip', 'dst_ip', 'protocol']),
            models.Index(fields=['flow_start']),
        ]

    def __str__(self):
        return (
            f"{self.protocol} {self.src_ip}:{self.src_port} -> "
            f"{self.dst_ip}:{self.dst_port} ({self.duration_seconds:.1f}s)"
        )


class Event(models.Model):
    """Central event record -- every forensic observation stored here."""
    EVENT_TYPES = [
        ('usb_connected', 'USB Connected'),
        ('usb_disconnected', 'USB Disconnected'),
        ('file_created', 'File Created'),
        ('file_modified', 'File Modified'),
        ('file_moved', 'File Moved'),
        ('file_download_observed', 'File Download Observed'),
        ('file_deleted', 'File Deleted'),
        ('file_trashed', 'File Trashed'),
        ('file_restored', 'File Restored'),
        ('file_missing', 'File Missing'),
        ('apk_file_observed', 'APK File Observed'),
        ('apk_installed', 'APK Installed'),
        ('apk_uninstalled', 'APK Uninstalled'),
        ('app_updated', 'App Updated'),
        ('network_packet', 'Network Packet'),
        ('network_flow', 'Network Flow'),
        ('android_package_observed', 'Android Package Observed'),
    ]
    VALIDATION_STATUS = [
        ('valid', 'Valid'),
        ('invalid', 'Invalid'),
        ('warning', 'Warning'),
        ('pending', 'Pending'),
    ]

    event_id = models.CharField(
        max_length=32, unique=True, default=generate_event_id, editable=False, db_index=True
    )
    event_timestamp = models.DateTimeField(db_index=True)
    collection_timestamp = models.DateTimeField(auto_now_add=True)
    event_type = models.CharField(max_length=40, choices=EVENT_TYPES, db_index=True)
    source = models.CharField(max_length=200, db_index=True)
    device = models.ForeignKey(Device, null=True, blank=True, on_delete=models.SET_NULL, related_name='events')
    description = models.TextField(blank=True, default='')
    metadata = models.JSONField(default=dict, blank=True)
    evidence = models.ForeignKey(EvidenceFile, null=True, blank=True, on_delete=models.SET_NULL, related_name='events')
    source_record_id = models.CharField(max_length=512, blank=True, default='', db_index=True)
    collector_name = models.CharField(max_length=100, default='')
    validation_status = models.CharField(max_length=20, choices=VALIDATION_STATUS, default='pending', db_index=True)
    is_demo = models.BooleanField(default=False, db_index=True,
                                  help_text='True only for explicitly seeded demo data')

    class Meta:
        db_table = 'events'
        ordering = ['-event_timestamp']
        indexes = [
            models.Index(fields=['event_timestamp', 'event_type']),
            models.Index(fields=['source', 'collector_name']),
            models.Index(fields=['collector_name', 'source_record_id']),
        ]

    def __str__(self):
        return f"{self.event_id}: {self.event_type} @ {self.event_timestamp}"


class CollectorRun(models.Model):
    """Audit log for each collector execution session."""
    STATUS_CHOICES = [
        ('running', 'Running'),
        ('completed', 'Completed'),
        ('failed', 'Failed'),
        ('stopped', 'Stopped'),
    ]
    collector_name = models.CharField(max_length=100, db_index=True)
    start_time = models.DateTimeField(auto_now_add=True)
    end_time = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='running')
    event_count = models.IntegerField(default=0)
    error_count = models.IntegerField(default=0)
    error_details = models.JSONField(default=list, blank=True)

    class Meta:
        db_table = 'collector_runs'
        ordering = ['-start_time']

    def __str__(self):
        return f"{self.collector_name} [{self.status}] @ {self.start_time}"


# ---------------------------------------------------------------------------
# AI Anomaly & Risk Indicator Models
# ---------------------------------------------------------------------------

class ModelVersion(models.Model):
    """Registry of trained ML model versions with schema version and evaluation metrics."""
    model_name = models.CharField(max_length=100, db_index=True)
    version = models.CharField(max_length=64)
    feature_schema_version = models.CharField(max_length=32, default='1.0.0')
    artifact_path = models.TextField(blank=True, default='')
    report_path = models.TextField(blank=True, default='')
    metrics = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=True)
    trained_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'ml_model_versions'
        unique_together = [('model_name', 'version')]
        ordering = ['-trained_at']

    def __str__(self):
        return f"{self.model_name}@{self.version}"


class AIPrediction(models.Model):
    """Model inference output linked to source Event/NetworkFlow for human review."""
    LABELS = [
        ('NORMAL', 'Normal'),
        ('SUSPICIOUS', 'Suspicious (Requires Examination)'),
    ]
    REVIEW_STATUS = [
        ('pending', 'Pending Review'),
        ('confirmed', 'Confirmed'),
        ('dismissed', 'Dismissed'),
        ('escalated', 'Escalated'),
    ]
    prediction_id = models.CharField(
        max_length=32, unique=True, default=generate_prediction_id, editable=False, db_index=True
    )
    model_version = models.ForeignKey(
        ModelVersion, null=True, blank=True, on_delete=models.SET_NULL, related_name='predictions'
    )
    model_name = models.CharField(max_length=100, db_index=True)
    feature_schema_version = models.CharField(max_length=32, default='1.0.0')
    event = models.ForeignKey(
        Event, null=True, blank=True, on_delete=models.SET_NULL, related_name='ai_predictions'
    )
    flow = models.ForeignKey(
        NetworkFlow, null=True, blank=True, on_delete=models.SET_NULL, related_name='ai_predictions'
    )
    features = models.JSONField(default=dict, blank=True)
    score = models.FloatField(default=0.0)
    label = models.CharField(max_length=20, choices=LABELS, default='NORMAL', db_index=True)
    explanation = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=20, choices=REVIEW_STATUS, default='pending', db_index=True)
    reviewed_by = models.CharField(max_length=150, blank=True, default='')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = 'ai_predictions'
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.prediction_id}: {self.model_name} -> {self.label} ({self.score:.3f})"


class RiskAssessment(models.Model):
    """Transparent rule-weighted or behavior risk indicator for an asset/evidence."""
    RISK_LEVELS = [
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
    ]
    asset = models.CharField(max_length=255, db_index=True)
    detector = models.CharField(max_length=100)
    score = models.FloatField(default=0.0)
    level = models.CharField(max_length=20, choices=RISK_LEVELS, default='low')
    factors = models.JSONField(default=list, blank=True)
    linked_evidence_ids = models.JSONField(default=list, blank=True)
    linked_event_ids = models.JSONField(default=list, blank=True)
    limitation_note = models.TextField(
        default='Indicator for human examination only; not a verdict of malware.'
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = 'risk_assessments'
        ordering = ['-created_at']

    def __str__(self):
        return f"Risk({self.asset}): {self.level} ({self.score:.2f})"


class SecurityAlert(models.Model):
    """Security alert generated by AI/behavior or USB policy detectors."""
    SEVERITY_CHOICES = [
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical'),
    ]
    STATUS_CHOICES = [
        ('open', 'Open'),
        ('UNDER_REVIEW', 'Under Review'),
        ('under_investigation', 'Under Investigation'),
        ('escalated', 'Escalated'),
        ('dismissed', 'Dismissed'),
        ('resolved', 'Resolved'),
    ]
    alert_id = models.CharField(
        max_length=32, unique=True, default=generate_alert_id, editable=False, db_index=True
    )
    alert_type = models.CharField(max_length=80, default='ANOMALY_INDICATOR', db_index=True)
    detector = models.CharField(max_length=100, db_index=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default='medium', db_index=True)
    reason = models.TextField()
    affected_asset = models.CharField(max_length=255, blank=True, default='')
    metrics = models.JSONField(default=dict, blank=True)
    linked_event_ids = models.JSONField(default=list, blank=True)
    linked_evidence_ids = models.JSONField(default=list, blank=True)
    status = models.CharField(max_length=30, choices=STATUS_CHOICES, default='open', db_index=True)
    reviewed_by = models.CharField(max_length=150, blank=True, default='')
    reviewed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'security_alerts'
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.alert_id}: {self.alert_type} [{self.severity}] ({self.status})"


# ---------------------------------------------------------------------------
# Benchmark Results
# ---------------------------------------------------------------------------

class BenchmarkResult(models.Model):
    """Stored HPC sequential-vs-MPI benchmark measurement."""
    run_id = models.CharField(max_length=64, db_index=True)
    mode = models.CharField(max_length=32, default='sequential')  # sequential | mpi
    scale_label = models.CharField(max_length=16, default='1x')
    num_rows = models.IntegerField(default=0)
    num_processes = models.IntegerField(default=1)
    repeat_index = models.IntegerField(default=1)
    load_seconds = models.FloatField(default=0.0)
    features_seconds = models.FloatField(default=0.0)
    inference_seconds = models.FloatField(default=0.0)
    total_seconds = models.FloatField(default=0.0)
    speedup = models.FloatField(default=1.0)
    parallel_efficiency = models.FloatField(default=1.0)
    throughput_rows_per_sec = models.FloatField(default=0.0)
    hardware_info = models.JSONField(default=dict, blank=True)
    is_synthetic_replicated = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = 'hpc_benchmark_results'
        ordering = ['-created_at', 'scale_label', 'num_processes']

    def __str__(self):
        return f"{self.run_id} [{self.mode} p={self.num_processes} {self.scale_label}] {self.total_seconds:.4f}s"


# ---------------------------------------------------------------------------
# Audit Log & Device Window Models
# ---------------------------------------------------------------------------

class AuditLog(models.Model):
    """Immutable audit log for admin actions, auth events, and config/model changes."""
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.CharField(max_length=150, default='system')
    action = models.CharField(max_length=100, db_index=True)
    target = models.CharField(max_length=255, blank=True, default='')
    detail = models.JSONField(default=dict, blank=True)
    outcome = models.CharField(max_length=50, default='ok')

    class Meta:
        db_table = 'audit_logs'
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} [{self.actor}] {self.action} -> {self.target}"


class DeviceWindow(models.Model):
    """Per-device 10-second behavioral feature window for live unsupervised scoring."""
    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name='windows')
    window_start = models.DateTimeField(db_index=True)
    window_end = models.DateTimeField()
    window_seconds = models.IntegerField(default=10)
    features = models.JSONField(default=dict, blank=True)
    source_flow_ids = models.JSONField(default=list, blank=True)
    source_event_ids = models.JSONField(default=list, blank=True)
    is_scored = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'device_windows'
        unique_together = [('device', 'window_start', 'window_seconds')]
        ordering = ['-window_start']

    def __str__(self):
        return f"DeviceWindow({self.device.device_id} @ {self.window_start})"
