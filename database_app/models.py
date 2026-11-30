"""
database_app/models.py -- Core ORM models for Stage 1
"""
import uuid
from django.db import models


def generate_event_id():
    return f"EVT-{uuid.uuid4().hex[:12].upper()}"


def generate_evidence_id():
    return f"EVD-{uuid.uuid4().hex[:12].upper()}"


class Device(models.Model):
    """Represents a physical or virtual device observed during monitoring."""
    device_id = models.CharField(max_length=512, unique=True, db_index=True)
    device_type = models.CharField(max_length=100, default='unknown')
    vendor_id = models.CharField(max_length=20, blank=True, default='')
    product_id = models.CharField(max_length=20, blank=True, default='')
    description = models.TextField(blank=True, default='')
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
    # 5-tuple
    src_ip = models.GenericIPAddressField(null=True, blank=True, unpack_ipv4=True)
    dst_ip = models.GenericIPAddressField(null=True, blank=True, unpack_ipv4=True)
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
    # Links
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
