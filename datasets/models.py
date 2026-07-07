from django.db import models

class NetworkRecord(models.Model):
    record_id = models.IntegerField(primary_key=True)
    timestamp = models.DateTimeField()
    device_id = models.CharField(max_length=50)
    source_ip = models.CharField(max_length=50)
    destination_ip = models.CharField(max_length=50)
    protocol = models.CharField(max_length=20)
    packet_size = models.IntegerField()
    packets_per_second = models.IntegerField()
    bandwidth_usage_mbps = models.FloatField()
    latency_ms = models.FloatField()
    jitter_ms = models.FloatField()
    packet_loss_percent = models.FloatField()
    cpu_usage_percent = models.FloatField()
    memory_usage_percent = models.FloatField()
    active_connections = models.IntegerField()
    throughput_mbps = models.FloatField()
    traffic_type = models.CharField(max_length=50)
    anomaly_score = models.FloatField()
    attack_type = models.CharField(max_length=50)
    network_status = models.CharField(max_length=50)

    def __str__(self):
        return f"Record {self.record_id} ({self.device_id})"


class Alert(models.Model):
    SEVERITY_CHOICES = [
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical'),
    ]
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default='low')
    alert_type = models.CharField(max_length=100)  # e.g., 'High CPU Usage', 'DDoS Attack'
    message = models.TextField()
    timestamp = models.DateTimeField(auto_now_add=True)
    is_resolved = models.BooleanField(default=False)
    record = models.ForeignKey(NetworkRecord, on_delete=models.SET_NULL, null=True, blank=True)

    def __str__(self):
        return f"[{self.severity.upper()}] {self.alert_type} - {self.message[:40]}"
