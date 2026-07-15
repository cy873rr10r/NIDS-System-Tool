# models.py in your Django app
from django.db import models

class Alert(models.Model):
    SEVERITY_CHOICES = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]
    
    TYPE_CHOICES = [
        ('SIGNATURE', 'Signature-based'),
        ('ANOMALY', 'Anomaly-based'),
        ('BEHAVIOR', 'Behavior-based'),
    ]
    type = models.CharField(max_length=20, choices=TYPE_CHOICES)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    timestamp = models.DateTimeField()
    details = models.TextField()
    packet_info = models.JSONField(null=True, blank=True)
    solution = models.TextField(blank=True, null=True)
    resolved = models.BooleanField(default=False)
    resolved_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        ordering = ['-timestamp']
    
    def __str__(self):
        return f"{self.get_type_display()} Alert ({self.get_severity_display()}) at {self.timestamp}"
