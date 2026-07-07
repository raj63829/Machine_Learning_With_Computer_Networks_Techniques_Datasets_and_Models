from django.db import models

class ModelResult(models.Model):
    MODEL_CHOICES = [
        ('attack', 'Attack Detection'),
        ('status', 'Network Status'),
    ]
    name = models.CharField(max_length=100)
    model_type = models.CharField(max_length=20, choices=MODEL_CHOICES)
    algorithm = models.CharField(max_length=100)
    accuracy = models.FloatField()
    precision = models.FloatField()
    recall = models.FloatField()
    f1_score = models.FloatField()
    confusion_matrix = models.TextField()  # JSON
    classification_report = models.TextField()
    trained_at = models.DateTimeField(auto_now_add=True)
    pkl_path = models.CharField(max_length=255, blank=True)

    def __str__(self):
        return f"{self.name} ({self.algorithm})"
