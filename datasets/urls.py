from django.urls import path
from . import views

urlpatterns = [
    path('', views.dataset_home, name='dataset_home'),
    path('upload/', views.upload_csv, name='upload_csv'),
    path('import/', views.import_dataset, name='import_dataset'),
    path('records/', views.view_records, name='view_records'),
    path('alerts/', views.view_alerts, name='view_alerts'),
    path('alerts/resolve/<int:alert_id>/', views.resolve_alert, name='resolve_alert'),
    path('alerts/resolve-all/', views.resolve_all_alerts, name='resolve_all_alerts'),
]
