from django.urls import path
from . import views
urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('traffic/', views.traffic_monitoring, name='traffic_monitoring'),
    path('traffic/live-feed/', views.live_traffic_feed, name='live_traffic_feed'),
]
