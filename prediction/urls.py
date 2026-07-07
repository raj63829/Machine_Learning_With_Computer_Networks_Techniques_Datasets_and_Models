from django.urls import path
from . import views
urlpatterns = [
    path('', views.predict_home, name='prediction'),
    path('attack/', views.predict_attack, name='predict_attack'),
    path('status/', views.predict_status, name='predict_status'),
]
