from django.urls import path
from . import views
urlpatterns = [
    path('', views.training_home, name='training'),
    path('train/attack/', views.train_attack, name='train_attack'),
    path('train/status/', views.train_status, name='train_status'),
    path('results/attack/', views.results_attack, name='results_attack'),
    path('results/status/', views.results_status, name='results_status'),
    path('compare/', views.compare_models, name='compare_models'),
    path('visualize/', views.data_visualize, name='data_visualize'),
]
