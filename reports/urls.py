from django.urls import path
from . import views

urlpatterns = [
    path('', views.reports_home, name='reports_home'),
    path('pdf/', views.export_pdf, name='export_pdf'),
    path('excel/', views.export_excel, name='export_excel'),
]
