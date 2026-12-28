"""
dashboard/urls.py — Web dashboard URL routing.
"""
from django.urls import path
from . import views

urlpatterns = [
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('', views.overview, name='overview'),
    path('live-monitor/', views.live_monitor, name='live_monitor'),
    path('live-summary/', views.live_summary, name='live_summary'),
    path('network/', views.network_activity, name='network'),
    path('usb/', views.usb_activity, name='usb'),
    path('usb/live-summary/', views.usb_live_summary, name='usb_live_summary'),
    path('files/', views.file_activity, name='files'),
    path('timeline/', views.timeline, name='timeline'),
    path('evidence/', views.evidence_management, name='evidence'),
    path('evidence/<str:evidence_id>/', views.evidence_detail, name='evidence_detail'),
    path('evidence/verify/<str:evidence_id>/', views.verify_evidence, name='verify_evidence'),
    path('ai/', views.ai_analysis, name='ai_analysis'),
    path('anomalies/', views.anomalous_events, name='anomalies'),
    path('ai/alerts/<str:alert_id>/review/', views.alert_review, name='alert_review'),
    path('ai/predictions/<str:prediction_id>/review/', views.prediction_review, name='prediction_review'),
    path('collectors/', views.collectors_management, name='collectors'),
    path('reports/', views.reports, name='reports'),
    path('reports/export/', views.export_csv, name='export_csv'),
]
