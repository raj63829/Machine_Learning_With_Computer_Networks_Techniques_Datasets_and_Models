import os
import json
import random
import pandas as pd
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from training.models import ModelResult
from datasets.models import NetworkRecord

DATASET_PATH = 'media/datasets/Network_Management_Dataset_50000.csv'

def get_dataset_df():
    """Helper to load data from Database or fall back to CSV."""
    if NetworkRecord.objects.exists():
        records = NetworkRecord.objects.all().values()
        return pd.DataFrame(list(records))
    elif os.path.exists(DATASET_PATH):
        return pd.read_csv(DATASET_PATH)
    return pd.DataFrame()

@login_required
def dashboard(request):
    df = get_dataset_df()
    if df.empty:
        return render(request, 'dashboard/dashboard.html', {
            'total_records': 0, 'avg_cpu': 0, 'avg_latency': 0,
            'avg_bandwidth': 0, 'critical_pct': 0,
            'attack_trained': False, 'status_trained': False
        })
        
    total_records = len(df)
    attack_counts = df['attack_type'].value_counts().to_dict()
    status_counts = df['network_status'].value_counts().to_dict()
    protocol_counts = df['protocol'].value_counts().to_dict()

    # Stats
    avg_cpu = round(df['cpu_usage_percent'].mean(), 1)
    avg_latency = round(df['latency_ms'].mean(), 1)
    avg_bandwidth = round(df['bandwidth_usage_mbps'].mean(), 1)
    critical_pct = round(status_counts.get('Critical', 0) / total_records * 100, 1)

    attack_models = ModelResult.objects.filter(model_type='attack').order_by('-trained_at')
    status_models = ModelResult.objects.filter(model_type='status').order_by('-trained_at')

    best_attack = attack_models.order_by('-accuracy').first()
    best_status = status_models.order_by('-accuracy').first()

    return render(request, 'dashboard/dashboard.html', {
        'total_records':   total_records,
        'avg_cpu':         avg_cpu,
        'avg_latency':     avg_latency,
        'avg_bandwidth':   avg_bandwidth,
        'critical_pct':    critical_pct,
        'attack_counts':   json.dumps(attack_counts),
        'status_counts':   json.dumps(status_counts),
        'protocol_counts': json.dumps(protocol_counts),
        'attack_labels':   json.dumps(list(attack_counts.keys())),
        'attack_values':   json.dumps(list(attack_counts.values())),
        'status_labels':   json.dumps(list(status_counts.keys())),
        'status_values':   json.dumps(list(status_counts.values())),
        'proto_labels':    json.dumps(list(protocol_counts.keys())),
        'proto_values':    json.dumps(list(protocol_counts.values())),
        'best_attack':     best_attack,
        'best_status':     best_status,
        'attack_trained':  attack_models.exists(),
        'status_trained':  status_models.exists(),
    })

@login_required
def traffic_monitoring(request):
    df = get_dataset_df()
    if df.empty:
        return render(request, 'dashboard/traffic.html', {'error': 'No data available. Please upload and import a dataset.'})
        
    # Get last 40 records for initial time-series chart representation
    ts_data = df.sort_values(by='timestamp' if 'timestamp' in df.columns else 'record_id').tail(40)
    
    chart_data = {
        'timestamps': [t.strftime('%H:%M:%S') if isinstance(t, pd.Timestamp) else str(t)[11:19] for t in ts_data['timestamp']],
        'bandwidth': list(ts_data['bandwidth_usage_mbps']),
        'throughput': list(ts_data['throughput_mbps']),
        'cpu': list(ts_data['cpu_usage_percent']),
        'memory': list(ts_data['memory_usage_percent']),
        'active_connections': list(ts_data['active_connections']),
        'packet_size': list(ts_data['packet_size']),
    }
    
    # Average metrics per device for device usage chart
    device_metrics = df.groupby('device_id').agg({
        'bandwidth_usage_mbps': 'mean',
        'throughput_mbps': 'mean',
        'cpu_usage_percent': 'mean'
    }).round(1).head(10).to_dict(orient='index')
    
    return render(request, 'dashboard/traffic.html', {
        'chart_data': json.dumps(chart_data),
        'device_metrics': json.dumps(device_metrics),
        'devices': list(device_metrics.keys()),
    })

@login_required
def live_traffic_feed(request):
    """API endpoint providing a random data row to simulate live real-time network traffic feed."""
    df = get_dataset_df()
    if df.empty:
        return JsonResponse({'error': 'No data available'}, status=400)
    
    # Pick a random row
    random_idx = random.randint(0, len(df) - 1)
    row = df.iloc[random_idx]
    
    # Prepare payload
    import datetime
    now_str = datetime.datetime.now().strftime('%H:%M:%S')
    
    payload = {
        'timestamp': now_str,
        'device_id': str(row['device_id']),
        'source_ip': str(row['source_ip']),
        'destination_ip': str(row['destination_ip']),
        'protocol': str(row['protocol']),
        'packet_size': int(row['packet_size']),
        'packets_per_second': int(row['packets_per_second']),
        'bandwidth_usage_mbps': float(row['bandwidth_usage_mbps']),
        'throughput_mbps': float(row['throughput_mbps']),
        'cpu_usage_percent': float(row['cpu_usage_percent']),
        'memory_usage_percent': float(row['memory_usage_percent']),
        'active_connections': int(row['active_connections']),
        'traffic_type': str(row['traffic_type']),
        'anomaly_score': float(row['anomaly_score']),
        'attack_type': str(row['attack_type']),
        'network_status': str(row['network_status']),
    }
    return JsonResponse(payload)
