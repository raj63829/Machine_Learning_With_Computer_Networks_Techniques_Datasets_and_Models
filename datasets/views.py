import os
import pandas as pd
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.paginator import Paginator
from django.utils.dateparse import parse_datetime
from django.utils.timezone import is_aware, make_aware
from django.db import transaction

from .models import NetworkRecord, Alert

DATASET_PATH = os.path.join(os.path.dirname(__file__), '..', 'media', 'datasets', 'Network_Management_Dataset_50000.csv')

def parse_aware_datetime(val):
    if pd.isna(val):
        return None
    dt = parse_datetime(str(val))
    if dt and not is_aware(dt):
        return make_aware(dt)
    return dt

@login_required
def dataset_home(request):
    file_exists = os.path.exists(DATASET_PATH)
    file_size_mb = 0
    file_date = None
    if file_exists:
        file_size_mb = round(os.path.getsize(DATASET_PATH) / (1024 * 1024), 2)
        file_date = make_aware(parse_datetime(datetime_from_timestamp(os.path.getmtime(DATASET_PATH)))) if os.path.getmtime(DATASET_PATH) else None
        
        # Simple string representation of date modified
        import datetime
        file_date = datetime.datetime.fromtimestamp(os.path.getmtime(DATASET_PATH))
    
    db_records_count = NetworkRecord.objects.count()
    alerts_count = Alert.objects.filter(is_resolved=False).count()
    latest_alerts = Alert.objects.filter(is_resolved=False).order_by('-timestamp')[:5]

    return render(request, 'datasets/home.html', {
        'file_exists': file_exists,
        'file_size_mb': file_size_mb,
        'file_date': file_date,
        'db_records_count': db_records_count,
        'alerts_count': alerts_count,
        'latest_alerts': latest_alerts,
    })

def datetime_from_timestamp(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')

@login_required
def upload_csv(request):
    if request.method == 'POST' and request.FILES.get('csv_file'):
        csv_file = request.FILES['csv_file']
        if not csv_file.name.endswith('.csv'):
            messages.error(request, 'Please upload a valid CSV file.')
            return redirect('dataset_home')
        
        os.makedirs(os.path.dirname(DATASET_PATH), exist_ok=True)
        with open(DATASET_PATH, 'wb+') as destination:
            for chunk in csv_file.chunks():
                destination.write(chunk)
        
        messages.success(request, 'CSV file uploaded successfully!')
    else:
        messages.error(request, 'No file selected.')
    return redirect('dataset_home')

@login_required
def import_dataset(request):
    if request.method == 'POST':
        if not os.path.exists(DATASET_PATH):
            messages.error(request, 'Dataset file not found. Please upload it first.')
            return redirect('dataset_home')
        
        try:
            # Clear old records and alerts using raw SQL to bypass ORM cascade variable limits
            from django.db import connection
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM datasets_alert")
                cursor.execute("DELETE FROM datasets_networkrecord")
            
            # Read CSV
            df = pd.read_csv(DATASET_PATH)
            
            records_to_create = []
            alerts_to_create = []
            
            # Parse rows
            for idx, row in df.iterrows():
                rec_id = int(row['record_id'])
                ts = parse_aware_datetime(row['timestamp'])
                
                record = NetworkRecord(
                    record_id=rec_id,
                    timestamp=ts,
                    device_id=str(row['device_id']),
                    source_ip=str(row['source_ip']),
                    destination_ip=str(row['destination_ip']),
                    protocol=str(row['protocol']),
                    packet_size=int(row['packet_size']),
                    packets_per_second=int(row['packets_per_second']),
                    bandwidth_usage_mbps=float(row['bandwidth_usage_mbps']),
                    latency_ms=float(row['latency_ms']),
                    jitter_ms=float(row['jitter_ms']),
                    packet_loss_percent=float(row['packet_loss_percent']),
                    cpu_usage_percent=float(row['cpu_usage_percent']),
                    memory_usage_percent=float(row['memory_usage_percent']),
                    active_connections=int(row['active_connections']),
                    throughput_mbps=float(row['throughput_mbps']),
                    traffic_type=str(row['traffic_type']),
                    anomaly_score=float(row['anomaly_score']),
                    attack_type=str(row['attack_type']),
                    network_status=str(row['network_status'])
                )
                records_to_create.append(record)
                
                # Check for alert criteria
                # We limit the number of database alert objects generated to prevent lag in college demonstrations
                if len(alerts_to_create) < 500:
                    if str(row['attack_type']) in ['DDoS', 'Botnet', 'BruteForce', 'PortScan']:
                        alerts_to_create.append(Alert(
                            severity='critical' if str(row['attack_type']) in ['DDoS', 'Botnet'] else 'high',
                            alert_type='Intrusion Detected',
                            message=f"{row['attack_type']} attack detected from {row['source_ip']} targeting {row['destination_ip']} on device {row['device_id']}.",
                            record=record
                        ))
                    elif float(row['cpu_usage_percent']) > 90.0:
                        alerts_to_create.append(Alert(
                            severity='high',
                            alert_type='High CPU Usage',
                            message=f"Device {row['device_id']} reports critical CPU usage at {row['cpu_usage_percent']}%.",
                            record=record
                        ))
                    elif float(row['packet_loss_percent']) > 15.0:
                        alerts_to_create.append(Alert(
                            severity='medium',
                            alert_type='High Packet Loss',
                            message=f"High packet loss of {row['packet_loss_percent']}% observed on route {row['source_ip']} -> {row['destination_ip']}.",
                            record=record
                        ))
                    elif str(row['network_status']) == 'Critical':
                        alerts_to_create.append(Alert(
                            severity='high',
                            alert_type='Critical Network Status',
                            message=f"Device {row['device_id']} in critical status. Latency: {row['latency_ms']} ms.",
                            record=record
                        ))
            
            # Bulk insert records in batches safe for SQLite parameter limits
            with transaction.atomic():
                NetworkRecord.objects.bulk_create(records_to_create, batch_size=40)
                Alert.objects.bulk_create(alerts_to_create, batch_size=100)
                
            messages.success(request, f"Successfully imported {len(records_to_create)} network records and generated {len(alerts_to_create)} system alerts!")
            
        except Exception as e:
            messages.error(request, f"Error importing dataset: {str(e)}")
            
    return redirect('dataset_home')

@login_required
def view_records(request):
    records_list = NetworkRecord.objects.all().order_by('record_id')
    
    # Filtering
    query = request.GET.get('q')
    if query:
        records_list = records_list.filter(
            device_id__icontains=query
        ) | records_list.filter(
            source_ip__icontains=query
        ) | records_list.filter(
            destination_ip__icontains=query
        ) | records_list.filter(
            traffic_type__icontains=query
        )

    proto = request.GET.get('protocol')
    if proto:
        records_list = records_list.filter(protocol=proto)

    attack = request.GET.get('attack_type')
    if attack:
        records_list = records_list.filter(attack_type=attack)

    status = request.GET.get('network_status')
    if status:
        records_list = records_list.filter(network_status=status)

    paginator = Paginator(records_list, 50)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    # Unique filter values for dropdowns
    protocols = ['TCP', 'UDP', 'ICMP', 'HTTP']
    attacks = ['Normal', 'DDoS', 'PortScan', 'Botnet', 'BruteForce']
    statuses = ['Normal', 'Warning', 'Critical']

    return render(request, 'datasets/records.html', {
        'page_obj': page_obj,
        'query': query,
        'selected_proto': proto,
        'selected_attack': attack,
        'selected_status': status,
        'protocols': protocols,
        'attacks': attacks,
        'statuses': statuses,
    })

@login_required
def view_alerts(request):
    alerts = Alert.objects.all().order_by('-timestamp')
    
    # Filter active vs resolved
    status_filter = request.GET.get('status', 'active')
    if status_filter == 'active':
        alerts = alerts.filter(is_resolved=False)
    elif status_filter == 'resolved':
        alerts = alerts.filter(is_resolved=True)
        
    paginator = Paginator(alerts, 50)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    return render(request, 'datasets/alerts.html', {
        'page_obj': page_obj,
        'status_filter': status_filter,
    })

@login_required
def resolve_alert(request, alert_id):
    alert = get_object_or_404(Alert, pk=alert_id)
    alert.is_resolved = True
    alert.save()
    messages.success(request, f"Alert #{alert.id} resolved.")
    return redirect('view_alerts')

@login_required
def resolve_all_alerts(request):
    Alert.objects.filter(is_resolved=False).update(is_resolved=True)
    messages.success(request, "All active alerts marked as resolved.")
    return redirect('view_alerts')
