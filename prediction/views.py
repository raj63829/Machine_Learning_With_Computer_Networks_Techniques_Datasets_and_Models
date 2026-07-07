import numpy as np
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from training.ml_engine import get_best_model, FEATURE_COLS

FIELD_META = [
    ('packet_size',          'Packet Size (bytes)',        0,    2000,  512),
    ('packets_per_second',   'Packets / Second',           0,   10000, 1000),
    ('bandwidth_usage_mbps', 'Bandwidth Usage (Mbps)',     0,    1000,  100),
    ('latency_ms',           'Latency (ms)',               0,     500,   50),
    ('jitter_ms',            'Jitter (ms)',                0,     100,   10),
    ('packet_loss_percent',  'Packet Loss (%)',            0,     100,    2),
    ('cpu_usage_percent',    'CPU Usage (%)',              0,     100,   40),
    ('memory_usage_percent', 'Memory Usage (%)',           0,     100,   50),
    ('active_connections',   'Active Connections',         0,   10000, 500),
    ('throughput_mbps',      'Throughput (Mbps)',          0,    1000,  200),
    ('anomaly_score',        'Anomaly Score (0–1)',        0,       1,  0.3),
]

ATTACK_COLORS = {
    'Normal':     ('#3fb950', '✅'),
    'DDoS':       ('#f78166', '🔴'),
    'PortScan':   ('#ffa657', '🟠'),
    'Botnet':     ('#d2a8ff', '🟣'),
    'BruteForce': ('#ff7b72', '🔴'),
}
STATUS_COLORS = {
    'Normal':   ('#3fb950', '✅'),
    'Warning':  ('#ffa657', '🟡'),
    'Critical': ('#f78166', '🔴'),
}


@login_required
def predict_home(request):
    return render(request, 'prediction/home.html')


@login_required
def predict_attack(request):
    result = None
    fields = FIELD_META
    if request.method == 'POST':
        bundle = get_best_model('attack')
        if not bundle:
            result = {'error': 'Model not trained yet. Please train first.'}
        else:
            try:
                vals = [float(request.POST.get(f[0], f[4])) for f in FIELD_META]
                X = np.array(vals).reshape(1, -1)
                pred = bundle['model'].predict(X)[0]
                proba = bundle['model'].predict_proba(X)[0]
                label = bundle['le'].inverse_transform([pred])[0]
                conf  = round(max(proba) * 100, 1)
                color, icon = ATTACK_COLORS.get(label, ('#58a6ff', '🔵'))
                result = {'label': label, 'confidence': conf,
                          'color': color, 'icon': icon,
                          'proba': list(zip(bundle['le'].classes_,
                                           [round(p*100,1) for p in proba]))}
            except Exception as e:
                result = {'error': str(e)}
    return render(request, 'prediction/attack.html',
                  {'result': result, 'fields': fields})


@login_required
def predict_status(request):
    result = None
    fields = FIELD_META
    if request.method == 'POST':
        bundle = get_best_model('status')
        if not bundle:
            result = {'error': 'Model not trained yet. Please train first.'}
        else:
            try:
                vals = [float(request.POST.get(f[0], f[4])) for f in FIELD_META]
                X = np.array(vals).reshape(1, -1)
                pred = bundle['model'].predict(X)[0]
                proba = bundle['model'].predict_proba(X)[0]
                label = bundle['le'].inverse_transform([pred])[0]
                conf  = round(max(proba) * 100, 1)
                color, icon = STATUS_COLORS.get(label, ('#58a6ff', '🔵'))
                result = {'label': label, 'confidence': conf,
                          'color': color, 'icon': icon,
                          'proba': list(zip(bundle['le'].classes_,
                                           [round(p*100,1) for p in proba]))}
            except Exception as e:
                result = {'error': str(e)}
    return render(request, 'prediction/status.html',
                  {'result': result, 'fields': fields})
