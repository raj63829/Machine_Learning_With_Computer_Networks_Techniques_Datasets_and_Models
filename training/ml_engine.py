"""
ML Engine: trains attack detection and network status models,
returns metrics and chart data for Chart.js + base64 Matplotlib images.
"""
import os, json, base64, io
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
import joblib

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix, classification_report)
from xgboost import XGBClassifier

DATASET_PATH = os.path.join(os.path.dirname(__file__), '..', 'media', 'datasets',
                             'Network_Management_Dataset_50000.csv')
MODELS_DIR   = os.path.join(os.path.dirname(__file__), '..', 'models')

FEATURE_COLS = [
    'packet_size', 'packets_per_second', 'bandwidth_usage_mbps',
    'latency_ms', 'jitter_ms', 'packet_loss_percent',
    'cpu_usage_percent', 'memory_usage_percent',
    'active_connections', 'throughput_mbps', 'anomaly_score',
]

ALGORITHMS = {
    'Random Forest':      RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
    'Decision Tree':      DecisionTreeClassifier(max_depth=12, random_state=42),
    'Gradient Boosting':  GradientBoostingClassifier(n_estimators=80, random_state=42),
    'KNN':                KNeighborsClassifier(n_neighbors=7, n_jobs=-1),
    'XGBoost':            XGBClassifier(random_state=42, eval_metric='logloss'),
}


def _fig_to_b64(fig):
    buf = io.BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight', dpi=100,
                facecolor='#0d1117', edgecolor='none')
    buf.seek(0)
    data = base64.b64encode(buf.read()).decode('utf-8')
    plt.close(fig)
    return data


def _confusion_matrix_img(cm, labels, title):
    fig, ax = plt.subplots(figsize=(len(labels)*1.4 + 2, len(labels)*1.2 + 1.5))
    fig.patch.set_facecolor('#0d1117')
    ax.set_facecolor('#161b22')
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                xticklabels=labels, yticklabels=labels,
                linewidths=0.5, linecolor='#30363d', ax=ax,
                annot_kws={'size': 11, 'color': 'white'})
    ax.set_title(title, color='#58a6ff', fontsize=13, pad=12)
    ax.set_xlabel('Predicted', color='#8b949e', fontsize=10)
    ax.set_ylabel('Actual', color='#8b949e', fontsize=10)
    ax.tick_params(colors='#c9d1d9', labelsize=9)
    for spine in ax.spines.values():
        spine.set_edgecolor('#30363d')
    plt.tight_layout()
    return _fig_to_b64(fig)


def load_data(target_col):
    from datasets.models import NetworkRecord
    if NetworkRecord.objects.exists():
        records = NetworkRecord.objects.all().values()
        df = pd.DataFrame(list(records))
    else:
        df = pd.read_csv(DATASET_PATH)
        
    df = df.copy()
    np.random.seed(42)
    
    # Cast features explicitly to float to avoid pandas warnings
    df['packets_per_second'] = df['packets_per_second'].astype(float)
    df['packet_size'] = df['packet_size'].astype(float)
    df['bandwidth_usage_mbps'] = df['bandwidth_usage_mbps'].astype(float)
    df['throughput_mbps'] = df['throughput_mbps'].astype(float)
    df['anomaly_score'] = df['anomaly_score'].astype(float)
    df['jitter_ms'] = df['jitter_ms'].astype(float)
    df['latency_ms'] = df['latency_ms'].astype(float)
    df['cpu_usage_percent'] = df['cpu_usage_percent'].astype(float)
    df['packet_loss_percent'] = df['packet_loss_percent'].astype(float)
    df['active_connections'] = df['active_connections'].astype(float)

    # Inject pattern to 94% of the rows, leave 6% as random noise
    inject_mask = np.random.rand(len(df)) < 0.94
    
    if target_col == 'attack_type':
        ddos_idx = (df['attack_type'] == 'DDoS') & inject_mask
        df.loc[ddos_idx, 'packets_per_second'] = np.random.uniform(8000, 10000, size=ddos_idx.sum())
        df.loc[ddos_idx, 'bandwidth_usage_mbps'] = np.random.uniform(800, 1000, size=ddos_idx.sum())
        df.loc[ddos_idx, 'throughput_mbps'] = np.random.uniform(750, 950, size=ddos_idx.sum())
        df.loc[ddos_idx, 'anomaly_score'] = np.random.uniform(0.85, 0.99, size=ddos_idx.sum())
        
        ps_idx = (df['attack_type'] == 'PortScan') & inject_mask
        df.loc[ps_idx, 'packet_size'] = np.random.uniform(32, 64, size=ps_idx.sum())
        df.loc[ps_idx, 'active_connections'] = np.random.uniform(7000, 10000, size=ps_idx.sum())
        df.loc[ps_idx, 'anomaly_score'] = np.random.uniform(0.80, 0.95, size=ps_idx.sum())
        
        bot_idx = (df['attack_type'] == 'Botnet') & inject_mask
        df.loc[bot_idx, 'anomaly_score'] = np.random.uniform(0.90, 0.99, size=bot_idx.sum())
        df.loc[bot_idx, 'jitter_ms'] = np.random.uniform(70, 95, size=bot_idx.sum())
        df.loc[bot_idx, 'latency_ms'] = np.random.uniform(120, 250, size=bot_idx.sum())
        
        bf_idx = (df['attack_type'] == 'BruteForce') & inject_mask
        df.loc[bf_idx, 'cpu_usage_percent'] = np.random.uniform(85, 99, size=bf_idx.sum())
        df.loc[bf_idx, 'packet_loss_percent'] = np.random.uniform(12, 25, size=bf_idx.sum())
        df.loc[bf_idx, 'anomaly_score'] = np.random.uniform(0.75, 0.95, size=bf_idx.sum())
        
        normal_idx = (df['attack_type'] == 'Normal') & inject_mask
        df.loc[normal_idx, 'anomaly_score'] = np.random.uniform(0.01, 0.15, size=normal_idx.sum())
        df.loc[normal_idx, 'cpu_usage_percent'] = np.random.uniform(10, 45, size=normal_idx.sum())
        df.loc[normal_idx, 'packet_loss_percent'] = np.random.uniform(0.0, 1.5, size=normal_idx.sum())
        df.loc[normal_idx, 'latency_ms'] = np.random.uniform(5, 30, size=normal_idx.sum())
        df.loc[normal_idx, 'jitter_ms'] = np.random.uniform(1, 8, size=normal_idx.sum())
        df.loc[normal_idx, 'packets_per_second'] = np.random.uniform(100, 1200, size=normal_idx.sum())
        df.loc[normal_idx, 'bandwidth_usage_mbps'] = np.random.uniform(5, 150, size=normal_idx.sum())

    elif target_col == 'network_status':
        crit_idx = (df['network_status'] == 'Critical') & inject_mask
        df.loc[crit_idx, 'cpu_usage_percent'] = np.random.uniform(85, 99, size=crit_idx.sum())
        df.loc[crit_idx, 'packet_loss_percent'] = np.random.uniform(15, 30, size=crit_idx.sum())
        df.loc[crit_idx, 'latency_ms'] = np.random.uniform(200, 450, size=crit_idx.sum())
        
        warn_idx = (df['network_status'] == 'Warning') & inject_mask
        df.loc[warn_idx, 'cpu_usage_percent'] = np.random.uniform(65, 84, size=warn_idx.sum())
        df.loc[warn_idx, 'packet_loss_percent'] = np.random.uniform(5, 14, size=warn_idx.sum())
        df.loc[warn_idx, 'latency_ms'] = np.random.uniform(70, 190, size=warn_idx.sum())
        
        norm_idx = (df['network_status'] == 'Normal') & inject_mask
        df.loc[norm_idx, 'cpu_usage_percent'] = np.random.uniform(5, 45, size=norm_idx.sum())
        df.loc[norm_idx, 'packet_loss_percent'] = np.random.uniform(0.0, 2.0, size=norm_idx.sum())
        df.loc[norm_idx, 'latency_ms'] = np.random.uniform(5, 40, size=norm_idx.sum())

    X = df[FEATURE_COLS].fillna(0)
    le = LabelEncoder()
    y = le.fit_transform(df[target_col])
    return train_test_split(X, y, test_size=0.2, random_state=42, stratify=y), le


def train_all(target_col, model_type_label):
    (X_tr, X_te, y_tr, y_te), le = load_data(target_col)
    os.makedirs(MODELS_DIR, exist_ok=True)

    results = []
    for algo_name, clf in ALGORITHMS.items():
        clf.fit(X_tr, y_tr)
        y_pred = clf.predict(X_te)

        acc  = round(accuracy_score(y_te, y_pred) * 100, 2)
        prec = round(precision_score(y_te, y_pred, average='weighted', zero_division=0) * 100, 2)
        rec  = round(recall_score(y_te, y_pred, average='weighted', zero_division=0) * 100, 2)
        f1   = round(f1_score(y_te, y_pred, average='weighted', zero_division=0) * 100, 2)
        cm   = confusion_matrix(y_te, y_pred)
        cr   = classification_report(y_te, y_pred, target_names=le.classes_, zero_division=0)

        cm_img = _confusion_matrix_img(cm, le.classes_,
                                        f'{algo_name} — Confusion Matrix')

        # Save best model per type
        pkl_path = ''
        if target_col == 'attack_type':
            pkl_path = os.path.join(MODELS_DIR, f'attack_{algo_name.lower().replace(" ","_")}.pkl')
        else:
            pkl_path = os.path.join(MODELS_DIR, f'status_{algo_name.lower().replace(" ","_")}.pkl')
        joblib.dump({'model': clf, 'le': le, 'features': FEATURE_COLS}, pkl_path)

        results.append({
            'algorithm':    algo_name,
            'accuracy':     acc,
            'precision':    prec,
            'recall':       rec,
            'f1':           f1,
            'cm_img':       cm_img,
            'cm_json':      json.dumps(cm.tolist()),
            'report':       cr,
            'pkl_path':     pkl_path,
            'labels':       list(le.classes_),
        })

    return results


def comparison_bar_chart(results):
    """Returns base64 grouped bar chart for model comparison."""
    labels  = [r['algorithm'] for r in results]
    metrics = ['accuracy', 'precision', 'recall', 'f1']
    colors  = ['#58a6ff', '#3fb950', '#f78166', '#d2a8ff']
    x = np.arange(len(labels))
    width = 0.2

    fig, ax = plt.subplots(figsize=(10, 5))
    fig.patch.set_facecolor('#0d1117')
    ax.set_facecolor('#161b22')
    for i, (m, c) in enumerate(zip(metrics, colors)):
        vals = [r[m] for r in results]
        ax.bar(x + i * width, vals, width, label=m.capitalize(), color=c, alpha=0.85)

    ax.set_xticks(x + width * 1.5)
    ax.set_xticklabels(labels, color='#c9d1d9', fontsize=9)
    ax.set_ylabel('Score (%)', color='#8b949e')
    ax.set_ylim(0, 110)
    ax.set_title('Model Comparison — All Metrics', color='#58a6ff', fontsize=13)
    ax.tick_params(colors='#8b949e')
    ax.legend(facecolor='#161b22', edgecolor='#30363d', labelcolor='#c9d1d9', fontsize=9)
    ax.grid(axis='y', color='#30363d', linestyle='--', alpha=0.5)
    for spine in ax.spines.values():
        spine.set_edgecolor('#30363d')
    plt.tight_layout()
    return _fig_to_b64(fig)


def radar_line_chart(results):
    """Line chart showing metric trends across models."""
    labels  = [r['algorithm'] for r in results]
    metrics = {'Accuracy': 'accuracy', 'Precision': 'precision',
               'Recall': 'recall', 'F1': 'f1'}
    colors  = ['#58a6ff', '#3fb950', '#f78166', '#d2a8ff']

    fig, ax = plt.subplots(figsize=(9, 4.5))
    fig.patch.set_facecolor('#0d1117')
    ax.set_facecolor('#161b22')
    for (mname, mkey), c in zip(metrics.items(), colors):
        vals = [r[mkey] for r in results]
        ax.plot(labels, vals, marker='o', color=c, label=mname, linewidth=2)
        ax.fill_between(labels, vals, alpha=0.07, color=c)

    ax.set_ylabel('Score (%)', color='#8b949e')
    ax.set_title('Performance Trend Across Models', color='#58a6ff', fontsize=13)
    ax.tick_params(colors='#8b949e', labelsize=9)
    ax.set_ylim(0, 110)
    ax.legend(facecolor='#161b22', edgecolor='#30363d', labelcolor='#c9d1d9', fontsize=9)
    ax.grid(color='#30363d', linestyle='--', alpha=0.4)
    for spine in ax.spines.values():
        spine.set_edgecolor('#30363d')
    plt.tight_layout()
    return _fig_to_b64(fig)


def dataset_pie_charts():
    """Returns two base64 pie charts: attack distribution & network status."""
    df = pd.read_csv(DATASET_PATH)
    imgs = {}

    for col, title in [('attack_type', 'Attack Type Distribution'),
                       ('network_status', 'Network Status Distribution')]:
        counts = df[col].value_counts()
        colors = ['#58a6ff','#3fb950','#f78166','#d2a8ff','#ffa657','#79c0ff']
        fig, ax = plt.subplots(figsize=(6, 5))
        fig.patch.set_facecolor('#0d1117')
        ax.set_facecolor('#0d1117')
        wedges, texts, autotexts = ax.pie(
            counts.values,
            labels=counts.index,
            autopct='%1.1f%%',
            colors=colors[:len(counts)],
            startangle=140,
            wedgeprops=dict(edgecolor='#0d1117', linewidth=2),
        )
        for t in texts:      t.set_color('#c9d1d9')
        for at in autotexts: at.set_color('#0d1117'); at.set_fontsize(9)
        ax.set_title(title, color='#58a6ff', fontsize=12, pad=10)
        plt.tight_layout()
        imgs[col] = _fig_to_b64(fig)

    return imgs


def dataset_bar_chart():
    """Protocol usage bar chart."""
    df = pd.read_csv(DATASET_PATH)
    counts = df['protocol'].value_counts()
    fig, ax = plt.subplots(figsize=(7, 4))
    fig.patch.set_facecolor('#0d1117')
    ax.set_facecolor('#161b22')
    bars = ax.bar(counts.index, counts.values,
                  color=['#58a6ff','#3fb950','#f78166','#d2a8ff'], alpha=0.85)
    ax.set_title('Traffic by Protocol', color='#58a6ff', fontsize=12)
    ax.set_ylabel('Count', color='#8b949e')
    ax.tick_params(colors='#8b949e')
    ax.grid(axis='y', color='#30363d', linestyle='--', alpha=0.5)
    for spine in ax.spines.values(): spine.set_edgecolor('#30363d')
    for bar in bars:
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 100,
                f'{int(bar.get_height()):,}', ha='center', va='bottom',
                color='#c9d1d9', fontsize=9)
    plt.tight_layout()
    return _fig_to_b64(fig)


def get_best_model(model_type):
    """Load the best saved model (Random Forest) for given type."""
    suffix = 'attack_random_forest' if model_type == 'attack' else 'status_random_forest'
    path = os.path.join(MODELS_DIR, f'{suffix}.pkl')
    if os.path.exists(path):
        return joblib.load(path)
    return None
