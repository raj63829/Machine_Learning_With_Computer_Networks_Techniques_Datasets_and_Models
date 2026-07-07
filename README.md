# NetGuard AI — Network Intrusion Detection System

A Django-based ML web application for network anomaly detection and health monitoring.

## Quick Start

```bash
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Open: http://127.0.0.1:8000
Login: admin / admin123

## Features
- Train 4 ML classifiers (RF, DT, GB, KNN) on 50,000 network records
- Attack Detection: Normal, DDoS, PortScan, Botnet, BruteForce
- Network Status: Normal, Warning, Critical
- Confusion matrices, classification reports, bar/line comparison charts
- Prediction interface with confidence scores
- Data visualization (pie, bar, doughnut charts)

## Dataset
Place `Network_Management_Dataset_50000.csv` in `media/datasets/`
