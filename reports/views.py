import os
import io
import datetime
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.utils.timezone import make_aware

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from datasets.models import NetworkRecord

DATASET_PATH = os.path.join(os.path.dirname(__file__), '..', 'media', 'datasets', 'Network_Management_Dataset_50000.csv')

def get_filtered_df(period_type, period_value):
    """Loads dataset from database or fallback CSV and filters by period."""
    if NetworkRecord.objects.exists():
        records = NetworkRecord.objects.all().values()
        df = pd.DataFrame(list(records))
    else:
        df = pd.read_csv(DATASET_PATH)
        
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    
    # Filter
    if period_type == 'daily':
        target_date = pd.to_datetime(period_value).date()
        df_filtered = df[df['timestamp'].dt.date == target_date]
    elif period_type == 'weekly':
        if period_value == 'week1':
            df_filtered = df[(df['timestamp'] >= '2026-01-01') & (df['timestamp'] <= '2026-01-07 23:59:59')]
        elif period_value == 'week2':
            df_filtered = df[(df['timestamp'] >= '2026-01-08') & (df['timestamp'] <= '2026-01-14 23:59:59')]
        elif period_value == 'week3':
            df_filtered = df[(df['timestamp'] >= '2026-01-15') & (df['timestamp'] <= '2026-01-21 23:59:59')]
        else: # week4
            df_filtered = df[(df['timestamp'] >= '2026-01-22') & (df['timestamp'] <= '2026-01-28 23:59:59')]
    else: # monthly
        year, month = map(int, period_value.split('-'))
        df_filtered = df[(df['timestamp'].dt.year == year) & (df['timestamp'].dt.month == month)]
        
    return df_filtered

def compute_report_stats(df):
    """Computes aggregate summary stats for the filtered dataframe."""
    if df.empty:
        return {}
        
    total_records = len(df)
    avg_cpu = round(df['cpu_usage_percent'].mean(), 1)
    avg_memory = round(df['memory_usage_percent'].mean(), 1)
    avg_latency = round(df['latency_ms'].mean(), 1)
    avg_bandwidth = round(df['bandwidth_usage_mbps'].mean(), 1)
    avg_packet_loss = round(df['packet_loss_percent'].mean(), 2)
    avg_connections = round(df['active_connections'].mean(), 0)
    avg_throughput = round(df['throughput_mbps'].mean(), 1)
    
    # Attack counts
    attack_counts = df['attack_type'].value_counts().to_dict()
    attacks_total = sum([v for k, v in attack_counts.items() if k != 'Normal'])
    attacks_pct = round(attacks_total / total_records * 100, 1) if total_records > 0 else 0
    
    # Status counts
    status_counts = df['network_status'].value_counts().to_dict()
    critical_total = status_counts.get('Critical', 0)
    critical_pct = round(critical_total / total_records * 100, 1) if total_records > 0 else 0
    
    # Protocol counts
    protocol_counts = df['protocol'].value_counts().to_dict()
    
    return {
        'total_records': total_records,
        'avg_cpu': avg_cpu,
        'avg_memory': avg_memory,
        'avg_latency': avg_latency,
        'avg_bandwidth': avg_bandwidth,
        'avg_packet_loss': avg_packet_loss,
        'avg_connections': int(avg_connections),
        'avg_throughput': avg_throughput,
        'attack_counts': attack_counts,
        'attacks_total': attacks_total,
        'attacks_pct': attacks_pct,
        'status_counts': status_counts,
        'critical_total': critical_total,
        'critical_pct': critical_pct,
        'protocol_counts': protocol_counts,
    }

@login_required
def reports_home(request):
    period_type = request.GET.get('period_type', 'monthly')
    period_value = request.GET.get('period_value')
    
    # Defaults
    if not period_value:
        if period_type == 'daily':
            period_value = '2026-01-01'
        elif period_type == 'weekly':
            period_value = 'week1'
        else:
            period_value = '2026-01'
            
    df = get_filtered_df(period_type, period_value)
    stats = compute_report_stats(df)
    
    # Periods for select inputs
    days = [f"2026-01-{i:02d}" for i in range(1, 29)]
    weeks = [('week1', 'Week 1 (Jan 1 - Jan 7)'),
             ('week2', 'Week 2 (Jan 8 - Jan 14)'),
             ('week3', 'Week 3 (Jan 15 - Jan 21)'),
             ('week4', 'Week 4 (Jan 22 - Jan 28)')]
    months = [('2026-01', 'January 2026')]

    # Get sample anomalous records for preview
    anomalies = []
    if not df.empty:
        anomalies_df = df[df['attack_type'] != 'Normal'].head(5)
        anomalies = anomalies_df.to_dict(orient='records')

    return render(request, 'reports/reports_home.html', {
        'period_type': period_type,
        'period_value': period_value,
        'stats': stats,
        'days': days,
        'weeks': weeks,
        'months': months,
        'anomalies': anomalies,
    })

def generate_report_chart(df):
    """Generates a matplotlib bar chart of attack distribution and returns BytesIO."""
    counts = df['attack_type'].value_counts()
    fig, ax = plt.subplots(figsize=(6, 3))
    colors = ['#2ea043', '#f78166', '#ffa657', '#d2a8ff', '#ff7b72']
    counts.plot(kind='barh', color=colors[:len(counts)], ax=ax, width=0.6)
    
    ax.set_title('Attack Classification Breakdown', fontsize=11, fontweight='bold', pad=10)
    ax.set_xlabel('Count')
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    plt.tight_layout()
    
    img_buf = io.BytesIO()
    plt.savefig(img_buf, format='png', dpi=150)
    img_buf.seek(0)
    plt.close(fig)
    return img_buf

@login_required
def export_pdf(request):
    period_type = request.GET.get('period_type', 'monthly')
    period_value = request.GET.get('period_value', '2026-01')
    
    df = get_filtered_df(period_type, period_value)
    stats = compute_report_stats(df)
    
    if df.empty:
        return HttpResponse("No records found for the selected period to generate PDF.", content_type="text/plain")

    # Set up Response
    filename = f"NetGuard_Report_{period_type}_{period_value}.pdf"
    response = HttpResponse(content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'

    # Build PDF Document
    doc = SimpleDocTemplate(response, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    
    # Custom Styles
    title_style = ParagraphStyle(
        'TitleStyle', parent=styles['Heading1'],
        fontName='Helvetica-Bold', fontSize=22, textColor=colors.HexColor('#0d233a'),
        alignment=1, spaceAfter=8
    )
    subtitle_style = ParagraphStyle(
        'SubtitleStyle', parent=styles['Normal'],
        fontName='Helvetica', fontSize=10, textColor=colors.HexColor('#555555'),
        alignment=1, spaceAfter=25
    )
    heading_style = ParagraphStyle(
        'HeadingStyle', parent=styles['Heading2'],
        fontName='Helvetica-Bold', fontSize=14, textColor=colors.HexColor('#0d233a'),
        spaceBefore=15, spaceAfter=8
    )
    body_style = ParagraphStyle(
        'BodyStyle', parent=styles['Normal'],
        fontName='Helvetica', fontSize=9.5, textColor=colors.HexColor('#333333'),
        leading=14, spaceAfter=15
    )
    
    story = []
    
    # Header
    story.append(Paragraph("NetGuard AI Security Report", title_style))
    story.append(Paragraph(f"Period: {period_type.capitalize()} ({period_value})  |  Generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", subtitle_style))
    
    # Executive Summary Paragraph
    summary_text = (
        f"This automated security intelligence report compiles network traffic records and anomaly telemetry. "
        f"A total of <b>{stats['total_records']:,}</b> network events were processed during the monitored period. "
        f"Of all processed records, <b>{stats['attacks_total']:,} ({stats['attacks_pct']}%)</b> were classified as security threats "
        f"including DDoS, Botnets, and BruteForce intrusions. Overall network health status flagged "
        f"<b>{stats['critical_total']:,} ({stats['critical_pct']}%)</b> records as Critical status."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 10))
    
    # Stats Table
    story.append(Paragraph("Key Network Telemetry Summary", heading_style))
    data = [
        [Paragraph("<b>Metric</b>", body_style), Paragraph("<b>Monistered Average</b>", body_style), Paragraph("<b>Metric</b>", body_style), Paragraph("<b>Monistered Average</b>", body_style)],
        ["CPU Usage", f"{stats['avg_cpu']}%", "Latency", f"{stats['avg_latency']} ms"],
        ["Memory Usage", f"{stats['avg_memory']}%", "Jitter", f"{df['jitter_ms'].mean():.2f} ms" if not df.empty else "N/A"],
        ["Bandwidth Usage", f"{stats['avg_bandwidth']} Mbps", "Packet Loss", f"{stats['avg_packet_loss']}%"],
        ["Throughput", f"{stats['avg_throughput']} Mbps", "Active Connections", f"{stats['avg_connections']:,}"],
    ]
    t = Table(data, colWidths=[130, 130, 130, 130])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f2f2f2')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cccccc')),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('TOPPADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 15))

    # Threat Distribution Table
    story.append(Paragraph("Intrusion and Threat Telemetry", heading_style))
    threat_data = [[Paragraph("<b>Classification</b>", body_style), Paragraph("<b>Event Count</b>", body_style), Paragraph("<b>Percentage</b>", body_style)]]
    for attack, val in stats['attack_counts'].items():
        pct = round(val / stats['total_records'] * 100, 1)
        threat_data.append([attack, f"{val:,}", f"{pct}%"])
        
    t2 = Table(threat_data, colWidths=[180, 170, 170])
    t2.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0d233a')),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cccccc')),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('TOPPADDING', (0,0), (-1,-1), 5),
    ]))
    for i in range(1, len(threat_data)):
        if threat_data[i][0] != 'Normal':
            t2.setStyle(TableStyle([('BACKGROUND', (0, i), (-1, i), colors.HexColor('#fdf3f2'))]))
    story.append(t2)
    story.append(Spacer(1, 15))
    
    # Insert Dynamic Chart
    chart_buf = generate_report_chart(df)
    story.append(Image(chart_buf, width=400, height=200))
    
    # Build Document
    doc.build(story)
    return response

@login_required
def export_excel(request):
    period_type = request.GET.get('period_type', 'monthly')
    period_value = request.GET.get('period_value', '2026-01')
    
    df = get_filtered_df(period_type, period_value)
    stats = compute_report_stats(df)
    
    if df.empty:
        return HttpResponse("No records found for the selected period to generate Excel.", content_type="text/plain")

    # Set up Response
    filename = f"NetGuard_Report_{period_type}_{period_value}.xlsx"
    response = HttpResponse(content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'

    wb = Workbook()
    
    # Sheet 1: Executive Summary
    ws1 = wb.active
    ws1.title = "Executive Summary"
    ws1.views.sheetView[0].showGridLines = True
    
    # Style definitions
    font_title = Font(name='Segoe UI', size=16, bold=True, color='0D233A')
    font_section = Font(name='Segoe UI', size=12, bold=True, color='1F4E79')
    font_header = Font(name='Segoe UI', size=10, bold=True, color='FFFFFF')
    font_bold = Font(name='Segoe UI', size=10, bold=True)
    font_regular = Font(name='Segoe UI', size=10)
    
    fill_header = PatternFill(start_color='1F4E79', end_color='1F4E79', fill_type='solid')
    fill_sub_header = PatternFill(start_color='E9EEF4', end_color='E9EEF4', fill_type='solid')
    fill_anomaly = PatternFill(start_color='FCECEB', end_color='FCECEB', fill_type='solid')
    
    align_center = Alignment(horizontal='center', vertical='center')
    align_left = Alignment(horizontal='left', vertical='center')
    
    border_thin = Border(
        left=Side(style='thin', color='CCCCCC'),
        right=Side(style='thin', color='CCCCCC'),
        top=Side(style='thin', color='CCCCCC'),
        bottom=Side(style='thin', color='CCCCCC')
    )
    
    # Title Block
    ws1['A1'] = "NetGuard AI Security Dashboard"
    ws1['A1'].font = font_title
    ws1['A2'] = f"Report Type: {period_type.capitalize()} ({period_value})  |  Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    ws1['A2'].font = Font(name='Segoe UI', size=9, italic=True)
    
    # Overview metrics
    ws1['A4'] = "System Overview Metrics"
    ws1['A4'].font = font_section
    
    metrics = [
        ("Total Network Records", stats['total_records']),
        ("Average CPU Utilization", f"{stats['avg_cpu']}%"),
        ("Average Memory Utilization", f"{stats['avg_memory']}%"),
        ("Average Latency", f"{stats['avg_latency']} ms"),
        ("Average Bandwidth Usage", f"{stats['avg_bandwidth']} Mbps"),
        ("Average Throughput", f"{stats['avg_throughput']} Mbps"),
        ("Average Packet Loss", f"{stats['avg_packet_loss']}%"),
        ("Average Active Connections", stats['avg_connections']),
        ("Total Detected Intrusions", stats['attacks_total']),
        ("Intrusion Percentage", f"{stats['attacks_pct']}%"),
    ]
    
    ws1.cell(row=5, column=1, value="Telemetry Parameter").font = font_header
    ws1.cell(row=5, column=1).fill = fill_header
    ws1.cell(row=5, column=1).border = border_thin
    ws1.cell(row=5, column=2, value="Value").font = font_header
    ws1.cell(row=5, column=2).fill = fill_header
    ws1.cell(row=5, column=2).border = border_thin
    
    for r_idx, (m_name, m_val) in enumerate(metrics, start=6):
        c1 = ws1.cell(row=r_idx, column=1, value=m_name)
        c2 = ws1.cell(row=r_idx, column=2, value=m_val)
        c1.font = font_regular
        c2.font = font_bold
        c1.border = border_thin
        c2.border = border_thin
        if "Intrusions" in m_name or "Percentage" in m_name:
            if stats['attacks_total'] > 0:
                c1.fill = fill_anomaly
                c2.fill = fill_anomaly
                
    # Attack Distribution Table on Summary page
    start_r = 18
    ws1.cell(row=start_r, column=1, value="Attack Classification").font = font_section
    
    ws1.cell(row=start_r+1, column=1, value="Classification Type").font = font_header
    ws1.cell(row=start_r+1, column=1).fill = fill_header
    ws1.cell(row=start_r+1, column=1).border = border_thin
    ws1.cell(row=start_r+1, column=2, value="Count").font = font_header
    ws1.cell(row=start_r+1, column=2).fill = fill_header
    ws1.cell(row=start_r+1, column=2).border = border_thin
    ws1.cell(row=start_r+1, column=3, value="Percentage").font = font_header
    ws1.cell(row=start_r+1, column=3).fill = fill_header
    ws1.cell(row=start_r+1, column=3).border = border_thin
    
    curr_r = start_r + 2
    for attack, val in stats['attack_counts'].items():
        pct = round(val / stats['total_records'] * 100, 1)
        c1 = ws1.cell(row=curr_r, column=1, value=attack)
        c2 = ws1.cell(row=curr_r, column=2, value=val)
        c3 = ws1.cell(row=curr_r, column=3, value=f"{pct}%")
        
        for c in [c1, c2, c3]:
            c.font = font_regular
            c.border = border_thin
        c2.font = font_bold
        
        if attack != 'Normal':
            c1.fill = fill_anomaly
            c2.fill = fill_anomaly
            c3.fill = fill_anomaly
        curr_r += 1
        
    # Sheet 2: Anomalous Logs
    ws2 = wb.create_sheet(title="Security Incidents")
    ws2.views.sheetView[0].showGridLines = True
    
    anomaly_cols = [
        'record_id', 'timestamp', 'device_id', 'source_ip', 'destination_ip',
        'protocol', 'packet_size', 'bandwidth_usage_mbps', 'latency_ms',
        'cpu_usage_percent', 'anomaly_score', 'attack_type', 'network_status'
    ]
    
    # Headers
    for c_idx, col in enumerate(anomaly_cols, start=1):
        cell = ws2.cell(row=1, column=c_idx, value=col.upper().replace('_', ' '))
        cell.font = font_header
        cell.fill = fill_header
        cell.alignment = align_center
        cell.border = border_thin
        
    # Filter only anomalous rows
    anomalous_df = df[df['attack_type'] != 'Normal']
    
    for r_idx, row in enumerate(anomalous_df.to_dict(orient='records'), start=2):
        for c_idx, col in enumerate(anomaly_cols, start=1):
            val = row.get(col)
            # format datetime
            if isinstance(val, pd.Timestamp) or isinstance(val, datetime.datetime):
                val = val.strftime('%Y-%m-%d %H:%M:%S')
                
            cell = ws2.cell(row=r_idx, column=c_idx, value=val)
            cell.font = font_regular
            cell.border = border_thin
            cell.fill = fill_anomaly
            
            # format numbers
            if col in ['record_id', 'packet_size']:
                cell.number_format = '#,##0'
            elif col in ['bandwidth_usage_mbps', 'latency_ms', 'cpu_usage_percent', 'anomaly_score']:
                cell.number_format = '0.00'
                
    # Autofit columns
    for ws in [ws1, ws2]:
        for col in ws.columns:
            max_len = max(len(str(cell.value or '')) for cell in col)
            col_letter = get_column_letter(col[0].column)
            ws.column_dimensions[col_letter].width = max(max_len + 3, 12)
            
    wb.save(response)
    return response
