import json
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from .models import ModelResult
from . import ml_engine


@login_required
def training_home(request):
    attack_trained = ModelResult.objects.filter(model_type='attack').exists()
    status_trained = ModelResult.objects.filter(model_type='status').exists()
    return render(request, 'training/home.html', {
        'attack_trained': attack_trained,
        'status_trained': status_trained,
    })


def _save_results(results, model_type, target_col):
    ModelResult.objects.filter(model_type=model_type).delete()
    for r in results:
        ModelResult.objects.create(
            name=f"{r['algorithm']} — {target_col}",
            model_type=model_type,
            algorithm=r['algorithm'],
            accuracy=r['accuracy'],
            precision=r['precision'],
            recall=r['recall'],
            f1_score=r['f1'],
            confusion_matrix=r['cm_json'],
            classification_report=r['report'],
            pkl_path=r['pkl_path'],
        )


@login_required
def train_attack(request):
    if request.method == 'POST':
        messages.info(request, 'Training attack detection models…')
        results = ml_engine.train_all('attack_type', 'attack')
        _save_results(results, 'attack', 'attack_type')
        request.session['attack_results'] = [
            {k: v for k, v in r.items() if k != 'cm_img'} for r in results
        ]
        request.session['attack_cm_imgs'] = {r['algorithm']: r['cm_img'] for r in results}
        request.session['attack_bar']  = ml_engine.comparison_bar_chart(results)
        request.session['attack_line'] = ml_engine.radar_line_chart(results)
        messages.success(request, 'Attack Detection models trained successfully!')
        return redirect('results_attack')
    return redirect('training')


@login_required
def train_status(request):
    if request.method == 'POST':
        results = ml_engine.train_all('network_status', 'status')
        _save_results(results, 'status', 'network_status')
        request.session['status_results'] = [
            {k: v for k, v in r.items() if k != 'cm_img'} for r in results
        ]
        request.session['status_cm_imgs'] = {r['algorithm']: r['cm_img'] for r in results}
        request.session['status_bar']  = ml_engine.comparison_bar_chart(results)
        request.session['status_line'] = ml_engine.radar_line_chart(results)
        messages.success(request, 'Network Status models trained successfully!')
        return redirect('results_status')
    return redirect('training')


@login_required
def results_attack(request):
    results  = request.session.get('attack_results', [])
    cm_imgs  = request.session.get('attack_cm_imgs', {})
    bar_img  = request.session.get('attack_bar', '')
    line_img = request.session.get('attack_line', '')
    db_rows  = ModelResult.objects.filter(model_type='attack')
    return render(request, 'training/results.html', {
        'results':    results,
        'cm_imgs':    cm_imgs,
        'bar_img':    bar_img,
        'line_img':   line_img,
        'db_rows':    db_rows,
        'title':      'Attack Detection',
        'model_type': 'attack',
    })


@login_required
def results_status(request):
    results  = request.session.get('status_results', [])
    cm_imgs  = request.session.get('status_cm_imgs', {})
    bar_img  = request.session.get('status_bar', '')
    line_img = request.session.get('status_line', '')
    db_rows  = ModelResult.objects.filter(model_type='status')
    return render(request, 'training/results.html', {
        'results':    results,
        'cm_imgs':    cm_imgs,
        'bar_img':    bar_img,
        'line_img':   line_img,
        'db_rows':    db_rows,
        'title':      'Network Status',
        'model_type': 'status',
    })


@login_required
def compare_models(request):
    attack_rows = list(ModelResult.objects.filter(model_type='attack').values())
    status_rows = list(ModelResult.objects.filter(model_type='status').values())
    bar_img  = request.session.get('attack_bar', '')
    line_img = request.session.get('attack_line', '')
    return render(request, 'training/compare.html', {
        'attack_rows': attack_rows,
        'status_rows': status_rows,
        'bar_img':     bar_img,
        'line_img':    line_img,
    })


@login_required
def data_visualize(request):
    pie_imgs = ml_engine.dataset_pie_charts()
    bar_img  = ml_engine.dataset_bar_chart()
    return render(request, 'training/visualize.html', {
        'pie_attack': pie_imgs['attack_type'],
        'pie_status': pie_imgs['network_status'],
        'bar_proto':  bar_img,
    })
