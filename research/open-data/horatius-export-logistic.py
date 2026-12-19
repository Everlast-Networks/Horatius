#!/usr/bin/env python3
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile

import numpy as np
import sklearn
import xgboost
from sklearn.linear_model import LogisticRegression


def load_benchmark():
    """Load the local benchmark so that the exporter uses the same calculations as the experiment."""
    path = Path(__file__).resolve().with_name('horatius-automation-benchmark.py')
    spec = importlib.util.spec_from_file_location('horatius_benchmark', path)
    if spec is None or spec.loader is None:
        raise ValueError('Original benchmark utility is required')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def export(csv_path, report_path, output, *, fixture=False):
    """Check the experiment record and write the logistic model in the format that Gen1 accepts."""
    benchmark_module = load_benchmark()
    if csv_path.stat().st_size > 32 * 1024 * 1024 or report_path.stat().st_size > 1024 * 1024:
        raise ValueError('Input size exceeds limit')
    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    report = json.loads(report_path.read_text(encoding='utf-8'))
    if report.get('fixture') is not fixture or (not fixture and digest != benchmark_module.SHA):
        raise ValueError('Unexpected dataset or fixture report')
    if report['dataset_sha256'] != digest or report['seed'] != benchmark_module.SEED:
        raise ValueError('Dataset or benchmark seed mismatch')
    if report['versions'] != {'numpy': np.__version__, 'scikit_learn': sklearn.__version__, 'xgboost': xgboost.__version__}:
        raise ValueError('Use the same Python package versions as the benchmark')
    feature_matrix, class_labels, groups, gates, audit = benchmark_module.read_data(csv_path)
    train, val, test = benchmark_module.split_data(feature_matrix, class_labels, groups)
    counts = {split_name: benchmark_module.class_counts(class_labels[indices]) for split_name, indices in zip(('train', 'validation', 'test'), (train, val, test))}
    if counts != report['split_counts'] or audit != report['audit_by_class']:
        raise ValueError('Dataset audit or split does not reproduce benchmark')
    if [len(set(groups[indices])) for indices in (train, val, test)] != [report['split_groups'][split_name] for split_name in ('train', 'validation', 'test')]:
        raise ValueError('Group counts do not reproduce benchmark')
    selected_features = feature_matrix[:, :9]
    weights = len(train) / (2 * np.bincount(class_labels[train], minlength=2)[class_labels[train]])
    model = LogisticRegression(max_iter=1000, random_state=benchmark_module.SEED)
    model.fit(selected_features[train], class_labels[train], sample_weight=weights)
    pt = model.predict_proba(selected_features[test])[:, 1]
    pv = model.predict_proba(selected_features[val])[:, 1]
    observed = benchmark_module.metrics(class_labels[test], pt, .5)
    gate_observed = benchmark_module.metrics(class_labels[test][gates[test]], pt[gates[test]], .5)
    expected = report['experiments']['logistic-nine']
    if expected['features'] != benchmark_module.NINE:
        raise ValueError('Unexpected feature ordering')
    for actual, key in ((observed, 'test_at_0_5'), (gate_observed, 'alpha17_gate_test_at_0_5')):
        target = expected[key]
        if actual['available'] != target['available'] or actual['counts_nonrobot_robot'] != target['counts_nonrobot_robot']:
            raise ValueError(f'Population mismatch: {key}')
        if actual['available'] and actual['confusion_actual_predicted'] != target['confusion_actual_predicted']:
            raise ValueError(f'Confusion matrix mismatch: {key}')
    threshold = benchmark_module.threshold_on_validation(class_labels[val], pv)
    if threshold is None or expected['threshold_selected_on_validation'] is None or not np.isclose(threshold, expected['threshold_selected_on_validation'], rtol=1e-6, atol=1e-8):
        raise ValueError('Validation threshold does not reproduce benchmark')
    coef = [float(model.intercept_[0])] + [float(weight) for weight in model.coef_[0]]
    if len(coef) != 10 or not np.isfinite(coef).all() or max(map(abs, coef)) > 100:
        raise ValueError('Model coefficients outside alpha.17 limits')
    margin = np.full(len(test), coef[0])
    for column_index in range(9):
        margin += coef[column_index + 1] * selected_features[test, column_index]
    parity = 1.0 / (1.0 + np.exp(-margin))
    if not np.allclose(parity, pt, rtol=1e-12, atol=1e-12) or not np.array_equal(parity >= .5, pt >= .5):
        raise ValueError('Native score formula parity check failed')
    candidate = {
        'schema': 1, 'kind': 'aristotle-automation-logistic-v1',
        'source': 'https://doi.org/10.5281/zenodo.3477932',
        'credit': 'Athanasios Lagopoulos and Grigorios Tsoumakas, Aristotle University of Thessaloniki; Web robot detection - Server logs (CC BY 4.0).',
        'dataset_sha256': digest, 'features': benchmark_module.NINE, 'weights': coef,
        'training_count_nonrobot_robot': counts['train'],
        'test_count_nonrobot_robot': counts['test'],
        'confusion_actual_predicted': observed['confusion_actual_predicted'],
        'excluded_rows': sum(tally['total'] for tally in audit) - len(train) - len(test),
        'calibrated': False,
    }
    if output.exists():
        raise ValueError('Output already exists; choose a new filename')
    fd, temp = tempfile.mkstemp(prefix='.horatius-export-', dir=output.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(candidate, stream, indent=2, allow_nan=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp, output)
    finally:
        os.unlink(temp)
    print(f'Exported advisory candidate: {output}')
    print(f'Final test confusion matrix at 0.5: {observed["confusion_actual_predicted"]}')
    print(f'Numeric gate test: {gate_observed.get("confusion_actual_predicted", "unavailable")}')
    print('This model is uncalibrated and does not establish AI identity.')
    return candidate


def main():
    """Read the file names and start the export with the specified training and evaluation records."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('new_candidate', type=Path)
    arguments = parser.parse_args()
    try:
        export(arguments.csv, arguments.report, arguments.new_candidate)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as err:
        sys.exit(f'Export stopped: {err}')


if __name__ == '__main__':
    main()
