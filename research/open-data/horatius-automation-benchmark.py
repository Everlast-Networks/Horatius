#!/usr/bin/env python3
import argparse
import csv
import hashlib
import itertools
import json
import math
from pathlib import Path
import sys
from collections import Counter

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix, roc_curve)
from sklearn.model_selection import StratifiedGroupKFold
from xgboost import XGBClassifier
import sklearn
import xgboost

SHA = '72977977ba3bda0ad35f7443aac0e5e374eded523eecf95384921d8d63fb8394'
NINE = ['HTTP_RESPONSE_2XX', 'HTTP_RESPONSE_3XX', 'HTTP_RESPONSE_4XX',
        'HTTP_RESPONSE_5XX', 'GET_METHOD', 'POST_METHOD', 'HEAD_METHOD',
        'OTHER_METHOD', 'UNASSIGNED']
EXTRA = ['NUMBER_OF_REQUESTS', 'TOTAL_DURATION', 'AVERAGE_TIME',
         'STANDARD_DEVIATION', 'REPEATED_REQUESTS']
SEED = 731
TARGET_FPR = 0.01


def number(row, key):
    """Read one numeric field and reject a value that the experiment cannot use."""
    try:
        numeric_value = float(row[key])
        return numeric_value if math.isfinite(numeric_value) and numeric_value >= 0 else float('nan')
    except (ValueError, TypeError):
        return float('nan')


def label(value):
    """Convert a recognised source label to the class that the experiment uses."""
    normalised = value.strip().lower()
    if normalised in ('0', '0.0', 'false', 'human', 'nonrobot', 'non-robot'):
        return 0
    if normalised in ('1', '1.0', 'true', 'robot', 'bot'):
        return 1
    raise ValueError(f'Unknown ROBOT label: {value!r}')


def read_data(path):
    """Read the session records and prepare the features that the runtime can calculate."""
    counts = [Counter(), Counter()]
    rows, labels, groups, eligible = [], [], [], []
    ids = set()
    with path.open(encoding='utf-8-sig', newline='') as source_file:
        reader = csv.DictReader(source_file)
        required = ['ID', 'ROBOT'] + NINE + EXTRA
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames) or not set(required).issubset(reader.fieldnames):
            raise ValueError('Missing or duplicate CSV columns')
        for row in reader:
            class_id = label(row['ROBOT'])
            class_totals = counts[class_id]
            class_totals['total'] += 1
            if sum(tally['total'] for tally in counts) > 100000:
                raise ValueError('CSV exceeds 100,000 rows')
            sid = row['ID'].strip()
            if not sid or sid in ids:
                raise ValueError('Missing or duplicate session ID')
            ids.add(sid)
            features = np.array([number(row, column) for column in NINE], dtype=float)
            extra = np.array([number(row, column) for column in EXTRA], dtype=float)
            request_count, duration = extra[:2]
            count_ok = np.isfinite(request_count) and request_count == int(request_count) and 10 <= request_count <= 128
            duration_ok = np.isfinite(duration) and duration <= 900
            if not count_ok:
                class_totals['outside_alpha17_count_gate'] += 1
            if not duration_ok:
                class_totals['outside_alpha17_duration_gate'] += 1
            if not np.isfinite(features).all():
                class_totals['invalid_nine_features'] += 1
                continue
            status_total, method_total = features[:4].sum(), features[4:8].sum()
            scale = next((candidate_scale for candidate_scale in (1., 100.) if abs(status_total-candidate_scale) <= candidate_scale*.01 and abs(method_total-candidate_scale) <= candidate_scale*.01), None)
            if scale is None or features[8] > scale:
                class_totals['invalid_proportion_groups'] += 1
                continue
            features[:4] /= status_total
            features[4:8] /= method_total
            features[8] /= scale
            if np.isfinite(extra[4]) and extra[4] <= scale:
                extra[4] /= scale
            else:
                extra[4] = np.nan
            if not np.isfinite(request_count) or request_count < 1 or request_count != int(request_count):
                extra[0] = np.nan
            for column, numeric_value in zip(EXTRA, extra):
                if not np.isfinite(numeric_value):
                    class_totals['missing_' + column] += 1
            class_totals['accepted'] += 1
            gate = bool(count_ok and duration_ok)
            if gate:
                class_totals['accepted_alpha17_numeric_gates'] += 1
            rows.append(np.concatenate([features, extra]))
            labels.append(class_id)
            groups.append(hashlib.sha256(np.rint(features * 1e6).astype('<i8').tobytes()).hexdigest())
            eligible.append(gate)
    return (np.asarray(rows), np.asarray(labels), np.asarray(groups),
            np.asarray(eligible, dtype=bool), [dict(class_totals) for class_totals in counts])


def class_counts(class_labels):
    """Count the examples in each class so that the report shows the distribution of labels."""
    return np.bincount(class_labels, minlength=2).astype(int).tolist()


def split_data(feature_matrix, class_labels, groups):
    """Keep related observations together when you divide the records for training and evaluation."""
    folds = [test for _, test in StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(feature_matrix, class_labels, groups)]
    target = np.bincount(class_labels, minlength=2) * .2
    choices = []
    for validation_fold, test_fold in itertools.permutations(range(5), 2):
        val, test = folds[validation_fold], folds[test_fold]
        train = np.concatenate([folds[fold_index] for fold_index in range(5) if fold_index not in (validation_fold, test_fold)])
        counts = [np.bincount(class_labels[idx], minlength=2) for idx in (train, val, test)]
        if min(int(class_totals.min()) for class_totals in counts) < 20:
            continue
        loss = sum(float(np.sum(((class_totals-target)/np.maximum(target, 1))**2)) for class_totals in counts[1:])
        choices.append((loss, validation_fold, test_fold, train, val, test))
    if not choices:
        raise ValueError('No grouped split with at least 20 observations per class in each partition')
    _, _, _, train, val, test = min(choices, key=lambda selection: selection[:3])
    sets = [set(groups[indices]) for indices in (train, val, test)]
    if any(first_group & second_group for first_group,second_group in itertools.combinations(sets, 2)):
        raise RuntimeError('Feature group leakage')
    return train, val, test


def metrics(class_labels, probabilities, threshold):
    """Compare the predicted classes with the supplied labels at the specified threshold."""
    if len(class_labels) == 0 or len(set(class_labels)) < 2:
        return {'counts_nonrobot_robot': class_counts(class_labels), 'available': False}
    pred = probabilities >= threshold
    tn, fp, fn, tp = map(int, confusion_matrix(class_labels, pred, labels=[0,1]).ravel())
    precision = tp/(tp+fp) if tp+fp else 0.
    recall = tp/(tp+fn)
    fpr = fp/(fp+tn)
    return {'available': True, 'counts_nonrobot_robot': class_counts(class_labels),
            'confusion_actual_predicted': [[tn,fp],[fn,tp]], 'precision': precision,
            'recall': recall, 'false_positive_rate': fpr,
            'f1': 2*precision*recall/(precision+recall) if precision+recall else 0.,
            'balanced_accuracy': (recall+1-fpr)/2,
            'accuracy': (tn+tp)/len(class_labels), 'average_precision': float(average_precision_score(class_labels,probabilities))}


def threshold_on_validation(class_labels, probabilities):
    """Select a threshold from the validation observations before you evaluate the reserved test records."""
    fpr, recall, thresholds = roc_curve(class_labels, probabilities, drop_intermediate=False)
    choices = [threshold_index for threshold_index in range(len(thresholds)) if np.isfinite(thresholds[threshold_index]) and fpr[threshold_index] <= TARGET_FPR and recall[threshold_index] > 0]
    if not choices:
        return None
    threshold_index = max(choices, key=lambda threshold_index: (recall[threshold_index], -fpr[threshold_index], thresholds[threshold_index]))
    return float(thresholds[threshold_index])


def benchmark(path, out, expected_sha=SHA):
    """Fit the candidate models and record their performance on the reserved observations."""
    if path.stat().st_size > 32*1024*1024:
        raise ValueError('CSV exceeds 32 MiB')
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if expected_sha is not None and digest != expected_sha:
        raise ValueError('CSV SHA-256 does not match the reviewed input')
    feature_matrix, class_labels, groups, gates, audit = read_data(path)
    train, val, test = split_data(feature_matrix, class_labels, groups)
    report = {'source': 'https://doi.org/10.5281/zenodo.3477932',
              'credit': 'Athanasios Lagopoulos and Grigorios Tsoumakas, Aristotle University of Thessaloniki (CC BY 4.0)',
              'dataset_sha256': digest, 'fixture': expected_sha is None,
              'versions': {'numpy': np.__version__, 'scikit_learn': sklearn.__version__, 'xgboost': xgboost.__version__},
              'seed': SEED, 'classes': ['nonrobot','robot'], 'audit_by_class': audit,
              'split_counts': {split_name: class_counts(class_labels[indices]) for split_name,indices in zip(('train','validation','test'), (train,val,test))},
              'split_groups': {split_name: len(set(groups[indices])) for split_name,indices in zip(('train','validation','test'), (train,val,test))},
              'alpha17_numeric_gate_counts': {split_name: class_counts(class_labels[indices[gates[indices]]]) for split_name,indices in zip(('train','validation','test'), (train,val,test))},
              'limitations': ['Original labels are conventional robot/nonrobot, not AI/human.', 'Duplicate feature groups are disjoint; source identity is unavailable.', 'Numeric duration gate reproduces alpha.17 without independently confirming academic time units.', 'Academic full sessions are not live rolling windows.', 'Extra features are offline only until semantic and runtime parity are established.', 'Scores are uncalibrated and must not be used for automatic blocking.'],
              'validation_target_fpr': TARGET_FPR, 'experiments': {}}
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    weights = len(train)/(2*np.bincount(class_labels[train],minlength=2)[class_labels[train]])
    for name, columns, tree in [('logistic-nine', NINE, False), ('xgboost-nine', NINE, True), ('xgboost-fourteen', NINE+EXTRA, True)]:
        print(f'Fitting {name}', flush=True)
        selected_features = feature_matrix[:, :len(columns)]
        if tree:
            model = XGBClassifier(n_estimators=64, max_depth=4, learning_rate=.1,
                                  min_child_weight=5, subsample=.9, colsample_bytree=.9,
                                  tree_method='hist', random_state=SEED, n_jobs=2,
                                  eval_metric='logloss', objective='binary:logistic')
        else:
            model = LogisticRegression(max_iter=1000, random_state=SEED)
        model.fit(selected_features[train], class_labels[train], sample_weight=weights)
        pv, pt = model.predict_proba(selected_features[val])[:,1], model.predict_proba(selected_features[test])[:,1]
        selected_threshold = threshold_on_validation(class_labels[val],pv)
        result = {'features': columns, 'threshold_selected_on_validation': selected_threshold,
                  'test_at_0_5': metrics(class_labels[test],pt,.5),
                  'alpha17_gate_test_at_0_5': metrics(class_labels[test][gates[test]],pt[gates[test]],.5)}
        if selected_threshold is not None:
            result.update({'validation_at_selected_threshold': metrics(class_labels[val],pv,selected_threshold),
                           'test_at_selected_threshold': metrics(class_labels[test],pt,selected_threshold),
                           'alpha17_gate_test_at_selected_threshold': metrics(class_labels[test][gates[test]],pt[gates[test]],selected_threshold)})
        if tree:
            file = out / f'{name}.json'
            model.get_booster().save_model(str(file))
            result['experimental_model_file'] = file.name
            result['model_bytes'] = file.stat().st_size
        report['experiments'][name] = result
    (out/'report.json').write_text(json.dumps(report, indent=2, allow_nan=False)+'\n', encoding='utf-8')
    print(f'Report: {out / "report.json"}', flush=True)
    return report


def main():
    """Read the input and output paths and run the comparison with the selected dataset."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('csv', type=Path)
    ap.add_argument('new_output_directory', type=Path)
    args = ap.parse_args()
    try:
        benchmark(args.csv, args.new_output_directory)
    except (OSError, ValueError, RuntimeError) as err:
        sys.exit(f'Benchmark stopped: {err}')


if __name__ == '__main__':
    main()
