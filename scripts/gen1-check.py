#!/usr/bin/env python3
"""Check the release export against its bundled benchmark without a dataset."""
import hashlib
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL = ROOT / "internal/inference/models/horatius-ml-gen1.json"
REPORT = ROOT / "research/open-data/gen1/report.json"
MODEL_SHA256 = "a6965522f03627f3d457e81d973699297baf3fc458776dede2547d8287ec5302"
REPORT_SHA256 = "9159dae8f5662e948b37ba80006ab52d077493e66004809e8d73030e11eb5c3b"
DATASET_SHA256 = "72977977ba3bda0ad35f7443aac0e5e374eded523eecf95384921d8d63fb8394"
FEATURES = [
    "HTTP_RESPONSE_2XX", "HTTP_RESPONSE_3XX", "HTTP_RESPONSE_4XX",
    "HTTP_RESPONSE_5XX", "GET_METHOD", "POST_METHOD", "HEAD_METHOD",
    "OTHER_METHOD", "UNASSIGNED",
]


def require(condition, message):
    """Stop the release check when the supplied condition fails."""
    if not condition:
        raise SystemExit(f"Gen1 release check failed: {message}")


def read_checked(path, digest):
    """Compare the file digest with the approved value before you decode the JSON data."""
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f"{path.name} digest")
    return json.loads(data)


def main():
    """Check the Gen1 model and the benchmark results against the release record."""
    model = read_checked(MODEL, MODEL_SHA256)
    report = read_checked(REPORT, REPORT_SHA256)
    require(model["schema"] == 1 and model["kind"] == "aristotle-automation-logistic-v1"
            and model["calibrated"] is False, "schema or model type")
    require(report["fixture"] is False, "fixture report")
    require(model["dataset_sha256"] == report["dataset_sha256"] == DATASET_SHA256,
            "dataset digest metadata")
    experiment = report["experiments"]["logistic-nine"]
    heldout = experiment["test_at_0_5"]
    require(model["features"] == experiment["features"] == FEATURES, "feature order")
    counts = report["split_counts"]
    require(model["training_count_nonrobot_robot"] == counts["train"], "training counts")
    require(model["test_count_nonrobot_robot"] == counts["test"] == heldout["counts_nonrobot_robot"],
            "test counts")
    require(model["excluded_rows"] == sum(counts["validation"]), "validation count")
    require(sum(item["total"] for item in report["audit_by_class"])
            == sum(sum(group) for group in counts.values()), "dataset population")
    matrix = model["confusion_actual_predicted"]
    require(matrix == heldout["confusion_actual_predicted"] == [[9714, 38], [91, 224]],
            "confusion matrix")
    require([sum(row) for row in matrix] == counts["test"], "confusion matrix totals")
    weights = model["weights"]
    require(len(weights) == 10 and all(math.isfinite(model_weight) and abs(model_weight) <= 100 for model_weight in weights),
            "invalid coefficients")

    for missing, expected in [(0, .026214426031713735), (.5, .33574064780147345),
                              (1, .9046689833299033)]:
        features = [1, 0, 0, 0, 1, 0, 0, 0, missing]
        margin = weights[0]
        for weight, value in zip(weights[1:], features):
            margin += weight * value
        require(math.isclose(1 / (1 + math.exp(-margin)), expected, abs_tol=1e-12),
                "reference prediction")
    tn, fp = matrix[0]
    fn, tp = matrix[1]
    for name, value in {
        "precision": tp / (tp + fp),
        "recall": tp / (tp + fn),
        "false_positive_rate": fp / (tn + fp),
        "balanced_accuracy": (tp / (tp + fn) + tn / (tn + fp)) / 2,
    }.items():
        require(math.isclose(value, heldout[name], abs_tol=1e-12), name)
    print("PASS: Gen1 release digests, benchmark metadata, reported metrics and reference formula.")
    print("Original dataset and compiled runtime still require separate checks.")


if __name__ == "__main__":
    main()
