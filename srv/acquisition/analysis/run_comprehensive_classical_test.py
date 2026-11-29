#!/usr/bin/env python3

from pathlib import Path
import json
import time

import joblib
import numpy as np
import pandas as pd

from scipy import sparse
from sklearn.base import clone
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)

BASE = Path("/srv/acquisition/analysis")
DATASET = BASE / "dataset"
FEATURES = BASE / "features"
BASELINE = BASE / "results/baseline_ml"
OUTPUT = BASE / "results/comprehensive_classical_test"

REPRESENTATIONS = {
    "pe": FEATURES / "pe",
    "dll": FEATURES / "dll",
    "api": FEATURES / "api",
    "pe_dll": FEATURES / "combined/pe_dll",
    "pe_api": FEATURES / "combined/pe_api",
    "pe_dll_api": FEATURES / "combined/pe_dll_api",
}

MODELS = [
    "random_forest",
    "svm",
    "xgboost",
]

def main():

    OUTPUT.mkdir(parents=True, exist_ok=False)

    train = pd.read_csv(DATASET / "train.csv")
    validation = pd.read_csv(DATASET / "validation.csv")
    test = pd.read_csv(DATASET / "test.csv")

    development = pd.concat(
        [train, validation],
        ignore_index=True
    )

    assert len(development) == 1375
    assert len(test) == 243

    assert development["sha256"].is_unique
    assert test["sha256"].is_unique

    assert not (
        set(development["sha256"])
        & set(test["sha256"])
    )

    y_dev = development["family"].to_numpy()
    y_test = test["family"].to_numpy()

    classes = sorted(set(y_dev))

    assert len(classes) == 12
    assert set(y_test) == set(classes)

    class_to_id = {
        family: idx
        for idx, family in enumerate(classes)
    }

    y_dev_encoded = np.array(
        [class_to_id[x] for x in y_dev],
        dtype=np.int32
    )

    config = {
        "protocol": "train+validation -> held-out test",
        "development_samples": len(development),
        "test_samples": len(test),
        "random_state": 42,
        "classes": classes,
        "representations": list(REPRESENTATIONS),
        "models": MODELS,
        "configurations": 18,
        "preprocessing": "frozen training-fitted artifacts",
        "hyperparameters": "cloned from saved baseline models",
        "test_used_for_model_selection": False,
        "evaluation_type": "retrospective held-out extension"
    }

    with open(OUTPUT / "experiment_config.json", "w") as f:
        json.dump(config, f, indent=2)

    results = []
    completed = 0

    for representation, directory in REPRESENTATIONS.items():

        X_train = sparse.load_npz(directory / "train.npz")
        X_val = sparse.load_npz(directory / "validation.npz")
        X_test = sparse.load_npz(directory / "test.npz")

        X_dev = sparse.vstack(
            [X_train, X_val],
            format="csr"
        )

        assert X_train.shape[0] == len(train)
        assert X_val.shape[0] == len(validation)
        assert X_dev.shape[0] == len(y_dev)
        assert X_test.shape[0] == len(y_test)
        assert X_dev.shape[1] == X_test.shape[1]

        for model_name in MODELS:

            experiment = f"{representation}__{model_name}"
            experiment_dir = OUTPUT / experiment
            experiment_dir.mkdir()

            print("\n" + "=" * 75, flush=True)
            print(
                f"[{completed + 1}/18] {experiment}",
                flush=True
            )
            print("Development:", X_dev.shape, flush=True)
            print("Test:", X_test.shape, flush=True)

            baseline_model = joblib.load(
                BASELINE / experiment / "model.joblib"
            )

            model = clone(baseline_model)

            start = time.perf_counter()

            model.fit(
                X_dev,
                y_dev_encoded
                if model_name == "xgboost"
                else y_dev
            )

            fit_time = time.perf_counter() - start

            start = time.perf_counter()

            predictions = model.predict(X_test)

            prediction_time = time.perf_counter() - start

            if model_name == "xgboost":
                predictions = np.array([
                    classes[int(x)]
                    for x in predictions
                ])

            precision, recall, macro_f1, _ = (
                precision_recall_fscore_support(
                    y_test,
                    predictions,
                    labels=classes,
                    average="macro",
                    zero_division=0
                )
            )

            _, _, weighted_f1, _ = (
                precision_recall_fscore_support(
                    y_test,
                    predictions,
                    labels=classes,
                    average="weighted",
                    zero_division=0
                )
            )

            metrics = {
                "representation": representation,
                "model": model_name,
                "feature_dimensions": X_dev.shape[1],
                "development_samples": len(y_dev),
                "test_samples": len(y_test),
                "accuracy": float(
                    accuracy_score(y_test, predictions)
                ),
                "macro_precision": float(precision),
                "macro_recall": float(recall),
                "macro_f1": float(macro_f1),
                "weighted_f1": float(weighted_f1),
                "correct_predictions": int(
                    np.sum(y_test == predictions)
                ),
                "incorrect_predictions": int(
                    np.sum(y_test != predictions)
                ),
                "fit_time_seconds": float(fit_time),
                "prediction_time_seconds": float(prediction_time)
            }

            report = classification_report(
                y_test,
                predictions,
                labels=classes,
                output_dict=True,
                zero_division=0
            )

            cm = confusion_matrix(
                y_test,
                predictions,
                labels=classes
            )

            pd.DataFrame(
                cm,
                index=classes,
                columns=classes
            ).to_csv(
                experiment_dir / "confusion_matrix.csv"
            )

            pd.DataFrame({
                "sha256": test["sha256"],
                "actual_family": y_test,
                "predicted_family": predictions,
                "correct": y_test == predictions
            }).to_csv(
                experiment_dir / "test_predictions.csv",
                index=False
            )

            with open(
                experiment_dir / "classification_report.json",
                "w"
            ) as f:
                json.dump(report, f, indent=2)

            with open(
                experiment_dir / "test_metrics.json",
                "w"
            ) as f:
                json.dump(metrics, f, indent=2)

            with open(
                experiment_dir / "model_parameters.json",
                "w"
            ) as f:
                json.dump(
                    model.get_params(),
                    f,
                    indent=2,
                    default=str
                )

            joblib.dump(
                model,
                experiment_dir / "model.joblib"
            )

            results.append(metrics)

            pd.DataFrame(results).to_csv(
                OUTPUT / "test_results.csv",
                index=False
            )

            completed += 1

            print(
                f"Accuracy: {metrics['accuracy']:.6f}",
                flush=True
            )

            print(
                f"Macro-F1: {metrics['macro_f1']:.6f}",
                flush=True
            )

            print(
                f"Training time: {fit_time:.2f}s",
                flush=True
            )

    assert completed == 18

    print("\n" + "=" * 75)
    print("COMPREHENSIVE CLASSICAL EVALUATION COMPLETE")
    print("Configurations completed:", completed)
    print("Results:", OUTPUT / "test_results.csv")
    print("=" * 75)

if __name__ == "__main__":
    main()
