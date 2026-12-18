#!/usr/bin/env python3

from pathlib import Path
import json

import numpy as np
import pandas as pd

from scipy.stats import binomtest, t
from sklearn.metrics import f1_score, accuracy_score


BASE = Path("/srv/acquisition/analysis")
RESULTS = BASE / "results"
OUT = RESULTS / "statistical_analysis"

SEED = 42
BOOTSTRAP_ITERATIONS = 10000
ALPHA = 0.05

REPS = [
    "pe",
    "dll",
    "api",
    "pe_dll",
    "pe_api",
    "pe_dll_api",
]

MODELS = [
    "random_forest",
    "svm",
    "xgboost",
    "mlp",
]

COMPARATORS = [
    "random_forest",
    "xgboost",
]


def holm_adjust(p_values):

    p_values = np.asarray(p_values, dtype=float)
    order = np.argsort(p_values)
    m = len(p_values)

    adjusted_sorted = np.maximum.accumulate(
        (m - np.arange(m)) * p_values[order]
    )

    adjusted = np.empty(m)
    adjusted[order] = np.minimum(
        adjusted_sorted, 1.0
    )

    return adjusted


def macro_f1(y, pred, n_classes):

    cm = np.bincount(
        n_classes * y + pred,
        minlength=n_classes ** 2,
    ).reshape(n_classes, n_classes)

    tp = np.diag(cm)
    denominator = cm.sum(axis=0) + cm.sum(axis=1)

    scores = np.divide(
        2.0 * tp,
        denominator,
        out=np.zeros(n_classes, dtype=float),
        where=denominator != 0,
    )

    return float(scores.mean())


def load_predictions(rep, model, reference):

    if model == "mlp":
        path = (
            RESULTS / "comprehensive_mlp_test"
            / rep / "test_predictions.csv"
        )
    else:
        path = (
            RESULTS / "comprehensive_classical_test"
            / f"{rep}__{model}"
            / "test_predictions.csv"
        )

    df = pd.read_csv(path)

    df = df.rename(
        columns={"family": "actual_family"}
    )

    assert len(df) == 243
    assert df["sha256"].is_unique
    assert df["sha256"].notna().all()

    assert set(df["sha256"]) == set(
        reference["sha256"]
    )

    df = df.set_index("sha256").loc[
        reference["sha256"]
    ].reset_index()

    assert np.array_equal(
        df["actual_family"].to_numpy(),
        reference["family"].to_numpy(),
    )

    assert df["predicted_family"].isin(
        reference["family"].unique()
    ).all()

    calculated_correct = (
        df["actual_family"]
        == df["predicted_family"]
    ).to_numpy()

    assert np.array_equal(
        calculated_correct,
        df["correct"].to_numpy(dtype=bool),
    )

    return df


def corrected_cv_test(differences):

    differences = np.asarray(
        differences, dtype=float
    )

    n = len(differences)

    assert n == 15

    mean = differences.mean()
    variance = differences.var(ddof=1)

    # Nadeau-Bengio-style variance correction
    # validation / training = 275 / 1100

    correction = (1 / n) + (275 / 1100)

    se = np.sqrt(correction * variance)

    if se == 0:

        statistic = (
            0.0 if mean == 0
            else np.sign(mean) * np.inf
        )

        p_value = 1.0 if mean == 0 else 0.0

    else:

        statistic = mean / se

        p_value = 2 * t.sf(
            abs(statistic),
            df=n - 1,
        )

    critical = t.ppf(
        1 - ALPHA / 2,
        df=n - 1,
    )

    return {
        "cv_mean_difference": float(mean),
        "cv_difference_std": float(
            differences.std(ddof=1)
        ),
        "cv_corrected_se": float(se),
        "cv_t_statistic": float(statistic),
        "cv_degrees_of_freedom": n - 1,
        "cv_p_value": float(p_value),
        "cv_ci_lower": float(mean - critical * se),
        "cv_ci_upper": float(mean + critical * se),
    }


def main():

    reference = pd.read_csv(
        BASE / "dataset/test.csv"
    )[["sha256", "family"]]

    assert len(reference) == 243
    assert reference["sha256"].is_unique
    assert reference["family"].notna().all()

    classes = sorted(reference["family"].unique())

    assert len(classes) == 12

    label_to_id = {
        label: i
        for i, label in enumerate(classes)
    }

    y = reference["family"].map(
        label_to_id
    ).to_numpy(dtype=np.int64)

    predictions = {}

    for rep in REPS:

        for model in MODELS:

            df = load_predictions(
                rep, model, reference
            )

            predictions[(rep, model)] = (
                df["predicted_family"]
                .map(label_to_id)
                .to_numpy(dtype=np.int64)
            )

    print(
        "All 24 prediction files passed "
        "SHA and label alignment checks."
    )

    # Verify stored metrics against predictions.

    classical = pd.read_csv(
        RESULTS
        / "comprehensive_classical_test/test_results.csv"
    )

    mlp = pd.read_csv(
        RESULTS
        / "comprehensive_mlp_test/test_results.csv"
    )

    stored = pd.concat(
        [classical, mlp],
        ignore_index=True,
    ).set_index(["representation", "model"])

    assert len(stored) == 24
    assert stored.index.is_unique

    for key, pred in predictions.items():

        assert np.isclose(
            accuracy_score(y, pred),
            stored.loc[key, "accuracy"],
            atol=1e-10,
            rtol=0,
        )

        assert np.isclose(
            f1_score(
                y,
                pred,
                labels=list(range(12)),
                average="macro",
                zero_division=0,
            ),
            stored.loc[key, "macro_f1"],
            atol=1e-10,
            rtol=0,
        )

    print("All stored accuracy and Macro-F1 values verified.")

    cv = pd.read_csv(
        RESULTS
        / "repeated_cross_validation/fold_metrics.csv"
    )

    assert len(cv) == 360

    assert not cv.duplicated(
        ["repeat", "fold", "representation", "model"]
    ).any()

    assert (cv["train_samples"] == 1100).all()
    assert (cv["validation_samples"] == 275).all()

    assert np.isfinite(cv["macro_f1"]).all()

    expected_folds = {
        (r, f)
        for r in range(1, 4)
        for f in range(1, 6)
    }

    for rep in REPS:

        for model in MODELS:

            subset = cv[
                (cv["representation"] == rep)
                & (cv["model"] == model)
            ]

            assert set(zip(
                subset["repeat"],
                subset["fold"],
            )) == expected_folds

    OUT.mkdir(parents=True, exist_ok=False)

    # Identical stratified bootstrap samples
    # are reused across all configurations.

    rng = np.random.default_rng(SEED)

    strata = [
        np.flatnonzero(y == c)
        for c in range(len(classes))
    ]

    bootstrap_indices = np.concatenate(
        [
            rng.choice(
                indices,
                size=(
                    BOOTSTRAP_ITERATIONS,
                    len(indices),
                ),
                replace=True,
            )
            for indices in strata
        ],
        axis=1,
    )

    bootstrap_scores = {}
    individual_results = []

    for key, pred in predictions.items():

        rep, model = key

        scores = np.array([
            macro_f1(
                y[idx],
                pred[idx],
                len(classes),
            )
            for idx in bootstrap_indices
        ])

        bootstrap_scores[key] = scores

        lower, upper = np.quantile(
            scores, [0.025, 0.975]
        )

        individual_results.append({
            "representation": rep,
            "model": model,
            "test_accuracy": accuracy_score(y, pred),
            "test_macro_f1": macro_f1(
                y, pred, len(classes)
            ),
            "macro_f1_ci_lower": lower,
            "macro_f1_ci_upper": upper,
        })

        print(
            f"Bootstrap complete: {rep} / {model}",
            flush=True,
        )

    pd.DataFrame(individual_results).to_csv(
        OUT / "individual_confidence_intervals.csv",
        index=False,
    )

    rows = []

    for rep in REPS:

        for model in COMPARATORS:

            a = predictions[(rep, model)]
            b = predictions[(rep, "mlp")]

            correct_a = a == y
            correct_b = b == y

            a_only = int(
                (correct_a & ~correct_b).sum()
            )

            b_only = int(
                (~correct_a & correct_b).sum()
            )

            discordant = a_only + b_only

            mcnemar_p = (
                binomtest(
                    a_only,
                    discordant,
                    p=0.5,
                    alternative="two-sided",
                ).pvalue
                if discordant > 0
                else 1.0
            )

            boot_diff = (
                bootstrap_scores[(rep, model)]
                - bootstrap_scores[(rep, "mlp")]
            )

            lower, upper = np.quantile(
                boot_diff,
                [0.025, 0.975],
            )

            cv_rep = cv[
                cv["representation"] == rep
            ].pivot(
                index=["repeat", "fold"],
                columns="model",
                values="macro_f1",
            )

            differences = (
                cv_rep[model] - cv_rep["mlp"]
            ).to_numpy()

            row = {
                "representation": rep,
                "model_a": model,
                "model_b": "mlp",
                "both_correct": int(
                    (correct_a & correct_b).sum()
                ),
                "both_incorrect": int(
                    (~correct_a & ~correct_b).sum()
                ),
                "model_a_only_correct": a_only,
                "model_b_only_correct": b_only,
                "test_accuracy_difference": float(
                    correct_a.mean()
                    - correct_b.mean()
                ),
                "test_macro_f1_difference": (
                    macro_f1(y, a, len(classes))
                    - macro_f1(y, b, len(classes))
                ),
                "mcnemar_p_value": mcnemar_p,
                "bootstrap_ci_lower": lower,
                "bootstrap_ci_upper": upper,
                "bootstrap_ci_excludes_zero": bool(
                    lower > 0 or upper < 0
                ),
            }

            row.update(
                corrected_cv_test(differences)
            )

            rows.append(row)

    comparisons = pd.DataFrame(rows)

    assert len(comparisons) == 12

    for method in ["mcnemar", "cv"]:

        comparisons[f"{method}_p_holm"] = (
            holm_adjust(
                comparisons[f"{method}_p_value"]
            )
        )

        comparisons[f"{method}_significant"] = (
            comparisons[f"{method}_p_holm"] < ALPHA
        )

    comparisons.to_csv(
        OUT / "pairwise_statistical_tests.csv",
        index=False,
    )

    config = {
        "alpha": ALPHA,
        "bootstrap_iterations": BOOTSTRAP_ITERATIONS,
        "bootstrap_seed": SEED,
        "bootstrap_method": "paired stratified percentile",
        "bootstrap_intervals": "pointwise 95 percent",
        "mcnemar_method": "exact two-sided binomial",
        "cv_method": "corrected repeated CV t-test",
        "cv_variance_correction": "1/15 + 275/1100",
        "multiple_testing": "Holm per test method",
        "comparisons_per_method": 12,
        "comparison_direction": "classical minus MLP",
        "test_samples": 243,
        "cv_runs_per_configuration": 15,
        "model_retraining": False,
        "analysis_type": "retrospective comparative analysis",
    }

    (OUT / "statistical_config.json").write_text(
        json.dumps(config, indent=2)
    )

    print("\n========== STATISTICAL RESULTS ==========")

    print(comparisons[[
        "representation",
        "model_a",
        "test_macro_f1_difference",
        "bootstrap_ci_lower",
        "bootstrap_ci_upper",
        "mcnemar_p_holm",
        "cv_mean_difference",
        "cv_p_holm",
    ]].to_string(index=False))

    print("\nSTATISTICAL ANALYSIS COMPLETE")
    print("Results:", OUT)


if __name__ == "__main__":
    main()
