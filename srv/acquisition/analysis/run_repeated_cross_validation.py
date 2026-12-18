#!/usr/bin/env python3

import os

os.environ["OMP_NUM_THREADS"] = "2"
os.environ["MKL_NUM_THREADS"] = "2"
os.environ["OPENBLAS_NUM_THREADS"] = "2"

from pathlib import Path
import json
import random
import time
import gc

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn

from scipy import sparse
from sklearn.base import clone
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import RepeatedStratifiedKFold
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
)
from torch.utils.data import DataLoader, TensorDataset


BASE = Path("/srv/acquisition/analysis")
OUT = BASE / "results/repeated_cross_validation"

SEED = 42
N_SPLITS = 5
N_REPEATS = 3
EPOCHS = 99
BATCH_SIZE = 32
LR = 0.001
DROPOUT = 0.10

torch.set_num_threads(2)
torch.set_num_interop_threads(1)

PE_NUMERIC = [
    "file_size",
    "number_of_sections",
    "characteristics",
    "entry_point",
    "image_base",
    "size_of_image",
    "size_of_headers",
    "subsystem",
    "dll_characteristics",
    "executable_sections",
    "readable_sections",
    "writable_sections",
    "total_raw_section_size",
    "total_virtual_section_size",
    "mean_section_entropy",
    "min_section_entropy",
    "max_section_entropy",
    "imported_dll_count",
    "imported_api_count",
    "unique_imported_api_count",
]

REPRESENTATIONS = [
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


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def tokenize_imports(text):
    if not isinstance(text, str):
        return []
    return [t for t in text.strip().split("|") if t]


def make_vectorizer():
    return TfidfVectorizer(
        tokenizer=tokenize_imports,
        preprocessor=None,
        token_pattern=None,
        lowercase=False,
        ngram_range=(1, 1),
        min_df=1,
        max_df=1.0,
        sublinear_tf=True,
        norm="l2",
        dtype=np.float32,
    )


def build_fold_features(train, val):

    pe = ColumnTransformer(
        [
            (
                "numeric",
                StandardScaler(),
                PE_NUMERIC,
            ),
            (
                "architecture",
                OneHotEncoder(
                    handle_unknown="ignore",
                    sparse_output=True,
                    dtype=np.float32,
                ),
                ["architecture"],
            ),
        ],
        sparse_threshold=1.0,
    )

    X_train = {
        "pe": sparse.csr_matrix(
            pe.fit_transform(train)
        )
    }

    X_val = {
        "pe": sparse.csr_matrix(
            pe.transform(val)
        )
    }

    for name, column in [
        ("dll", "imported_dll_names"),
        ("api", "imported_api_names"),
    ]:
        vectorizer = make_vectorizer()

        X_train[name] = vectorizer.fit_transform(
            train[column].fillna("")
        )

        X_val[name] = vectorizer.transform(
            val[column].fillna("")
        )

    combinations = {
        "pe_dll": ["pe", "dll"],
        "pe_api": ["pe", "api"],
        "pe_dll_api": ["pe", "dll", "api"],
    }

    for name, components in combinations.items():

        X_train[name] = sparse.hstack(
            [X_train[c] for c in components],
            format="csr",
        )

        X_val[name] = sparse.hstack(
            [X_val[c] for c in components],
            format="csr",
        )

    return X_train, X_val


class StaticMLP(nn.Module):

    def __init__(self, input_dim):
        super().__init__()

        self.network = nn.Sequential(
            nn.Linear(input_dim, 128),
            nn.ReLU(),
            nn.Dropout(DROPOUT),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Dropout(DROPOUT),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Dropout(DROPOUT),
            nn.Linear(32, 12),
        )

    def forward(self, x):
        return self.network(x)


def evaluate_mlp(X_train, y_train, X_val, seed):

    set_seed(seed)

    X_train = X_train.toarray().astype(np.float32)
    X_val = X_val.toarray().astype(np.float32)

    dataset = TensorDataset(
        torch.from_numpy(X_train),
        torch.from_numpy(
            y_train.astype(np.int64)
        ),
    )

    loader = DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=True,
        num_workers=0,
    )

    model = StaticMLP(X_train.shape[1])

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=LR,
    )

    criterion = nn.CrossEntropyLoss()

    for epoch in range(EPOCHS):

        model.train()

        for xb, yb in loader:

            optimizer.zero_grad()
            loss = criterion(model(xb), yb)
            loss.backward()
            optimizer.step()

    model.eval()

    with torch.no_grad():
        predictions = model(
            torch.from_numpy(X_val)
        ).argmax(dim=1).numpy()

    return predictions


def main():

    train = pd.read_csv(BASE / "dataset/train.csv")
    val = pd.read_csv(BASE / "dataset/validation.csv")

    development = pd.concat(
        [train, val],
        ignore_index=True,
    )

    assert len(development) == 1375
    assert development["sha256"].notna().all()
    assert development["sha256"].is_unique
    assert development["family"].notna().all()

    classes = sorted(
        development["family"].unique()
    )

    assert len(classes) == 12

    label_to_id = {
        family: idx
        for idx, family in enumerate(classes)
    }

    y = development["family"].map(
        label_to_id
    ).to_numpy(dtype=np.int64)

    OUT.mkdir(parents=True, exist_ok=False)

    config = {
        "protocol": "RepeatedStratifiedKFold",
        "development_samples": len(development),
        "n_splits": N_SPLITS,
        "n_repeats": N_REPEATS,
        "random_state": SEED,
        "representations": REPRESENTATIONS,
        "models": MODELS,
        "total_runs": 360,
        "test_partition_used": False,
        "preprocessing": "independently fitted per fold",
        "primary_metric": "macro_f1",
        "classical_hyperparameters": "cloned baseline models",
        "mlp_hidden_layers": [128, 64, 32],
        "mlp_dropout": DROPOUT,
        "mlp_epochs": EPOCHS,
        "mlp_batch_size": BATCH_SIZE,
        "mlp_learning_rate": LR,
        "mlp_optimizer": "Adam",
        "mlp_loss": "CrossEntropyLoss",
        "model_seed_policy": "42 + repeat index",
        "cpu_threads": 2,
        "classes": classes,
    }

    (OUT / "experiment_config.json").write_text(
        json.dumps(config, indent=2)
    )

    # Load verified baseline hyperparameters.

    templates = {}

    for rep in REPRESENTATIONS:

        for model_name in MODELS[:-1]:

            path = (
                BASE / "results/baseline_ml"
                / f"{rep}__{model_name}"
                / "model.joblib"
            )

            templates[(rep, model_name)] = clone(
                joblib.load(path)
            )

    splitter = RepeatedStratifiedKFold(
        n_splits=N_SPLITS,
        n_repeats=N_REPEATS,
        random_state=SEED,
    )

    results = []
    assignments = []
    completed = 0

    for split_index, (tr_idx, va_idx) in enumerate(
        splitter.split(development, y)
    ):

        repeat = split_index // N_SPLITS + 1
        fold = split_index % N_SPLITS + 1
        model_seed = SEED + repeat - 1

        print("\n" + "=" * 75, flush=True)
        print(
            f"REPEAT {repeat}/{N_REPEATS} | "
            f"FOLD {fold}/{N_SPLITS}",
            flush=True,
        )

        fold_train = development.iloc[tr_idx]
        fold_val = development.iloc[va_idx]

        assert len(fold_train) == 1100
        assert len(fold_val) == 275

        assert not (
            set(fold_train["sha256"])
            & set(fold_val["sha256"])
        )

        y_train = y[tr_idx]
        y_val = y[va_idx]

        assert len(np.unique(y_train)) == 12
        assert len(np.unique(y_val)) == 12

        assignments.append(pd.DataFrame({
            "repeat": repeat,
            "fold": fold,
            "sha256": fold_val["sha256"].to_numpy(),
            "family": fold_val["family"].to_numpy(),
        }))

        pd.concat(
            assignments,
            ignore_index=True,
        ).to_csv(
            OUT / "fold_assignments.csv",
            index=False,
        )

        X_train, X_val = build_fold_features(
            fold_train,
            fold_val,
        )

        fold_out = OUT / f"repeat_{repeat}_fold_{fold}"
        fold_out.mkdir()

        fold_predictions = []

        for rep in REPRESENTATIONS:

            Xt = X_train[rep]
            Xv = X_val[rep]

            assert Xt.shape[0] == len(y_train)
            assert Xv.shape[0] == len(y_val)
            assert Xt.shape[1] == Xv.shape[1]

            for model_name in MODELS:

                start = time.perf_counter()

                if model_name == "mlp":

                    predictions = evaluate_mlp(
                        Xt,
                        y_train,
                        Xv,
                        model_seed,
                    )

                else:

                    model = clone(
                        templates[(rep, model_name)]
                    )

                    params = {
                        "random_state": model_seed
                    }

                    if model_name in [
                        "random_forest",
                        "xgboost",
                    ]:
                        params["n_jobs"] = 2

                    model.set_params(**params)

                    model.fit(Xt, y_train)
                    predictions = model.predict(Xv)

                    del model

                elapsed = time.perf_counter() - start

                mp, mr, mf1, _ = (
                    precision_recall_fscore_support(
                        y_val,
                        predictions,
                        labels=list(range(12)),
                        average="macro",
                        zero_division=0,
                    )
                )

                _, _, wf1, _ = (
                    precision_recall_fscore_support(
                        y_val,
                        predictions,
                        labels=list(range(12)),
                        average="weighted",
                        zero_division=0,
                    )
                )

                accuracy = accuracy_score(
                    y_val,
                    predictions,
                )

                row = {
                    "repeat": repeat,
                    "fold": fold,
                    "seed": model_seed,
                    "representation": rep,
                    "model": model_name,
                    "feature_dimensions": Xt.shape[1],
                    "train_samples": len(y_train),
                    "validation_samples": len(y_val),
                    "accuracy": float(accuracy),
                    "macro_precision": float(mp),
                    "macro_recall": float(mr),
                    "macro_f1": float(mf1),
                    "weighted_f1": float(wf1),
                    "elapsed_seconds": elapsed,
                }

                results.append(row)

                fold_predictions.append(pd.DataFrame({
                    "repeat": repeat,
                    "fold": fold,
                    "representation": rep,
                    "model": model_name,
                    "sha256": fold_val["sha256"].to_numpy(),
                    "actual_family": [
                        classes[i] for i in y_val
                    ],
                    "predicted_family": [
                        classes[int(i)] for i in predictions
                    ],
                    "correct": y_val == predictions,
                }))

                pd.DataFrame(results).to_csv(
                    OUT / "fold_metrics.csv",
                    index=False,
                )

                pd.concat(
                    fold_predictions,
                    ignore_index=True,
                ).to_csv(
                    fold_out / "predictions.csv",
                    index=False,
                )

                completed += 1

                print(
                    f"[{completed:03d}/360] "
                    f"{rep:12} {model_name:14} "
                    f"Acc={accuracy:.6f} "
                    f"F1={mf1:.6f} "
                    f"Time={elapsed:.2f}s",
                    flush=True,
                )

                gc.collect()

        del X_train, X_val, fold_predictions
        gc.collect()

    assert completed == 360

    df = pd.DataFrame(results)

    summary = df.groupby(
        ["representation", "model"]
    ).agg(
        runs=("macro_f1", "count"),
        accuracy_mean=("accuracy", "mean"),
        accuracy_std=("accuracy", "std"),
        macro_precision_mean=("macro_precision", "mean"),
        macro_recall_mean=("macro_recall", "mean"),
        macro_f1_mean=("macro_f1", "mean"),
        macro_f1_std=("macro_f1", "std"),
        weighted_f1_mean=("weighted_f1", "mean"),
        elapsed_seconds_mean=("elapsed_seconds", "mean"),
    ).reset_index()

    assert len(summary) == 24
    assert (summary["runs"] == 15).all()

    summary.to_csv(
        OUT / "cv_summary.csv",
        index=False,
    )

    print("\n" + "=" * 75)
    print("REPEATED CROSS-VALIDATION COMPLETE")
    print("Completed runs:", completed)
    print("Configurations:", len(summary))
    print("Results:", OUT / "cv_summary.csv")
    print("=" * 75)


if __name__ == "__main__":
    main()
