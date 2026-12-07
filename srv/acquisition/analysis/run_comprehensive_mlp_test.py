#!/usr/bin/env python3

from pathlib import Path
from itertools import combinations
import json
import random
import time

import numpy as np
import pandas as pd
import torch
import torch.nn as nn

from scipy.sparse import load_npz, vstack
from torch.utils.data import DataLoader, TensorDataset
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    classification_report,
    confusion_matrix,
)

BASE = Path("/srv/acquisition/analysis")
OUT = BASE / "results/comprehensive_mlp_test"

SEED = 42
EPOCHS = 99
BATCH_SIZE = 32
LR = 0.001
DROPOUT = 0.10
DEVICE = torch.device("cpu")

REPRESENTATIONS = {
    "pe": ("features/pe", 22),
    "dll": ("features/dll", 78),
    "api": ("features/api", 2715),
    "pe_dll": ("features/combined/pe_dll", 100),
    "pe_api": ("features/combined/pe_api", 2737),
    "pe_dll_api": ("features/combined/pe_dll_api", 2815),
}


def set_seed():
    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)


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


# Load frozen dataset partitions

train_df = pd.read_csv(BASE / "dataset/train.csv")
val_df = pd.read_csv(BASE / "dataset/validation.csv")
test_df = pd.read_csv(BASE / "dataset/test.csv")

splits = {
    "train": train_df,
    "validation": val_df,
    "test": test_df,
}

assert len(train_df) == 1132
assert len(val_df) == 243
assert len(test_df) == 243

for name, df in splits.items():
    assert df["sha256"].notna().all()
    assert df["sha256"].is_unique

for a, b in combinations(splits, 2):
    assert not (
        set(splits[a]["sha256"])
        & set(splits[b]["sha256"])
    ), f"SHA overlap: {a}/{b}"

dev_df = pd.concat(
    [train_df, val_df],
    ignore_index=True,
)

classes = sorted(dev_df["family"].unique())
assert len(classes) == 12
assert set(test_df["family"]) == set(classes)

label_to_id = {
    label: idx
    for idx, label in enumerate(classes)
}

y_dev = dev_df["family"].map(
    label_to_id
).to_numpy(dtype=np.int64)

y_test = test_df["family"].map(
    label_to_id
).to_numpy(dtype=np.int64)


# Verify all feature paths before training

for rep, (directory, dimensions) in REPRESENTATIONS.items():
    for split, df in splits.items():
        path = BASE / directory / f"{split}.npz"
        matrix = load_npz(path)

        assert matrix.shape == (
            len(df), dimensions
        ), f"Invalid matrix: {path}"

        assert np.isfinite(matrix.data).all()

OUT.mkdir(parents=True, exist_ok=False)

results = []

config = {
    "model": "StaticMLPVariantD",
    "hidden_layers": [128, 64, 32],
    "activation": "ReLU",
    "dropout": DROPOUT,
    "optimizer": "Adam",
    "loss": "CrossEntropyLoss",
    "learning_rate": LR,
    "batch_size": BATCH_SIZE,
    "epochs": EPOCHS,
    "seed": SEED,
    "device": str(DEVICE),
    "training_data": "train + validation",
    "development_samples": len(dev_df),
    "test_samples": len(test_df),
    "early_stopping": False,
    "test_used_for_model_selection": False,
    "protocol": "fixed hyperparameters across representations",
}

(OUT / "experiment_config.json").write_text(
    json.dumps(config, indent=2)
)


# Comprehensive evaluation

for index, (rep, spec) in enumerate(
    REPRESENTATIONS.items(), 1
):

    directory, dimensions = spec

    print("\n" + "=" * 75)
    print(f"[{index}/6] {rep}__mlp")

    rep_out = OUT / rep
    rep_out.mkdir()

    set_seed()

    feature_dir = BASE / directory

    X_dev = vstack([
        load_npz(feature_dir / "train.npz"),
        load_npz(feature_dir / "validation.npz"),
    ]).toarray().astype(np.float32)

    X_test = load_npz(
        feature_dir / "test.npz"
    ).toarray().astype(np.float32)

    print(f"Development: {X_dev.shape}")
    print(f"Test: {X_test.shape}")

    dataset = TensorDataset(
        torch.from_numpy(X_dev),
        torch.from_numpy(y_dev),
    )

    loader = DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=True,
        num_workers=0,
    )

    model = StaticMLP(dimensions).to(DEVICE)

    criterion = nn.CrossEntropyLoss()

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=LR,
    )

    parameter_count = sum(
        p.numel()
        for p in model.parameters()
        if p.requires_grad
    )

    history = []
    start = time.perf_counter()

    for epoch in range(1, EPOCHS + 1):

        model.train()
        total_loss = 0.0

        for xb, yb in loader:

            optimizer.zero_grad()

            logits = model(xb)
            loss = criterion(logits, yb)

            loss.backward()
            optimizer.step()

            total_loss += loss.item() * len(xb)

        epoch_loss = total_loss / len(dataset)

        history.append({
            "epoch": epoch,
            "training_loss": epoch_loss,
        })

        if epoch == 1 or epoch % 10 == 0 or epoch == EPOCHS:
            print(
                f"Epoch {epoch:03d}/{EPOCHS} | "
                f"Loss: {epoch_loss:.6f}",
                flush=True,
            )

    fit_time = time.perf_counter() - start

    # Evaluate only after training completes

    model.eval()
    start = time.perf_counter()

    with torch.no_grad():
        predictions = model(
            torch.from_numpy(X_test)
        ).argmax(dim=1).cpu().numpy()

    prediction_time = time.perf_counter() - start

    accuracy = accuracy_score(y_test, predictions)

    mp, mr, mf1, _ = precision_recall_fscore_support(
        y_test,
        predictions,
        average="macro",
        zero_division=0,
    )

    _, _, wf1, _ = precision_recall_fscore_support(
        y_test,
        predictions,
        average="weighted",
        zero_division=0,
    )

    correct = int((y_test == predictions).sum())

    row = {
        "representation": rep,
        "model": "mlp",
        "feature_dimensions": dimensions,
        "development_samples": len(dev_df),
        "test_samples": len(test_df),
        "accuracy": float(accuracy),
        "macro_precision": float(mp),
        "macro_recall": float(mr),
        "macro_f1": float(mf1),
        "weighted_f1": float(wf1),
        "correct_predictions": correct,
        "incorrect_predictions": len(test_df) - correct,
        "fit_time_seconds": fit_time,
        "prediction_time_seconds": prediction_time,
        "trainable_parameters": parameter_count,
    }

    results.append(row)

    report = classification_report(
        y_test,
        predictions,
        labels=list(range(12)),
        target_names=classes,
        output_dict=True,
        zero_division=0,
    )

    (rep_out / "classification_report.json").write_text(
        json.dumps(report, indent=2)
    )

    cm = confusion_matrix(
        y_test,
        predictions,
        labels=list(range(12)),
    )

    pd.DataFrame(
        cm,
        index=classes,
        columns=classes,
    ).to_csv(
        rep_out / "confusion_matrix.csv",
        index_label="actual",
    )

    prediction_df = test_df[["sha256", "family"]].copy()

    prediction_df["predicted_family"] = [
        classes[i] for i in predictions
    ]

    prediction_df["correct"] = (
        prediction_df["family"]
        == prediction_df["predicted_family"]
    )

    prediction_df.to_csv(
        rep_out / "test_predictions.csv",
        index=False,
    )

    pd.DataFrame(history).to_csv(
        rep_out / "training_history.csv",
        index=False,
    )

    (rep_out / "metrics.json").write_text(
        json.dumps(row, indent=2)
    )

    torch.save({
        "model_state_dict": model.state_dict(),
        "input_dim": dimensions,
        "classes": classes,
        "config": config,
    }, rep_out / "model.pt")

    pd.DataFrame(results).to_csv(
        OUT / "test_results.csv",
        index=False,
    )

    print(f"Accuracy: {accuracy:.6f}")
    print(f"Macro-F1: {mf1:.6f}")
    print(f"Training time: {fit_time:.2f}s")


print("\n" + "=" * 75)
print("COMPREHENSIVE MLP EVALUATION COMPLETE")
print(f"Configurations completed: {len(results)}")
print(f"Results: {OUT / 'test_results.csv'}")
print("=" * 75)
