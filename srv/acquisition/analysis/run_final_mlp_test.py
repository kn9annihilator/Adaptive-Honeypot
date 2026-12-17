import json
import random
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from scipy.sparse import load_npz
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    classification_report,
    confusion_matrix,
)
from torch.utils.data import DataLoader, TensorDataset


# ============================================================
# Configuration
# ============================================================

SEED = 42
EPOCHS = 99
BATCH_SIZE = 32
LEARNING_RATE = 1e-3
NUM_CLASSES = 12

BASE = Path("/srv/acquisition/analysis")

FEATURE_DIR = BASE / "features" / "combined" / "pe_dll"
DATASET_DIR = BASE / "dataset"

OUTPUT_DIR = (
    BASE
    / "results"
    / "final_test"
    / "static_mlp_pe_dll_variant_d"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# Reproducibility
# ============================================================

random.seed(SEED)
np.random.seed(SEED)
torch.manual_seed(SEED)

if torch.cuda.is_available():
    torch.cuda.manual_seed_all(SEED)

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

print("=" * 70)
print("FINAL HELD-OUT TEST — STATIC MLP VARIANT D")
print("=" * 70)
print(f"PyTorch : {torch.__version__}")
print(f"Device  : {device}")
print(f"Seed    : {SEED}")
print(f"Epochs  : {EPOCHS}")
print(f"Batch   : {BATCH_SIZE}")
print(f"LR      : {LEARNING_RATE}")
print("=" * 70)


# ============================================================
# Load labels
# ============================================================

train_df = pd.read_csv(DATASET_DIR / "train.csv")
val_df = pd.read_csv(DATASET_DIR / "validation.csv")
test_df = pd.read_csv(DATASET_DIR / "test.csv")

trainval_df = pd.concat(
    [train_df, val_df],
    ignore_index=True
)


# ============================================================
# Verify SHA separation
# ============================================================

train_sha = set(train_df["sha256"])
val_sha = set(val_df["sha256"])
test_sha = set(test_df["sha256"])

assert len(train_sha & val_sha) == 0
assert len(train_sha & test_sha) == 0
assert len(val_sha & test_sha) == 0

print("\nDataset verification:")
print(f"Train       : {len(train_df)}")
print(f"Validation  : {len(val_df)}")
print(f"Train+Val   : {len(trainval_df)}")
print(f"Test        : {len(test_df)}")
print("SHA overlap : 0")


# ============================================================
# Load sparse feature matrices
# ============================================================

X_train = load_npz(FEATURE_DIR / "train.npz")
X_val = load_npz(FEATURE_DIR / "validation.npz")
X_test = load_npz(FEATURE_DIR / "test.npz")

print("\nFeature dimensions:")
print("Train      :", X_train.shape)
print("Validation :", X_val.shape)
print("Test       :", X_test.shape)

assert X_train.shape[0] == len(train_df)
assert X_val.shape[0] == len(val_df)
assert X_test.shape[0] == len(test_df)
assert X_train.shape[1] == 100
assert X_val.shape[1] == 100
assert X_test.shape[1] == 100


# ============================================================
# Train + validation feature matrix
# ============================================================

from scipy.sparse import vstack

X_trainval = vstack([X_train, X_val])

X_trainval = X_trainval.toarray().astype(np.float32)
X_test = X_test.toarray().astype(np.float32)


# ============================================================
# Frozen label mapping
# ============================================================

families = sorted(trainval_df["family"].unique())

assert len(families) == NUM_CLASSES

label_to_id = {
    family: idx
    for idx, family in enumerate(families)
}

id_to_label = {
    idx: family
    for family, idx in label_to_id.items()
}

print("\nLabel mapping:")
for idx in range(NUM_CLASSES):
    print(f"{idx:2d} -> {id_to_label[idx]}")


# ============================================================
# Labels
# ============================================================

y_trainval = np.array(
    [label_to_id[x] for x in trainval_df["family"]],
    dtype=np.int64
)

y_test = np.array(
    [label_to_id[x] for x in test_df["family"]],
    dtype=np.int64
)


# ============================================================
# Tensor datasets
# ============================================================

train_dataset = TensorDataset(
    torch.tensor(X_trainval, dtype=torch.float32),
    torch.tensor(y_trainval, dtype=torch.long),
)

test_dataset = TensorDataset(
    torch.tensor(X_test, dtype=torch.float32),
    torch.tensor(y_test, dtype=torch.long),
)

train_loader = DataLoader(
    train_dataset,
    batch_size=BATCH_SIZE,
    shuffle=True,
)

test_loader = DataLoader(
    test_dataset,
    batch_size=BATCH_SIZE,
    shuffle=False,
)


# ============================================================
# Frozen Variant D
#
# 100 -> 128 -> 64 -> 32 -> 12
# Dropout = 0.10
# ============================================================

class StaticMLPVariantD(nn.Module):

    def __init__(self, input_dim=100, num_classes=12):
        super().__init__()

        self.network = nn.Sequential(
            nn.Linear(input_dim, 128),
            nn.ReLU(),
            nn.Dropout(0.10),

            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Dropout(0.10),

            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Dropout(0.10),

            nn.Linear(32, num_classes),
        )

    def forward(self, x):
        return self.network(x)


model = StaticMLPVariantD(
    input_dim=100,
    num_classes=NUM_CLASSES
).to(device)

criterion = nn.CrossEntropyLoss()

optimizer = torch.optim.Adam(
    model.parameters(),
    lr=LEARNING_RATE
)

print("\nTrainable parameters:")
print(sum(p.numel() for p in model.parameters() if p.requires_grad))


# ============================================================
# Training
# ============================================================

print("\nTraining on Train + Validation...")
print(f"Frozen epoch count: {EPOCHS}")

model.train()

for epoch in range(1, EPOCHS + 1):

    running_loss = 0.0
    correct = 0
    total = 0

    for X_batch, y_batch in train_loader:

        X_batch = X_batch.to(device)
        y_batch = y_batch.to(device)

        optimizer.zero_grad()

        logits = model(X_batch)

        loss = criterion(logits, y_batch)

        loss.backward()

        optimizer.step()

        running_loss += loss.item() * y_batch.size(0)

        predictions = torch.argmax(logits, dim=1)

        correct += (
            predictions == y_batch
        ).sum().item()

        total += y_batch.size(0)

    epoch_loss = running_loss / total
    epoch_accuracy = correct / total

    print(
        f"Epoch {epoch:03d}/{EPOCHS} | "
        f"Loss={epoch_loss:.6f} | "
        f"Train Accuracy={epoch_accuracy:.6f}"
    )


# ============================================================
# Save trained model
# ============================================================

torch.save(
    {
        "model_state_dict": model.state_dict(),
        "architecture": "100-128-64-32-12",
        "dropout": 0.10,
        "seed": SEED,
        "epochs": EPOCHS,
        "batch_size": BATCH_SIZE,
        "learning_rate": LEARNING_RATE,
        "label_to_id": label_to_id,
    },
    OUTPUT_DIR / "model.pt"
)


# ============================================================
# FINAL TEST EVALUATION
# ============================================================

print("\n" + "=" * 70)
print("SEALED TEST EVALUATION")
print("=" * 70)

model.eval()

all_predictions = []
all_targets = []

with torch.no_grad():

    for X_batch, y_batch in test_loader:

        X_batch = X_batch.to(device)

        logits = model(X_batch)

        predictions = torch.argmax(
            logits,
            dim=1
        ).cpu().numpy()

        all_predictions.extend(predictions)
        all_targets.extend(y_batch.numpy())


y_pred = np.array(all_predictions)
y_true = np.array(all_targets)


# ============================================================
# Metrics
# ============================================================

accuracy = accuracy_score(y_true, y_pred)

macro_precision, macro_recall, macro_f1, _ = (
    precision_recall_fscore_support(
        y_true,
        y_pred,
        average="macro",
        zero_division=0,
    )
)

weighted_precision, weighted_recall, weighted_f1, _ = (
    precision_recall_fscore_support(
        y_true,
        y_pred,
        average="weighted",
        zero_division=0,
    )
)

report = classification_report(
    y_true,
    y_pred,
    target_names=[
        id_to_label[i]
        for i in range(NUM_CLASSES)
    ],
    output_dict=True,
    zero_division=0,
)

cm = confusion_matrix(
    y_true,
    y_pred,
    labels=list(range(NUM_CLASSES)),
)

correct = int((y_true == y_pred).sum())
incorrect = int((y_true != y_pred).sum())


# ============================================================
# Print results
# ============================================================

print(f"Accuracy          : {accuracy:.6f}")
print(f"Macro Precision   : {macro_precision:.6f}")
print(f"Macro Recall      : {macro_recall:.6f}")
print(f"Macro F1          : {macro_f1:.6f}")
print(f"Weighted Precision: {weighted_precision:.6f}")
print(f"Weighted Recall   : {weighted_recall:.6f}")
print(f"Weighted F1       : {weighted_f1:.6f}")
print(f"Correct           : {correct}")
print(f"Incorrect         : {incorrect}")

print("\nPer-family results:")

for family in families:

    row = report[family]

    print(
        f"{family:12s} "
        f"P={row['precision']:.4f} "
        f"R={row['recall']:.4f} "
        f"F1={row['f1-score']:.4f} "
        f"N={int(row['support'])}"
    )


# ============================================================
# Save metrics
# ============================================================

metrics = {
    "accuracy": accuracy,
    "macro_precision": macro_precision,
    "macro_recall": macro_recall,
    "macro_f1": macro_f1,
    "weighted_precision": weighted_precision,
    "weighted_recall": weighted_recall,
    "weighted_f1": weighted_f1,
    "correct": correct,
    "incorrect": incorrect,
    "test_samples": len(y_true),
    "num_classes": NUM_CLASSES,
}

with open(
    OUTPUT_DIR / "final_test_metrics.json",
    "w"
) as f:
    json.dump(metrics, f, indent=2)


with open(
    OUTPUT_DIR / "classification_report.json",
    "w"
) as f:
    json.dump(report, f, indent=2)


# ============================================================
# Confusion matrix
# ============================================================

cm_df = pd.DataFrame(
    cm,
    index=families,
    columns=families,
)

cm_df.to_csv(
    OUTPUT_DIR / "confusion_matrix.csv"
)


# ============================================================
# Predictions
# ============================================================

predictions_df = test_df[
    ["sha256", "family"]
].copy()

predictions_df["true_label"] = [
    id_to_label[x]
    for x in y_true
]

predictions_df["predicted_label"] = [
    id_to_label[x]
    for x in y_pred
]

predictions_df["correct"] = (
    y_true == y_pred
)

predictions_df.to_csv(
    OUTPUT_DIR / "test_predictions.csv",
    index=False,
)


# ============================================================
# Configuration
# ============================================================

config = {
    "model": "StaticMLPVariantD",
    "representation": "PE+DLL",
    "input_features": 100,
    "architecture": [
        100,
        128,
        64,
        32,
        12,
    ],
    "activation": "ReLU",
    "dropout": 0.10,
    "optimizer": "Adam",
    "learning_rate": LEARNING_RATE,
    "batch_size": BATCH_SIZE,
    "epochs": EPOCHS,
    "seed": SEED,
    "training_data": "train + validation",
    "test_data": "sealed test",
    "test_used_for_selection": False,
    "early_stopping_used": False,
    "device": str(device),
}

with open(
    OUTPUT_DIR / "final_test_config.json",
    "w"
) as f:
    json.dump(config, f, indent=2)


print("\nResults saved to:")
print(OUTPUT_DIR)

print("\nFINAL MLP TEST COMPLETE.")
