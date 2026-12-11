from pathlib import Path
import json
import joblib
import numpy as np
import pandas as pd

from scipy.sparse import vstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    classification_report,
    confusion_matrix,
)


BASE = Path("/srv/acquisition/analysis")

TRAIN_X = BASE / "features/pe/train.npz"
VAL_X = BASE / "features/pe/validation.npz"
TEST_X = BASE / "features/pe/test.npz"

TRAIN_Y = BASE / "dataset/train.csv"
VAL_Y = BASE / "dataset/validation.csv"
TEST_Y = BASE / "dataset/test.csv"

OUT = BASE / "results/final_test/random_forest_pe"
OUT.mkdir(parents=True, exist_ok=True)

# ------------------------------------------------------------
# Frozen model configuration
# ------------------------------------------------------------

CONFIG = {
    "model": "RandomForestClassifier",
    "representation": "PE",
    "n_estimators": 200,
    "max_depth": None,
    "min_samples_split": 2,
    "max_features": "sqrt",
    "random_state": 42,
    "training_data": "train + validation",
    "test_samples": 243,
    "test_used_for_model_selection": False,
}

# ------------------------------------------------------------
# Load feature matrices
# ------------------------------------------------------------

X_train = __import__("scipy.sparse").sparse.load_npz(TRAIN_X)
X_val = __import__("scipy.sparse").sparse.load_npz(VAL_X)
X_test = __import__("scipy.sparse").sparse.load_npz(TEST_X)

train_df = pd.read_csv(TRAIN_Y)
val_df = pd.read_csv(VAL_Y)
test_df = pd.read_csv(TEST_Y)

# ------------------------------------------------------------
# Determine target column
# ------------------------------------------------------------

TARGET = "family"

if TARGET not in train_df.columns:
    raise RuntimeError(
        f"Target column '{TARGET}' not found. "
        f"Available columns: {list(train_df.columns)}"
    )

y_train = train_df[TARGET].to_numpy()
y_val = val_df[TARGET].to_numpy()
y_test = test_df[TARGET].to_numpy()

# ------------------------------------------------------------
# Verify split dimensions
# ------------------------------------------------------------

assert X_train.shape[0] == len(y_train)
assert X_val.shape[0] == len(y_val)
assert X_test.shape[0] == len(y_test)

assert len(set(train_df["sha256"]) & set(val_df["sha256"])) == 0
assert len(set(train_df["sha256"]) & set(test_df["sha256"])) == 0
assert len(set(val_df["sha256"]) & set(test_df["sha256"])) == 0

# ------------------------------------------------------------
# Combine TRAIN + VALIDATION
# ------------------------------------------------------------

X_fit = vstack([X_train, X_val])
y_fit = np.concatenate([y_train, y_val])

print("=" * 70)
print("FINAL HELD-OUT TEST EVALUATION")
print("=" * 70)

print(f"Training samples:   {X_fit.shape[0]}")
print(f"Test samples:       {X_test.shape[0]}")
print(f"Feature dimensions: {X_fit.shape[1]}")
print(f"Classes:             {len(np.unique(y_fit))}")

print("\nFrozen configuration:")
for key, value in CONFIG.items():
    print(f"  {key}: {value}")

# ------------------------------------------------------------
# Train frozen model
# ------------------------------------------------------------

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=None,
    min_samples_split=2,
    max_features="sqrt",
    random_state=42,
    n_jobs=-1,
)

print("\nTraining final model...")
model.fit(X_fit, y_fit)

# ------------------------------------------------------------
# ONE-TIME TEST EVALUATION
# ------------------------------------------------------------

print("Evaluating sealed test set...")

y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(
    y_test,
    y_pred,
    average="macro",
    zero_division=0,
)

weighted_p, weighted_r, weighted_f1, _ = precision_recall_fscore_support(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0,
)

labels = sorted(np.unique(np.concatenate([y_fit, y_test])))

report = classification_report(
    y_test,
    y_pred,
    labels=labels,
    target_names=labels,
    output_dict=True,
    zero_division=0,
)

cm = confusion_matrix(
    y_test,
    y_pred,
    labels=labels,
)

# ------------------------------------------------------------
# Save model
# ------------------------------------------------------------

joblib.dump(model, OUT / "model.joblib")

# ------------------------------------------------------------
# Save classification report
# ------------------------------------------------------------

with open(OUT / "classification_report.json", "w") as f:
    json.dump(report, f, indent=2)

# ------------------------------------------------------------
# Save confusion matrix
# ------------------------------------------------------------

cm_df = pd.DataFrame(
    cm,
    index=labels,
    columns=labels,
)

cm_df.index.name = "actual"
cm_df.to_csv(OUT / "confusion_matrix.csv")

# ------------------------------------------------------------
# Save predictions
# ------------------------------------------------------------

pred_df = test_df.copy()
pred_df["predicted_family"] = y_pred
pred_df["correct"] = pred_df[TARGET] == pred_df["predicted_family"]

pred_df.to_csv(
    OUT / "test_predictions.csv",
    index=False,
)

# ------------------------------------------------------------
# Save metrics
# ------------------------------------------------------------

metrics = {
    "accuracy": float(accuracy),
    "macro_precision": float(macro_p),
    "macro_recall": float(macro_r),
    "macro_f1": float(macro_f1),
    "weighted_precision": float(weighted_p),
    "weighted_recall": float(weighted_r),
    "weighted_f1": float(weighted_f1),
    "test_samples": int(len(y_test)),
    "correct_predictions": int((y_test == y_pred).sum()),
    "incorrect_predictions": int((y_test != y_pred).sum()),
    "feature_dimensions": int(X_test.shape[1]),
    "classes": labels,
}

with open(OUT / "final_test_metrics.json", "w") as f:
    json.dump(metrics, f, indent=2)

# ------------------------------------------------------------
# Save configuration
# ------------------------------------------------------------

with open(OUT / "final_test_config.json", "w") as f:
    json.dump(CONFIG, f, indent=2)

# ------------------------------------------------------------
# Terminal summary
# ------------------------------------------------------------

print("\n" + "=" * 70)
print("FINAL TEST RESULTS")
print("=" * 70)

print(f"Accuracy:          {accuracy:.6f} ({accuracy * 100:.2f}%)")
print(f"Macro Precision:   {macro_p:.6f}")
print(f"Macro Recall:      {macro_r:.6f}")
print(f"Macro F1:          {macro_f1:.6f}")
print(f"Weighted Precision:{weighted_p:.6f}")
print(f"Weighted Recall:   {weighted_r:.6f}")
print(f"Weighted F1:       {weighted_f1:.6f}")

print("\nPer-family results:")
print(
    pd.DataFrame(report)
    .T.to_string(float_format=lambda x: f"{x:.4f}")
)

print("\nConfusion matrix:")
print(cm_df)

print("\nArtifacts written to:")
print(OUT)

print("\nFINAL TEST EVALUATION COMPLETE")
