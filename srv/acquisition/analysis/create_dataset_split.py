#!/usr/bin/env python3

from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split


INPUT = Path(
    "/srv/acquisition/analysis/static_pe_features.csv"
)

OUTPUT_DIR = Path(
    "/srv/acquisition/analysis/dataset"
)

RANDOM_STATE = 42

TRAIN_SIZE = 0.70
VALIDATION_SIZE = 0.15
TEST_SIZE = 0.15


def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    df = pd.read_csv(INPUT)

    print("=" * 70)
    print("DATASET SPLIT")
    print("=" * 70)

    print("Input rows :", len(df))
    print("Input cols :", len(df.columns))

    # ---------------------------------------------------------------
    # Basic integrity checks
    # ---------------------------------------------------------------

    if df["sha256"].duplicated().any():
        raise ValueError(
            "Duplicate SHA-256 identities detected."
        )

    if df["family"].isna().any():
        raise ValueError(
            "Missing family labels detected."
        )

    if not abs(
        TRAIN_SIZE + VALIDATION_SIZE + TEST_SIZE - 1.0
    ) < 1e-9:
        raise ValueError(
            "Split proportions do not sum to 1."
        )

    # ---------------------------------------------------------------
    # First split:
    # 70% train
    # 30% temporary
    # ---------------------------------------------------------------

    train_df, temp_df = train_test_split(
        df,
        test_size=(VALIDATION_SIZE + TEST_SIZE),
        stratify=df["family"],
        random_state=RANDOM_STATE,
    )

    # ---------------------------------------------------------------
    # Second split:
    # Split the 30% temporary set equally into
    # 15% validation + 15% test.
    # ---------------------------------------------------------------

    validation_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        stratify=temp_df["family"],
        random_state=RANDOM_STATE,
    )

    # ---------------------------------------------------------------
    # Reset indices
    # ---------------------------------------------------------------

    train_df = train_df.reset_index(drop=True)
    validation_df = validation_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    # ---------------------------------------------------------------
    # Verify no SHA overlap
    # ---------------------------------------------------------------

    train_sha = set(train_df["sha256"])
    validation_sha = set(validation_df["sha256"])
    test_sha = set(test_df["sha256"])

    if train_sha & validation_sha:
        raise ValueError(
            "SHA overlap between train and validation."
        )

    if train_sha & test_sha:
        raise ValueError(
            "SHA overlap between train and test."
        )

    if validation_sha & test_sha:
        raise ValueError(
            "SHA overlap between validation and test."
        )

    # ---------------------------------------------------------------
    # Verify complete coverage
    # ---------------------------------------------------------------

    all_split_sha = (
        train_sha
        | validation_sha
        | test_sha
    )

    original_sha = set(df["sha256"])

    if all_split_sha != original_sha:
        raise ValueError(
            "Split SHA identities do not exactly match input corpus."
        )

    # ---------------------------------------------------------------
    # Save datasets
    # ---------------------------------------------------------------

    train_path = OUTPUT_DIR / "train.csv"
    validation_path = OUTPUT_DIR / "validation.csv"
    test_path = OUTPUT_DIR / "test.csv"

    train_df.to_csv(
        train_path,
        index=False
    )

    validation_df.to_csv(
        validation_path,
        index=False
    )

    test_df.to_csv(
        test_path,
        index=False
    )

    # ---------------------------------------------------------------
    # Save split manifest
    # ---------------------------------------------------------------

    manifest = pd.concat(
        [
            train_df[["sha256"]].assign(split="train"),
            validation_df[["sha256"]].assign(split="validation"),
            test_df[["sha256"]].assign(split="test"),
        ],
        ignore_index=True,
    )

    manifest_path = OUTPUT_DIR / "split_manifest.csv"

    manifest.to_csv(
        manifest_path,
        index=False
    )

    # ---------------------------------------------------------------
    # Reporting
    # ---------------------------------------------------------------

    print()
    print("Split sizes:")
    print(
        f"Train       : {len(train_df)} "
        f"({len(train_df) / len(df):.2%})"
    )
    print(
        f"Validation  : {len(validation_df)} "
        f"({len(validation_df) / len(df):.2%})"
    )
    print(
        f"Test        : {len(test_df)} "
        f"({len(test_df) / len(df):.2%})"
    )

    print()
    print("Train family distribution:")
    print(
        train_df["family"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print()
    print("Validation family distribution:")
    print(
        validation_df["family"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print()
    print("Test family distribution:")
    print(
        test_df["family"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print()
    print("SHA overlap:")
    print(
        "Train ∩ Validation :",
        len(train_sha & validation_sha)
    )
    print(
        "Train ∩ Test       :",
        len(train_sha & test_sha)
    )
    print(
        "Validation ∩ Test  :",
        len(validation_sha & test_sha)
    )

    print()
    print("Total unique SHA:", len(all_split_sha))
    print("Expected SHA    :", len(original_sha))

    print()
    print("Output:")
    print(train_path)
    print(validation_path)
    print(test_path)
    print(manifest_path)

    print()
    print("=" * 70)
    print("DATASET SPLIT COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    main()
