#!/usr/bin/env python3

import csv
import sys
from collections import Counter
from pathlib import Path


def classify(sequence_path):
    path = Path(sequence_path)

    with path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    attributed_events = len(rows)
    unique_tokens = len(set(r.get("Token", "") for r in rows if r.get("Token")))

    event_types = Counter(
        r.get("Id", "").strip()
        for r in rows
        if r.get("Id", "").strip()
    )

    distinct_event_types = len(event_types)

    if (
        attributed_events >= 20
        and unique_tokens >= 10
        and distinct_event_types >= 2
    ):
        if attributed_events >= 100:
            status = "VALID_RICH"
        else:
            status = "VALID_SPARSE"
    else:
        status = "INSUFFICIENT_TELEMETRY"

    print(f"Sequence              : {path}")
    print(f"Attributed events     : {attributed_events}")
    print(f"Unique tokens         : {unique_tokens}")
    print(f"Distinct event types  : {distinct_event_types}")
    print(f"Event types           : {dict(sorted(event_types.items()))}")
    print(f"Telemetry status      : {status}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} SEQUENCE.csv")
        sys.exit(1)

    classify(sys.argv[1])
