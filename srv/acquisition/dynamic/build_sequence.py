#!/usr/bin/env python3

import csv
import re
import sys
from pathlib import Path

def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} INPUT.csv OUTPUT.txt")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])

    rows = []

    with input_path.open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            rows.append(row)

    # Identify the malware executable from directly observed IMAGE/PROCESS events.
    malware_rows = [
        r for r in rows
        if re.search(r"bitrAT-pilot\.exe", r.get("image", ""), re.I)
    ]

    if not malware_rows:
        raise RuntimeError("No directly attributable malware events found")

    # Preserve chronological order.
    malware_rows.sort(key=lambda r: r.get("time", ""))

    tokens = [r["event_type"] for r in malware_rows]

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(tokens) + "\n", encoding="utf-8")

    print(f"Attributable events : {len(malware_rows)}")
    print(f"Sequence tokens     : {len(tokens)}")
    print(f"Output              : {output_path}")

if __name__ == "__main__":
    main()
