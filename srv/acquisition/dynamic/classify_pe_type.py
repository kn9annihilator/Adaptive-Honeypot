#!/usr/bin/env python3

import csv
from pathlib import Path
import pefile

CORPUS = Path("/srv/acquisition/quarantine")
METADATA = Path("/srv/acquisition/metadata")
OUTPUT = Path("/srv/acquisition/dynamic/metadata/pe_execution_inventory.csv")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

rows = []

# Read the authoritative acquisition metadata to preserve family/SHA identity.
records = {}

for meta_file in list(METADATA.glob("batch_*.json")) + list(METADATA.glob("pilot_*.json")):
    try:
        import json
        data = json.loads(meta_file.read_text(encoding="utf-8-sig"))
    except Exception:
        continue

    if isinstance(data, dict):
        records[data.get("sha256", "").lower()] = data
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                sha = str(item.get("sha256", "")).lower()
                if sha:
                    records[sha] = item

# Fall back to scanning acquisition directories.
for sample_dir in sorted(CORPUS.iterdir()):
    if not sample_dir.is_dir():
        continue

    sha = sample_dir.name.lower()
    sample = sample_dir / "sample.bin"

    if not sample.exists() or sample.stat().st_size == 0:
        continue

    family = records.get(sha, {}).get("family", "")

    row = {
        "sha256": sha,
        "family": family,
        "size": sample.stat().st_size,
        "pe_type": "UNKNOWN",
        "architecture": "",
        "subsystem": "",
        "characteristics": "",
        "status": "OK",
        "error": "",
    }

    try:
        pe = pefile.PE(str(sample), fast_load=True)

        machine = pe.FILE_HEADER.Machine
        if machine == 0x14C:
            architecture = "x86"
        elif machine == 0x8664:
            architecture = "x64"
        elif machine == 0xAA64:
            architecture = "ARM64"
        else:
            architecture = "other"

        subsystem = pe.OPTIONAL_HEADER.Subsystem
        characteristics = pe.FILE_HEADER.Characteristics

        # IMAGE_FILE_DLL = 0x2000
        if characteristics & 0x2000:
            pe_type = "DLL"
        else:
            pe_type = "EXE"

        row.update({
            "pe_type": pe_type,
            "architecture": architecture,
            "subsystem": hex(subsystem),
            "characteristics": hex(characteristics),
        })

        pe.close()

    except Exception as exc:
        row["status"] = "FAIL"
        row["error"] = str(exc)

    rows.append(row)

fieldnames = [
    "sha256",
    "family",
    "size",
    "pe_type",
    "architecture",
    "subsystem",
    "characteristics",
    "status",
    "error",
]

with OUTPUT.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

print(f"Output: {OUTPUT}")
print(f"Rows: {len(rows)}")

from collections import Counter

print("\nPE type:")
for key, value in Counter(r["pe_type"] for r in rows).items():
    print(f"  {key}: {value}")

print("\nArchitecture:")
for key, value in Counter(r["architecture"] for r in rows).items():
    print(f"  {key}: {value}")

print("\nStatus:")
for key, value in Counter(r["status"] for r in rows).items():
    print(f"  {key}: {value}")
