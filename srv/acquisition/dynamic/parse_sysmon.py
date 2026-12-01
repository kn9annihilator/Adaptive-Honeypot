#!/usr/bin/env python3

import csv
import re
import sys
from pathlib import Path

EVENT_MAP = {
    1:  "PROCESS_CREATE",
    3:  "NETWORK_CONNECT",
    5:  "PROCESS_TERMINATE",
    7:  "IMAGE_LOAD",
    8:  "CREATE_REMOTE_THREAD",
    10: "PROCESS_ACCESS",
    11: "FILE_CREATE",
    12: "REGISTRY_CREATE_DELETE",
    13: "REGISTRY_VALUE_SET",
    17: "PIPE_CREATED",
    18: "PIPE_CONNECTED",
    19: "WMI_FILTER",
    20: "WMI_CONSUMER",
    21: "WMI_BINDING",
    22: "DNS_QUERY",
}

FIELD_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_ ]*):\s*(.*)$")

def parse_message(message):
    fields = {}
    for line in message.splitlines():
        match = FIELD_RE.match(line.strip())
        if match:
            key, value = match.groups()
            fields[key.strip()] = value.strip()
    return fields

def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} INPUT.csv OUTPUT.csv")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])

    rows = []

    with input_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)

        for row in reader:
            try:
                event_id = int(row["Id"])
            except (ValueError, TypeError):
                continue

            event_type = EVENT_MAP.get(event_id, f"SYSMON_{event_id}")
            fields = parse_message(row.get("Message", ""))

            rows.append({
                "time": row.get("TimeCreated", ""),
                "event_id": event_id,
                "event_type": event_type,
                "image": fields.get("Image", ""),
                "process_id": fields.get("ProcessId", ""),
                "parent_process_id": fields.get("ParentProcessId", ""),
                "target_image": fields.get("TargetImage", ""),
                "source_process_id": fields.get("SourceProcessId", ""),
                "destination_ip": fields.get("DestinationIp", ""),
                "destination_port": fields.get("DestinationPort", ""),
                "query_name": fields.get("QueryName", ""),
                "target_object": fields.get("TargetObject", ""),
                "target_filename": fields.get("TargetFilename", ""),
            })

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"Input events : {len(rows)}")
    print(f"Output       : {output_path}")

if __name__ == "__main__":
    main()
