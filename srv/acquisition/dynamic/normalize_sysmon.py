#!/usr/bin/env python3

import csv
import re
import sys
from pathlib import Path
from collections import OrderedDict

EVENT_MAP = {
    1: "PROCESS_CREATE",
    3: "NETWORK_CONNECT",
    5: "PROCESS_TERMINATE",
    7: "IMAGE_LOAD",
    8: "REMOTE_THREAD",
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

FIELD_RE = re.compile(r"^\s*([^:]+):\s*(.*)$")


def parse_message(message):
    fields = OrderedDict()

    for line in message.splitlines():
        m = FIELD_RE.match(line)
        if m:
            fields[m.group(1).strip()] = m.group(2).strip()

    return fields


def basename(path):
    if not path:
        return ""
    return path.replace("\\", "/").split("/")[-1].lower()


def registry_category(target):
    t = target.lower()

    if "run" in t or "runonce" in t:
        return "AUTORUN"
    if "services" in t:
        return "SERVICES"
    if "startup" in t:
        return "STARTUP"
    if "userinit" in t:
        return "USERINIT"
    if "shell" in t:
        return "SHELL"
    if "security" in t:
        return "SECURITY"
    if "software" in t:
        return "SOFTWARE"
    if "system" in t:
        return "SYSTEM"
    if "classes" in t:
        return "CLASSES"

    return "OTHER"


def make_token(event_id, fields):
    event_type = EVENT_MAP.get(event_id, f"SYSMON_{event_id}")

    if event_id == 1:
        return f"PROCESS_CREATE:{basename(fields.get('Image', ''))}"

    if event_id == 3:
        proto = fields.get("Protocol", "").upper()
        if proto:
            return f"NETWORK_CONNECT:{proto}"
        return "NETWORK_CONNECT"

    if event_id == 5:
        return f"PROCESS_TERMINATE:{basename(fields.get('Image', ''))}"

    if event_id == 7:
        image = basename(fields.get("Image", ""))
        if not image:
            return None
        return f"IMAGE_LOAD:{image}"

    if event_id == 8:
        return "REMOTE_THREAD"

    if event_id == 10:
        target = basename(fields.get("TargetImage", ""))
        return f"PROCESS_ACCESS:{target}" if target else "PROCESS_ACCESS"

    if event_id == 11:
        filename = fields.get("TargetFilename", "")
        ext = Path(filename).suffix.lower()
        return f"FILE_CREATE:{ext}" if ext else "FILE_CREATE"

    if event_id in (12, 13):
        target = fields.get("TargetObject", "")
        category = registry_category(target)
        return f"{event_type}:{category}"

    if event_id in (17, 18):
        return event_type

    if event_id in (19, 20, 21):
        return event_type

    if event_id == 22:
        query = fields.get("QueryName", "")
        if query:
            parts = query.lower().split(".")
            suffix = ".".join(parts[-2:]) if len(parts) >= 2 else parts[0]
            return f"DNS_QUERY:{suffix}"
        return "DNS_QUERY"

    return event_type


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} INPUT.csv OUTPUT.csv")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])

    output_path.parent.mkdir(parents=True, exist_ok=True)

    rows = []

    with input_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)

        for row in reader:
            try:
                event_id = int(row["Id"])
            except (ValueError, TypeError):
                continue

            fields = parse_message(row.get("Message", ""))
            token = make_token(event_id, fields)

            if token is None:
                continue

            rows.append({
                "time": row.get("TimeCreated", ""),
                "event_id": event_id,
                "event_type": EVENT_MAP.get(
                    event_id, f"SYSMON_{event_id}"
                ),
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
                "token": token,
            })

    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"Normalized events : {len(rows)}")
    print(f"Output            : {output_path}")


if __name__ == "__main__":
    main()
