#!/usr/bin/env python3

import csv
import json
import re
import sys
from collections import Counter, deque
from pathlib import Path


def field(message, name):
    m = re.search(rf"^{re.escape(name)}:\s*(.*)$", message, re.MULTILINE)
    return m.group(1).strip() if m else ""


def basename(path):
    if not path:
        return ""
    return path.replace("\\", "/").rstrip("/").split("/")[-1].lower()


def event_token(row):
    event_id = row.get("Id", "").strip()
    message = row.get("Message", "")

    if event_id == "1":
        image = basename(field(message, "Image"))
        return f"PROCESS_CREATE:{image}" if image else "PROCESS_CREATE"

    if event_id == "3":
        protocol = field(message, "Protocol").lower()
        return f"NETWORK_CONNECT:{protocol}" if protocol else "NETWORK_CONNECT"

    if event_id == "5":
        image = basename(field(message, "Image"))
        return f"PROCESS_TERMINATE:{image}" if image else "PROCESS_TERMINATE"

    if event_id == "7":
        image_loaded = basename(field(message, "ImageLoaded"))
        return f"IMAGE_LOAD:{image_loaded}" if image_loaded else "IMAGE_LOAD"

    if event_id == "8":
        return "REMOTE_THREAD"

    if event_id == "10":
        target = basename(field(message, "TargetImage"))
        return f"PROCESS_ACCESS:{target}" if target else "PROCESS_ACCESS"

    if event_id == "11":
        target = field(message, "TargetFilename")
        ext = Path(target).suffix.lower()
        return f"FILE_CREATE:{ext}" if ext else "FILE_CREATE"

    if event_id == "12":
        target = field(message, "TargetObject").lower()
        if "software" in target:
            return "REGISTRY_CREATE_DELETE:SOFTWARE"
        if "system" in target:
            return "REGISTRY_CREATE_DELETE:SYSTEM"
        return "REGISTRY_CREATE_DELETE"

    if event_id == "13":
        target = field(message, "TargetObject").lower()
        if "software" in target:
            return "REGISTRY_VALUE_SET:SOFTWARE"
        if "system" in target:
            return "REGISTRY_VALUE_SET:SYSTEM"
        return "REGISTRY_VALUE_SET"

    if event_id == "17":
        return "PIPE_CREATED"

    if event_id == "18":
        return "PIPE_CONNECTED"

    if event_id == "19":
        return "WMI_EVENT_FILTER"

    if event_id == "20":
        return "WMI_EVENT_CONSUMER"

    if event_id == "21":
        return "WMI_BINDING"

    if event_id == "22":
        query = field(message, "QueryName").lower()
        if query:
            parts = query.split(".")
            suffix = ".".join(parts[-2:]) if len(parts) >= 2 else query
            return f"DNS_QUERY:{suffix}"
        return "DNS_QUERY"

    return f"EVENT_{event_id}"


def main():
    if len(sys.argv) != 4:
        print(
            f"Usage: {sys.argv[0]} "
            "RAW_SYSMON.csv RUN_METADATA.json OUTPUT.csv"
        )
        sys.exit(1)

    raw_path = Path(sys.argv[1])
    metadata_path = Path(sys.argv[2])
    output_path = Path(sys.argv[3])

    metadata = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
    root_pid = str(metadata["malware_pid"])

    rows = []

    with raw_path.open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            rows.append(row)

    # ------------------------------------------------------------
    # Pass 1: identify the complete process tree.
    # ------------------------------------------------------------

    process_parents = {}
    process_images = {}

    for row in rows:
        if row.get("Id", "").strip() != "1":
            continue

        message = row.get("Message", "")

        pid = field(message, "ProcessId")
        parent_pid = field(message, "ParentProcessId")
        image = field(message, "Image")

        if pid:
            process_parents[pid] = parent_pid
            process_images[pid] = image

    process_tree = {root_pid}
    queue = deque([root_pid])

    while queue:
        parent = queue.popleft()

        for pid, parent_pid in process_parents.items():
            if parent_pid == parent and pid not in process_tree:
                process_tree.add(pid)
                queue.append(pid)

    # ------------------------------------------------------------
    # Pass 2: retain events attributable to the process tree.
    #
    # Event attribution:
    # - ProcessCreate: child process has parent in tree
    # - ProcessTerminate/ImageLoad: ProcessId in tree
    # - ProcessAccess: SourceProcessId in tree
    # - CreateRemoteThread: SourceProcessId in tree
    # - FileCreate: ProcessId in tree
    # - Registry: ProcessId in tree
    # - Pipe: ProcessId in tree
    # - WMI: ProcessId in tree
    # - Network/DNS: ProcessId in tree
    # ------------------------------------------------------------

    attributed = []

    for row in rows:
        event_id = row.get("Id", "").strip()
        message = row.get("Message", "")

        pid = field(message, "ProcessId")
        parent_pid = field(message, "ParentProcessId")
        source_pid = field(message, "SourceProcessId")

        is_attributed = False

        if event_id == "1":
            # Child process creation caused by a process in our tree.
            if parent_pid in process_tree:
                is_attributed = True

        elif event_id in {"10", "8"}:
            # ProcessAccess / CreateRemoteThread source process.
            if source_pid in process_tree:
                is_attributed = True

        else:
            # Events generated by a process in our tree.
            if pid in process_tree:
                is_attributed = True

        if is_attributed:
            row["_token"] = event_token(row)
            row["_pid"] = pid
            row["_parent_pid"] = parent_pid
            row["_source_pid"] = source_pid
            attributed.append(row)

    # ------------------------------------------------------------
    # Chronological ordering.
    # ISO timestamps sort correctly; Sysmon's exported timestamp
    # is retained exactly as collected.
    # ------------------------------------------------------------

    attributed.sort(key=lambda r: r.get("TimeCreated", ""))

    # ------------------------------------------------------------
    # Write normalized attributed sequence.
    # ------------------------------------------------------------

    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "TimeCreated",
        "Id",
        "PID",
        "ParentPID",
        "SourcePID",
        "Token",
    ]

    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for row in attributed:
            writer.writerow({
                "TimeCreated": row.get("TimeCreated", ""),
                "Id": row.get("Id", ""),
                "PID": row.get("_pid", ""),
                "ParentPID": row.get("_parent_pid", ""),
                "SourcePID": row.get("_source_pid", ""),
                "Token": row.get("_token", ""),
            })

    print(f"Root PID             : {root_pid}")
    print(f"Process tree PIDs    : {sorted(process_tree, key=int)}")
    print(f"Raw events           : {len(rows)}")
    print(f"Attributed events    : {len(attributed)}")
    print(f"Sequence tokens      : {len(attributed)}")
    print(f"Output               : {output_path}")

    print("\nEvent distribution:")
    counts = Counter(r.get("Id", "") for r in attributed)
    for event_id, count in sorted(
        counts.items(), key=lambda x: (-x[1], x[0])
    ):
        print(f"  Event {event_id}: {count}")

    print("\nTop behavioral tokens:")
    token_counts = Counter(r.get("_token", "") for r in attributed)
    for token, count in token_counts.most_common(20):
        print(f"  {token}: {count}")


if __name__ == "__main__":
    main()
