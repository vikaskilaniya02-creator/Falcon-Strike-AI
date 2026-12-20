"""
Falcon Strike-AI
Hash-Chained Audit Logger
"""

import hashlib
import json

from datetime import datetime, timezone
from pathlib import Path


ZERO_HASH = "0" * 64


def canonical_json(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )


def calculate_hash(data):

    encoded = canonical_json(data).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def verify_chain(log_path):

    path = Path(log_path)

    previous_hash = ZERO_HASH

    if not path.exists():

        return True, previous_hash

    with path.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            record = json.loads(line)

            supplied_hash = record.pop("record_hash", None)

            if record.get("previous_hash") != previous_hash:

                return False, None

            calculated_hash = calculate_hash(record)

            if supplied_hash != calculated_hash:

                return False, None

            previous_hash = supplied_hash

    return True, previous_hash


def append_event(event, log_path):

    path = Path(log_path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    valid, previous_hash = verify_chain(path)

    if not valid:

        raise ValueError(
            "Audit chain integrity verification failed."
        )

    record = {

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "event": event,

        "previous_hash": previous_hash

    }

    record["record_hash"] = calculate_hash(record)

    with path.open("a", encoding="utf-8") as file:

        file.write(
            json.dumps(record) + "\n"
        )

    return record["record_hash"]


def main():

    project_root = Path(__file__).resolve().parents[2]

    log_path = project_root / "logs" / "guardrail_audit.jsonl"

    valid, last_hash = verify_chain(log_path)

    if valid:

        print("AUDIT CHAIN: VALID")

        print(f"Last hash: {last_hash}")

    else:

        print("AUDIT CHAIN: INVALID")


if __name__ == "__main__":
    main()
