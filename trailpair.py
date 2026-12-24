"""Offline correlation of IAM management events from CloudTrail exports."""
import argparse
import gzip
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
KEY = "CreateAccessKey"
GRANT = "AttachUserPolicy"


def required(obj, field):
    value = obj.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(field)
    return value


def normalize(record):
    if not isinstance(record, dict):
        raise ValueError("record")
    action = record.get("eventName")
    if (record.get("eventSource") != "iam.amazonaws.com"
            or action not in (KEY, GRANT) or record.get("errorCode")):
        return None
    params = record.get("requestParameters")
    if not isinstance(params, dict):
        raise ValueError("requestParameters")
    if action == GRANT and params.get("policyArn") != ADMIN:
        return None
    when = datetime.fromisoformat(required(record, "eventTime").replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError("timezone")
    actor = record.get("userIdentity") or {}
    return (when.astimezone(timezone.utc), required(record, "eventID"),
            required(record, "recipientAccountId"), required(params, "userName"),
            action, actor.get("arn") if isinstance(actor, dict) else None)


def analyze(records, window=900):
    """Emit one finding per grant, selecting the closest key on either side."""
    from bisect import bisect_left
    if window < 0:
        raise ValueError("negative window")
    counts = Counter()
    unique = {}
    for record in records:
        counts["records"] += 1
        try:
            event = normalize(record)
        except (ValueError, OverflowError):
            counts["invalid"] += 1
            continue
        if event is None:
            counts["ignored"] += 1
            continue
        identity = event[2], event[1]
        if identity in unique:
            if unique[identity] != event:
                raise ValueError("conflicting event IDs within account")
            counts["duplicates"] += 1
        unique[identity] = event

    keys = defaultdict(list)
    grants = []
    for event in sorted(unique.values()):
        if event[4] == KEY:
            keys[event[2:4]].append(event)
        else:
            grants.append(event)
    counts["baseline_grants"] = len(grants)
    findings = []
    for grant in grants:
        candidates = keys[grant[2:4]]
        pos = bisect_left(candidates, (grant[0],))
        neighbors = candidates[max(0, pos-1):pos+1]
        if not neighbors:
            continue
        key = min(neighbors, key=lambda k: abs(k[0] - grant[0]))
        delta = (key[0] - grant[0]).total_seconds()
        if abs(delta) <= window:
            findings.append(dict(rule="IAM-001", account=grant[2], user=grant[3],
                                 grant_time=grant[0].isoformat(), grant_id=grant[1],
                                 key_event_id=key[1], key_offset_seconds=delta,
                                 grant_actor=grant[5], key_actor=key[5]))
    counts["findings"] = len(findings)
    return dict(summary=dict(counts), findings=findings)


def read(paths):
    for path in paths:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf8") as stream:
            data = json.load(stream)
        if not isinstance(data, dict) or not isinstance(data.get("Records"), list):
            raise ValueError("expected CloudTrail Records array")
        yield from data["Records"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+")
    parser.add_argument("--seconds", type=int, default=900)
    args = parser.parse_args()
    try:
        result = analyze(read(args.files), args.seconds)
    except (OSError, ValueError, EOFError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 2 if result["summary"].get("invalid") else 0


if __name__ == "__main__":
    sys.exit(main())
