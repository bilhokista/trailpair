"""Prepare a minimal AI handoff or verify a structured analyst response."""
import argparse
import json

from trailpair import analyze, read

CHECKS = {
    "approval": "Does the change ticket cover both actions?",
    "session": "Do the original sessions match the expected operators?",
    "usage": "What activity followed issuance of the key?",
}
PROMPT = (
    "You are assisting a human IAM investigator. Each case pairs key creation "
    "with an admin grant for one target. Offset = key time minus grant time. "
    "Choose the first check per case from the provided menu. Return only a JSON "
    "list of objects with case, offset_seconds and check (menu ID). "
    "Do not infer intent or recommend automatic action."
)


def packet(findings):
    return dict(instructions=PROMPT, menu=CHECKS, evidence=[
        dict(case=i, offset_seconds=row["key_offset_seconds"])
        for i, row in enumerate(findings, 1)])


def verify(data, reply):
    expected = data["evidence"]
    if type(reply) is not list or len(reply) != len(expected):
        raise ValueError("incomplete case list")
    for facts, row in zip(expected, reply):
        if (type(row) is not dict or set(row) != {"case", "offset_seconds", "check"}
                or type(row["case"]) is not int or row["case"] != facts["case"]
                or type(row["offset_seconds"]) not in (int, float)
                or row["offset_seconds"] != facts["offset_seconds"]
                or type(row["check"]) is not str or row["check"] not in CHECKS):
            raise ValueError("unsupported response or evidence mismatch")
    return [CHECKS[row["check"]] for row in reply]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export")
    parser.add_argument("--reply")
    args = parser.parse_args()
    result = analyze(read([args.export]))
    if result["summary"].get("invalid"):
        parser.error("resolve invalid records before briefing")
    data = packet(result["findings"])
    if args.reply:
        try:
            with open(args.reply, encoding="utf8") as source:
                questions = verify(data, json.load(source))
        except ValueError as exc:
            parser.error(str(exc))
        for i, question in enumerate(questions, 1):
            print(f"Case {i} | {question}")
    else:
        print(json.dumps(data, indent=2))
