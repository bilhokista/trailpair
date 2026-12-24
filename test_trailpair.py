import gzip
import json
import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from trailpair import ADMIN, KEY, GRANT, analyze, read


def event(i, seconds, action=KEY, user="sam", account="000000000001"):
    time = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    params = dict(userName=user)
    if action == GRANT:
        params["policyArn"] = ADMIN
    return dict(eventID=str(i), eventTime=time.isoformat(), eventName=action,
                eventSource="iam.amazonaws.com", recipientAccountId=account,
                requestParameters=params)


class Detection(unittest.TestCase):
    def test_boundary(self):
        for delta in (-901, -900, 0, 900, 901):
            key = event(1, delta)
            report = analyze([key, event(2, 0, GRANT), key])
            self.assertEqual(report["summary"]["duplicates"], 1)
            self.assertEqual(len(report["findings"]), int(abs(delta) <= 900))

    def test_exclusions(self):
        for key in [event(1, 0, user="other"), event(1, 0, account="2"),
                    dict(event(1, 0), errorCode="AccessDenied")]:
            self.assertFalse(analyze([key, event(2, 0, GRANT)])["findings"])

    def test_invalid(self):
        self.assertEqual(analyze([event(1, 0, user=None)])["summary"]["invalid"], 1)
        with self.assertRaises(ValueError):
            analyze([event(1, 0), event(1, 1)])

    def test_gzip(self):
        with tempfile.NamedTemporaryFile(suffix=".gz") as f:
            with gzip.open(f.name, "wt") as out:
                json.dump({"Records": [event(1, 0)]}, out)
            self.assertEqual(list(read([f.name])), [event(1, 0)])

    def test_random_against_exhaustive_search(self):
        rng = random.Random(42)
        for _ in range(100):
            times = [rng.randrange(-3600, 3600) for _ in range(50)]
            rows = [event(i, t, KEY if i < 25 else GRANT)
                    for i, t in enumerate(times)]
            rng.shuffle(rows)
            actual = {f["grant_id"]: abs(f["key_offset_seconds"])
                      for f in analyze(rows)["findings"]}
            expected = {}
            for i in range(25, 50):
                distance = min(abs(times[i]-t) for t in times[:25])
                if distance <= 900:
                    expected[str(i)] = distance
            self.assertEqual(actual, expected)
