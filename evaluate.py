"""Sensitivity analysis on explicitly labeled hypothetical scenarios."""
from test_trailpair import event
from trailpair import analyze, GRANT

# (scenario, assumed unauthorized, key time relative to grant in seconds)
cases = [
    ("rapid", True, 60), ("reverse", True, -440), ("delayed", True, 1600),
    ("grant-only", True, None), ("onboarding", False, 240),
    ("rotation", False, -1200), ("approved", False, None),
    ("temporary", False, None),
]
records = []
truth = set()
for name, unauthorized, offset in cases:
    records.append(event(name, 0, GRANT, name))
    if unauthorized:
        truth.add(name)
    if offset is not None:
        records.append(event(name+"-key", offset, user=name))

print("rule alerts TP FP FN")
for window in [None, 300, 900, 1800]:
    hits = {name for name, _, _ in cases} if window is None else {
        f["grant_id"] for f in analyze(records, window)["findings"]}
    print(window or "all", len(hits), len(hits & truth),
          len(hits - truth), len(truth - hits))
