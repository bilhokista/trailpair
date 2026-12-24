# TrailPair

[![Tests](https://github.com/bilhokista/trailpair/actions/workflows/test.yml/badge.svg)](https://github.com/bilhokista/trailpair/actions/workflows/test.yml)

Which AWS IAM administrator grants should an analyst review first? TrailPair highlights grants paired with access key creation for the same account and target user. It runs offline on local CloudTrail JSON or JSON.gz exports using Python 3.9+ and the standard library.

## Reproduce the investigation

```sh
git clone https://github.com/bilhokista/trailpair.git
cd trailpair
python3 trailpair.py demo.json
python3 trailpair.py --seconds 300 demo.json
python3 -m unittest -v
python3 evaluate.py
```

The demo contains two grants. Sam's key was created 440 seconds before the grant. The default 900-second window flags Sam, while the 300-second window flags neither user. Lee's grant still warrants review.

## IAM-001

1. Select IAM CreateAccessKey and AttachUserPolicy events without errorCode. Require the exact commercial AWS AdministratorAccess policy ARN for grants.
2. Normalize timestamps to UTC and deduplicate by recipient account and event ID. Conflicting normalized duplicates abort the run.
3. Group by recipient account and explicit userName. Actors may differ. For each grant, binary search sorted key events and compare both neighbors. Prefer the earlier time on ties. A key may support several grants.
4. Return one finding per matched grant within the inclusive window. Negative offsets indicate earlier key creation. Include adjacent exports on both sides of the review period to capture boundary matches.

Sorting dominates at O(n log n). Memory grows with retained events and the largest decompressed input file. Use trusted, bounded exports. Exit 0 indicates completed analysis even with findings. Exit 2 indicates an input issue. Check invalid counts before using partial results. Unrelated records are ignored. This tool does not validate export integrity or full event schemas.

## Window sensitivity

Eight handcrafted scenarios in [evaluate.py](evaluate.py) assume four unauthorized grants and four approved ones. Each unauthorized grant missed counts as a false negative.

| Rule | Alerts | True positives | False positives | False negatives |
|---|---:|---:|---:|---:|
| All admin grants | 8 | 4 | 4 | 0 |
| 5 minutes | 2 | 1 | 1 | 3 |
| 15 minutes | 3 | 2 | 1 | 2 |
| 30 minutes | 5 | 3 | 2 | 1 |

Keep the full grant queue. At 15 minutes, approved onboarding still triggers, while a delayed key and a grant without a key escape correlation. These labels illustrate tradeoffs and cannot estimate production accuracy. Before deployment, replay historical exports against independently reviewed changes and measure recall and daily analyst workload.

The randomized test compares nearest distances for 2,500 grants against exhaustive matching with a fixed seed.

## Analyst checklist

- Retrieve both original events by ID. Compare actor ARNs, session context, source addresses and the approved change window.
- Check subsequent activity for the issued key in authorized logs. Confirm effective permissions and review any unexpected activity with the incident lead.
- Record the disposition and retain evidence in restricted storage. Output may contain account identifiers and actor ARNs. Keep real logs and results out of Git.

Coverage excludes implicit usernames, group grants, inline policies and role changes. Username reuse can produce misleading matches. Timing alone cannot establish intent.
