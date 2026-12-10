# Roadmap

One small step per day, about three weeks in total. Each step should leave the
repository with passing tests and a passing lint check. Tick the box when the
step is merged to `main`.

Status: Day 1 done.

## Week 1: detection

- [x] **Day 1.** Project layout, packaging, Makefile, CI. Entropy and file-type
  scoring in `detector.py` with tests.
- [ ] **Day 2.** Burst rule in `burst.py`. Count suspicious writes per principal
  inside a time window and fire at N. Pure Python, with tests for window edges,
  several principals, and expiry of old events.
- [ ] **Day 3.** Event parsing in `events.py`. Turn an EventBridge "Object
  Created" event into a small dataclass (bucket, key, version id, size,
  requester). Tests use sample events saved in `tests/data/`.
- [ ] **Day 4.** Lambda handler in `handler.py`. Read the first bytes of the new
  object with a ranged GET, score it, and return the result. Tests use moto.
- [ ] **Day 5.** Keep burst state between Lambda calls in DynamoDB (conditional
  writes, TTL on old events). Tests use moto.
- [ ] **Day 6.** Wire the handler to the burst rule. A burst returns an
  "incident" payload with the principal and the affected keys.
- [ ] **Day 7.** Catch up and clean up. Fix gaps found in days 2 to 6, tighten
  type hints, and add a short `docs/detection.md` describing the scoring.

## Week 2: containment and rollback

- [ ] **Day 8.** Rollback module, part 1 (`rollback.py`). Find the last clean
  version of a key from the version history. A clean version is the newest one
  that was written before the incident started and scores below the threshold.
- [ ] **Day 9.** Rollback, part 2. Restore a key by copying the clean version on
  top of the current one. Handle delete markers and keys with no clean version.
- [ ] **Day 10.** Rollback, part 3. Restore many keys with a progress report and
  safe retries. Tests with moto and a hundred keys.
- [ ] **Day 11.** Containment (`containment.py`). Add and remove a Deny
  statement for the writer in the bucket policy. Must be safe to run twice and
  must keep the existing statements.
- [ ] **Day 12.** Orchestration in plain Python. One function that runs detect,
  contain, and roll back, with an end-to-end test on a moto bucket.
- [ ] **Day 13.** Step Functions definition in `infra/state_machine.asl.json`.
  Tests check that every state links to a real next state and that each
  Lambda task has a retry and a catch.
- [ ] **Day 14.** Terraform, part 1. Bucket with versioning, the EventBridge
  rule, and the DynamoDB tables. `terraform validate` runs in CI.

## Week 3: verification, status page, polish

- [ ] **Day 15.** Terraform, part 2. Lambda, IAM roles with least privilege, and
  the state machine.
- [ ] **Day 16.** Ransomware simulator in `scripts/simulate.py`. Writes random
  bytes over files in a test bucket only. Refuses to run on any bucket whose
  name does not start with the test prefix.
- [ ] **Day 17.** Restore verifier (`verifier.py`). Restore a random sample into
  a scratch bucket and compare SHA-256 hashes with the originals.
- [ ] **Day 18.** Record RTO and RPO for each verification run in DynamoDB.
  Schedule the nightly run with EventBridge in Terraform.
- [ ] **Day 19.** Status page in `status/`. Plain HTML and a little JavaScript
  that shows the last verified restore, its duration, and the sample size.
- [ ] **Day 20.** Deploy to a real AWS account and run the simulator against it.
  Take screenshots of the console, the state machine run, and the status page.
  Needs an AWS account from Surya.
- [ ] **Day 21.** Full README with the real screenshots, an architecture
  diagram, and a short demo GIF. Tag `v0.1.0`.

## Notes for each daily run

- Work on the next unchecked item only. If it is too big, split it and tick
  the part that is done.
- Run `make lint` and `make test` before every push.
- Commit messages follow the conventional style, for example
  `feat(detector): add entropy scoring for new objects`.
- If a step needs something from Surya (an AWS account, a decision), mark it in
  bold in the report and move on to a step that does not.
