# Roadmap

One small step per day, about three weeks in total. Each step should leave the
repository with passing tests and a passing lint check. Tick the box when the
step is merged to `main`.

Status: Day 23 done. All 23 days are complete; the README includes terminal and browser screenshots, an architecture diagram, a demo animation and the LocalStack limits.

## Where things run

There is no AWS account. Unit tests use the moto library and need no network.
Everything that deploys (Terraform, the Lambda, the state machine, the
simulator, the demo and its screenshots) runs against LocalStack, a local AWS
emulator, at `http://localhost:4566`. The setup, start and stop commands, and
the known limits of the emulator are in [local-setup.md](local-setup.md).
Read it before touching the emulator.

Things to keep in mind because of the emulator:

- A bucket policy Deny is stored but not enforced. Tests check the policy
  document. They do not expect a write to fail.
- The `requester` field in S3 events is always the account id. Burst tests use
  hand-built events with different requesters.
- Roll back with `get-object` on the old version followed by `put-object`. A
  same-key `copy-object` is rejected by the emulator.
- Terraform runs through `tflocal` with `S3_HOSTNAME=localhost`. The Terraform
  files stay plain AWS so they also work on a real account later.
- Screenshots and timings come from LocalStack. Say so in the README.

## Week 1: documentation and detection

- [x] **Day 1.** Project layout, packaging, Makefile, CI. Entropy and file-type
  scoring in `detector.py` with tests.
- [x] **Day 2.** Full README. What the project does, the problem it solves, how
  detection, containment, rollback and verification fit together (in words, a
  diagram comes later), how scoring works with a small worked example, a status
  table that marks which parts exist, how to run the tests, how to run against
  the local emulator, and a short "limits" section. No screenshots yet.
- [x] **Day 3.** Burst rule in `burst.py`. Count suspicious writes per principal
  inside a time window and fire at N. Pure Python, with tests for window edges,
  several principals, and expiry of old events.
- [x] **Day 4.** Event parsing in `events.py`. Turn an EventBridge "Object
  Created" event into a small dataclass (bucket, key, version id, size,
  requester). Tests use sample events saved in `tests/data/`, copied from a real
  event captured on LocalStack.
- [x] **Day 5.** Lambda handler in `handler.py`. Read the first bytes of the new
  object with a ranged GET, score it, and return the result. Tests use moto.
- [x] **Day 6.** Keep burst state between Lambda calls in DynamoDB (conditional
  writes, TTL on old events). Tests use moto.
- [x] **Day 7.** Wire the handler to the burst rule. A burst returns an
  "incident" payload with the principal and the affected keys.
- [x] **Day 8.** Catch up and clean up. Fix gaps found in days 3 to 7, tighten
  type hints, and add a short `docs/detection.md` describing the scoring.

## Week 2: containment, rollback, orchestration

- [x] **Day 9.** Rollback module, part 1 (`rollback.py`). Find the last clean
  version of a key from the version history. A clean version is the newest one
  that was written before the incident started and scores below the threshold.
  Pick versions with `IsLatest` and version order, never by sorting on time.
- [x] **Day 10.** Rollback, part 2. Restore a key by reading the clean version
  and writing it back as the newest version. Handle delete markers and keys with
  no clean version.
- [x] **Day 11.** Rollback, part 3. Restore many keys with a progress report and
  safe retries. Tests with moto and a hundred keys.
- [x] **Day 12.** Containment (`containment.py`). Add and remove a Deny
  statement for the writer in the bucket policy. Must be safe to run twice and
  must keep the existing statements. Tests check the policy document.
- [x] **Day 13.** Orchestration in plain Python. One function that runs detect,
  contain, and roll back, with an end-to-end test on a moto bucket.
- [x] **Day 14.** Step Functions definition in `infra/state_machine.asl.json`.
  Tests check that every state links to a real next state and that each
  Lambda task has a retry and a catch. Run it once on LocalStack.
- [x] **Day 15.** Terraform, part 1. Bucket with versioning, the EventBridge
  rule, and the DynamoDB tables. Check with `terraform validate` and with
  `tflocal apply` and `tflocal destroy` on LocalStack. Add `terraform validate`
  to CI.

## Week 3: verification, status page, local demo

- [x] **Day 16.** Terraform, part 2. Lambda, IAM roles with least privilege, and
  the state machine. Apply on LocalStack and check that an upload reaches the
  Lambda.
- [x] **Day 17.** Ransomware simulator in `scripts/simulate.py`. Writes random
  bytes over files in a test bucket only. Refuses to run on any bucket whose
  name does not start with the test prefix.
- [x] **Day 18.** Restore verifier (`verifier.py`). Restore a random sample into
  a scratch bucket and compare SHA-256 hashes with the originals.
- [x] **Day 19.** Record RTO and RPO for each verification run in DynamoDB.
  Schedule the nightly run with EventBridge in Terraform.
- [x] **Day 20.** Status page in `status/`. Plain HTML and a little JavaScript
  that shows the last verified restore, its duration, and the sample size.
  Serve it locally and read its data from LocalStack.
- [x] **Day 21.** Full local run. Add `make demo`, which starts from a clean
  LocalStack, applies Terraform, uploads sample files, runs the simulator, and
  prints each stage with timings. Fix whatever breaks.
- [x] **Day 22.** Capture the demo from LocalStack: terminal output of the run,
  the policy statement added by containment, the restored files, and the status
  page in a browser. Real captures only, labelled as LocalStack.
- [x] **Day 23.** README update with the real screenshots, an architecture
  diagram, a short demo GIF, and the emulator limits stated plainly. Tag
  `v0.1.0`.

## Decisions

- **EventBridge target (decided Dec 24, 2026).** EventBridge starts the Step
  Functions state machine directly for each S3 upload, so detection runs once,
  inside the state machine. The `detect` Lambda is not the EventBridge target
  and does not start the state machine. Make this change before Day 21
  (`make demo`), as a small part of an earlier day if it fits.
  Done on Day 20: the rule target is the state machine, with a role that can
  only start it.

## Notes for each daily run

- Work on the next unchecked item only. If it is too big, split it and tick
  the part that is done.
- Run `make lint` and `make test` before every push.
- Commit messages follow the conventional style, for example
  `feat(detector): add entropy scoring for new objects`.
- No step needs an AWS account. If a step needs a decision from Surya, mark it
  in bold in the report and move on to a step that does not.
