# Ransom-Rewind

[![ci](https://github.com/surya-edict/ransom-rewind/actions/workflows/ci.yml/badge.svg)](https://github.com/surya-edict/ransom-rewind/actions/workflows/ci.yml)

Ransom-Rewind watches an S3 bucket for ransomware-style writes and is designed
to block an identified writer and roll affected objects back to their last clean version. A
nightly check then restores a sample of objects to prove the rollback works and
records how long it took.

Ransom-Rewind v0.1.0 includes detection, containment, rollback, scheduled
restore verification, a status page, and the Terraform configuration that
creates these resources. Run the full [local demo](#local-demo) with
`make demo`.

The demo runs on [LocalStack](https://www.localstack.cloud/), a local AWS
emulator, so no AWS account is needed. The same Terraform configuration deploys
to a real AWS account. **Important:** a standard AWS S3 EventBridge notification
identifies only an account or service. Automatic containment is intentionally
disabled for that ambiguous identity; trusted IAM writer attribution is still
needed for a complete AWS response. The LocalStack demo demonstrates a synthetic
role policy, not real enforcement.

## The problem

Ransomware that reaches a cloud account often uses stolen credentials to
overwrite files in object storage with encrypted copies. S3 keeps old versions
when versioning is on, so the data is usually still there, but finding the
attack and restoring hundreds or thousands of objects by hand takes time, and
few teams have tested that a restore actually works.

Ransom-Rewind automates the response: notice the suspicious writes soon after
they happen, stop the writer from doing more damage, put the clean versions
back, and check on a schedule that recovery works.

## Architecture

Every S3 Object Created event starts the Step Functions state machine directly
through EventBridge. Detection is the first step of that state machine.

```mermaid
flowchart TD
    Writer["S3 writer"] -->|"writes object"| Bucket[("Versioned S3 bucket")]
    Bucket -->|"Object Created"| Events["EventBridge object rule"]
    Events --> Detect
    subgraph Response["Step Functions state machine"]
        direction TB
        Detect["Detect Lambda"] --> Decision{"Incident?"}
        Decision -->|"no"| End["End execution"]
        Decision -->|"yes"| Contain["Contain Lambda"]
        Contain --> Rollback["Roll back Lambda"]
    end
    Bucket -.->|"object content"| Detect
    Detect <-->|"suspicious writes per principal"| Burst[("DynamoDB burst state")]
    Contain -->|"add bucket policy Deny"| Bucket
    Rollback -->|"restore clean version"| Bucket

    Nightly["EventBridge nightly schedule"] --> Verify["Verify Lambda"]
    Bucket -.->|"read sample"| Verify
    Verify -->|"restore and compare hashes"| Scratch[("S3 scratch bucket")]
    Verify -->|"record RTO and RPO"| Results[("DynamoDB verification results")]
    Results --> Status["Local status server and page"]
```

## How it works

1. **Detection.** The bucket sends an event to EventBridge every time an object
   is created. A rule starts the Step Functions state machine, whose first
   step is the detection Lambda. It reads the
   first 64 KiB of the new object and gives it a score (see
   [Scoring](#scoring)). One suspicious object is only a hint, so the function
   also counts suspicious writes per principal in a short time window. When the
   count reaches a set number, it treats the run as an attack and records an
   incident with the principal and the affected keys.
2. **Containment.** A Step Functions state machine takes the incident and adds
   a Deny statement for the writer to the bucket policy, so that principal
   cannot write to the bucket any more.
3. **Rollback.** For each affected key, the rollback finds the newest version
   written before the incident that scores as clean, reads that version, and
   writes it back as the current version. Objects are never deleted; the
   encrypted versions stay in the version history for investigation.
4. **Verification.** Every night a scheduled run restores a random sample of
   objects into a separate scratch bucket and compares SHA-256 hashes with the
   originals. It records the recovery time (RTO) and the recovery point (RPO)
   of each run in DynamoDB. A small status page shows the last verified
   restore, how long it took, and how many objects were checked.

## Scoring

The detector in [`src/ransom_rewind/detector.py`](src/ransom_rewind/detector.py)
looks at the first 64 KiB of an object and combines two signals.

**Entropy.** Shannon entropy measures how random the bytes are, from 0 to 8
bits per byte. Plain text is usually below 5; encrypted data is close to 8.
Entropy below 6.5 adds nothing. From 6.5 to 7.8 the contribution rises in a
straight line, and at 7.8 or above it adds the full weight of 0.4.

**File type.** The detector compares the content with the file extension. It
recognises PDF, zip (also used by `.docx`, `.xlsx` and `.pptx`), PNG, JPEG, GIF
and gzip by their first bytes, and plain text by a UTF-8 check. It knows the
extensions `.pdf`, `.docx`, `.xlsx`, `.pptx`, `.zip`, `.png`, `.jpg`, `.jpeg`,
`.gif`, `.gz`, `.txt`, `.csv`, `.log`, `.md` and `.json`. If the content does
not match what the extension promises, for example a `.pdf` that does not start
with `%PDF-`, it adds 0.6. An empty file is never a mismatch.

Two adjustments:

- Compressed formats (PDF, zip, PNG, JPEG, GIF, gzip) already have high entropy
  when they are intact. If such a file has a valid header and the extension
  does not contradict it, its entropy is not counted.
- If the extension is not one the detector knows and the content is not
  recognised as any known type, it adds 0.2 on top of the entropy part. This
  covers files that ransomware renames, such as `report.pdf.locked`.

The total is capped at 1.0. An object with a score of 0.6 or more is marked
suspicious. All of these numbers are defaults in `DetectorConfig` and can be
changed. [docs/detection.md](docs/detection.md) describes the scoring and the
burst rule in more detail, with more examples and the cases detection misses.

### Worked example

Four cases, scored with the default settings. The PDF was made with
LibreOffice, and the encrypted content is 40,000 random bytes.

| Object | Content | Entropy | File type check | Score | Suspicious |
| --- | --- | --- | --- | --- | --- |
| `notes.txt` | meeting notes | 4.58 | match (text) | 0.0 | no |
| `report.pdf` | a normal PDF | 6.44 | match (pdf) | 0.0 | no |
| `report.pdf` | encrypted | 8.00 | mismatch (unrecognised data) | 1.0 | yes |
| `report.pdf.locked` | encrypted | 8.00 | unknown extension | 0.6 | yes |

- `notes.txt` is text with low entropy, so nothing is added.
- The normal `report.pdf` starts with `%PDF-`, so it matches its extension and
  its entropy is not counted.
- The encrypted `report.pdf` no longer starts with `%PDF-`, which adds 0.6, and
  its entropy of 8.00 adds the full 0.4. The total is 1.0.
- The encrypted `report.pdf.locked` has an extension the detector does not
  know, so there is no mismatch to count. Its entropy adds 0.4, and the unknown
  extension with unrecognised content adds 0.2. The total is 0.6, which is at
  the threshold, so it is suspicious.

## Burst rule

One suspicious object is not enough to act on. The burst rule in
[`src/ransom_rewind/burst.py`](src/ransom_rewind/burst.py) counts suspicious
writes per principal (the `requester` of the S3 event) inside a sliding time
window, and fires when the count reaches a set number. The defaults are 10
writes in 60 seconds, set in `BurstConfig`.

- Only distinct keys count. A tool that rewrites the same file over and over
  counts once.
- A write counts while it is younger than the window. A write exactly one
  window old has expired.
- Events can arrive a little out of order. A late event still counts if it is
  inside the window of the newest event seen for that principal; an older one
  is ignored.
- When the rule fires it returns the principal, the affected keys, and the
  time of the first and last write. The counter for that principal then starts
  again from zero.

`BurstDetector` keeps the counts in memory, which is enough for tests but not
for Lambda, where several execution environments run side by side and any of
them can be recycled. [`src/ransom_rewind/burst_store.py`](src/ransom_rewind/burst_store.py)
applies the same rule with the counts kept in a DynamoDB table:

- One item per principal (partition key `principal`) holds the counted keys
  with their write times, the newest event time seen, a version number and an
  `expires_at` attribute.
- Each call reads the item with a consistent read, applies the rule and writes
  the item back only if the version has not changed since the read. If another
  call got there first, it waits for a short random time that grows with each
  conflict, then reads again and retries, up to 20 times, and raises
  `BurstStateConflict` if every attempt fails. No write is
  lost, and a burst is returned to exactly one caller.
- `expires_at` is the end of the window plus one hour and is meant as the
  table's TTL attribute, so DynamoDB removes the items of principals that went
  quiet. TTL deletion can lag; an expired item that is still there does no
  harm, because the rule ignores writes outside the window.

The tests check that the table version gives the same bursts as the in-memory
rule for a long mixed sequence, and simulate concurrent calls by writing from a
second client just before the first one saves.

## Event parsing

[`src/ransom_rewind/events.py`](src/ransom_rewind/events.py) turns the
EventBridge "Object Created" event into an `ObjectCreated` dataclass with the
bucket, key, version id, size, requester, reason and event time. Other S3 event
types, such as "Object Deleted", raise `NotObjectCreated` so the handler can
skip them; anything else that cannot be used raises `EventError`.

The sample events in [`tests/data/`](tests/data/) were captured from
LocalStack 4.14.0 by routing a bucket's events through an EventBridge rule to
an SQS queue. Two things showed up there:

- Keys are percent-encoded, so `finance/q3 report.pdf` arrives as
  `finance/q3%20report.pdf`. The parser decodes the key and keeps the original
  in `raw_key`. Reports about real AWS differ on whether EventBridge encodes
  keys, so decoding can be turned off with `decode_key=False`.
- A multipart upload has the reason `s3:ObjectCreated:CompleteMultipartUpload`
  instead of `CompleteMultipartUpload`. The parser removes the prefix.

## Lambda handler

[`src/ransom_rewind/handler.py`](src/ransom_rewind/handler.py) is the Lambda
entry point (`ransom_rewind.handler.lambda_handler`). For each event it:

1. parses the event with `parse_object_created`;
2. reads the first 64 KiB of the object with a ranged GET
   (`Range: bytes=0-65535`), so a large upload costs no more to check than a
   small one;
3. scores those bytes with the detector and returns the result as JSON, with
   the bucket, key, version id, requester, score, reasons and the number of
   bytes read. Suspicious results are logged at warning level, others at info.

Details:

- The GET asks for the version id named in the event. If the object was
  overwritten in the meantime, the handler still scores the write the event is
  about; the newer write has its own event.
- An empty object is scored without a GET, because S3 answers a ranged GET on
  an empty object with `InvalidRange`.
- If the object or version no longer exists, the result has the status
  `skipped`. Other S3 event types get `ignored`. A malformed event raises
  `EventError`, so it shows up as a Lambda error instead of passing silently.
- The decoded key is tried first. If no object has that name, the key exactly
  as sent in the event is tried, which covers keys that really contain `%`.

A suspicious result is then passed to the burst rule, as described in
[Incidents](#incidents). The tests use moto; the scoring path was also run
against a versioned bucket on LocalStack 4.14.0.

## Incidents

When the handler scores a write as suspicious, it counts it with the burst
rule under the event's `requester`. The object is counted as `bucket/key`, so
writes to two buckets by the same principal add up to one attack, and the
incident still says which bucket each key is in. Clean, skipped and ignored
events are never counted. When the rule fires, the result carries an
`incident` built by [`src/ransom_rewind/incident.py`](src/ransom_rewind/incident.py):

```json
{
  "incident_id": "inc-3490142ef8f8b7df53e7",
  "principal": "arn:aws:iam::111122223333:user/backup",
  "account": "111122223333",
  "region": "us-east-1",
  "buckets": ["data"],
  "object_count": 10,
  "objects": [{"bucket": "data", "key": "finance/q3 report.pdf"}],
  "started_at": "2026-12-15T10:00:00Z",
  "last_write_at": "2026-12-15T10:00:41Z",
  "trigger_event_id": "54053e88-6387-455b-b5d2-d930fbf74247"
}
```

The `objects` list is shortened here. It holds every counted object in the
order of the writes; in this example the other nine are
`finance/file-01.xlsx` to `finance/file-09.xlsx`.

- `started_at` is the time of the first counted write. Rollback will look for
  versions written before it.
- `incident_id` is a hash of the principal, the start time and the objects, so
  the same burst always gets the same id. That makes it safe to use as the Step
  Functions execution name later: a second start with the same name is
  rejected rather than running the response twice.
- The incident is also logged at error level as JSON, so a log-based alarm can
  match it.

In Lambda the burst state lives in the DynamoDB table named by the
`BURST_TABLE` environment variable. `BURST_THRESHOLD` and
`BURST_WINDOW_SECONDS` change the rule (10 writes in 60 seconds by default);
a bad value makes the invocation fail with a clear error instead of being
ignored. Without `BURST_TABLE` the handler only scores objects, and every
suspicious result logs a warning that writes are not being counted.

## Containment

When an incident fires, [`src/ransom_rewind/containment.py`](src/ransom_rewind/containment.py)
blocks a verified IAM user or role at the bucket policy level before rollback starts.

- `deny_writer` adds an explicit `Deny` statement for the principal covering
  write, delete, version-deletion and bucket-tampering actions
  (`s3:PutObject`, `s3:PutObjectAcl`, `s3:DeleteObject`,
  `s3:DeleteObjectVersion`, `s3:PutBucketPolicy`, `s3:DeleteBucketPolicy`,
  `s3:PutBucketVersioning`) on both the bucket ARN and its objects
  (`arn:aws:s3:::<bucket>` and `arn:aws:s3:::<bucket>/*`).
- Each managed statement gets a deterministic alphanumeric `Sid` derived from
  the principal (`RansomRewindDeny<hash>`). Running `deny_writer` twice for
  the same principal is a no-op (`already_present`) and does not rewrite the
  policy; if the action list changes, the statement is updated in place.
- Existing statements and top-level policy fields are preserved, including
  policies whose `Statement` field is a single JSON object rather than a list.
  Wildcards, bare AWS account IDs, account root ARNs and service principals are
  rejected. [AWS S3 EventBridge events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-events.html)
  identify the requester by account ID or AWS service, not a verified writer IAM
  user or role. With only that identity, the production response fails safely at
  containment without changing the bucket policy or starting rollback. Automatic
  AWS containment needs trusted identity attribution (for example, correlation
  with CloudTrail S3 data events), which this project does not yet implement.
  A verified IAM user/role ARN may be supplied to the incident response separately.
- Policy mutations are serialized inside one process. Terraform reserves one
  concurrent execution for the containment Lambda to serialize the deployed
  writer across Lambda environments. Avoid concurrent external edits to the
  same S3 bucket policy; S3 does not provide a conditional policy update.
- `remove_deny` removes only that principal's managed statement. If no
  statements remain, it deletes the bucket policy rather than writing an empty
  statement list. Running it when no policy or statement exists is a safe no-op
  (`not_present`).
- `list_deny_statements` returns the managed Deny statements currently on a
  bucket, and `contain_incident` applies `deny_writer` across every bucket in
  an `Incident`.

LocalStack stores the bucket policy Deny statement but does not enforce it.
The explicit `localstack_demo=true` mode is restricted to the synthetic account
`000000000000` and demonstrates a scoped synthetic writer role policy, not
real writer attribution or enforcement. The mode is off by default.

## Rollback

Rollback starts by finding, for each affected key, the version to go back to.
[`src/ransom_rewind/rollback.py`](src/ransom_rewind/rollback.py) does this in
`find_clean_version`. A clean version is the newest version written before the
incident's `started_at` that the detector scores below its threshold.

1. `list_versions` lists the history of the key with `ListObjectVersions`,
   following every page, and keeps the versions and delete markers in the
   order S3 returns them, newest first. Longer keys that share the prefix,
   such as `report.pdf.bak`, are dropped.
2. The history is checked with `IsLatest`: exactly one entry must be current,
   and a current version must be the first one listed. A listing that fails
   this raises `VersionHistoryError` rather than guessing.
3. The versions are walked in listing order. A version with a `LastModified`
   at or after `started_at` is part of the incident and is skipped. Older
   versions are read with the same ranged GET as the handler and scored with
   the same detector; the first one that is not suspicious is the answer.

Details:

- Versions are never sorted by time. Listings give `LastModified` to the
  second, so writes in the same second tie, and only the listing order tells
  them apart.
- A version written in the same second as the start of the incident counts as
  part of it.
- Versions from before the start are scored as well, because an attack can
  begin with writes that did not fire the burst rule.
- Delete markers are never chosen. The result reports them, and whether the
  key currently ends in one, for the restore step to handle.
- The result has one of four statuses: `found`, `no_clean_version` (there are
  older versions but all score as suspicious), `none_before_incident` (every
  version is from the incident) and `no_versions` (the key has no versions
  with content). It also lists every version it looked at, with its score.

`restore_key` writes that clean version back as the newest version:

- It reads the clean version in full with `GetObject` and writes it back with
  `PutObject`, preserving `ContentType`, HTTP headers (`CacheControl`,
  `ContentDisposition`, `ContentEncoding`, `ContentLanguage`) and user
  `Metadata`. It never uses `CopyObject`, because LocalStack rejects a
  same-key `CopyObject` from an old version. Existing versions and delete
  markers are left in place.
- If the key currently ends in a delete marker written at or after
  `started_at`, writing the clean version back makes the key live again and
  sets `replaced_delete_marker`. If the latest delete marker was written
  before `started_at`, the key was already deleted before the incident and is
  left deleted (`already_deleted`). If a pre-incident delete marker is the last
  pre-incident state but the key is currently live, the key is left untouched
  and reported as `previously_deleted` for operator review. The clean-version
  search never crosses the most recent pre-incident delete marker into an older
  incarnation of the key, including an ambiguous equal timestamp.
- Keys with no clean version (`no_clean_version`, `none_before_incident`, or
  `no_versions`) are left untouched and reported as `no_clean_version`.
- If the current version is already the clean version, or matches its size and
  single-part MD5 ETag from an earlier restore, nothing is written
  (`already_clean`). If the chosen version disappears before the full read,
  the result is `source_missing`.

`restore_keys` restores a whole list of keys, such as the affected keys of an
incident, and returns a `BatchRestoreReport`:

- The keys are restored one after another with `restore_key`, in the order
  given. A key that appears more than once is restored only at its first
  position, and the report counts the repeats in `duplicates_skipped`. An
  empty list gives an empty report.
- If a key fails with a transient S3 error, it is tried again. Transient
  means throttling (`SlowDown` and similar codes), `RequestTimeout`, a server
  fault (HTTP 5xx) or a lost connection. The waits grow with each retry and
  are capped; `RetryPolicy` sets the number of attempts (4 by default) and the
  delays, and `sleep` can be replaced in tests. Because `restore_key` is
  idempotent, a retry never writes a second copy, even when the first write
  reached S3 but its response was lost.
- Permanent errors such as `AccessDenied` or `NoSuchBucket` are not retried.
  A key that still fails is recorded as `failed`, with the error type, S3
  error code and message, and whether the error was transient. The batch then
  carries on with the next key, so one bad key never stops the rest.
- After each key, an optional `on_progress` callback receives a
  `RestoreProgress` with the number of keys finished, the total, the outcome
  of that key, and the counts so far for every status.
- The report gives `total`, `restored`, `already_clean`, `stayed_deleted`,
  `no_clean_version`, `source_missing` and `failed`, the per-key outcomes, the
  number of attempts and retries, and the duration. `failed_keys` lists keys
  that raised errors; `unresolved_keys` lists missing clean/source versions
  and previously deleted keys needing review. Neither unresolved nor failed
  keys count as successful rollback.

## Orchestration

[`src/ransom_rewind/orchestrator.py`](src/ransom_rewind/orchestrator.py) wires
detection, containment, and rollback together in plain Python, without needing
Step Functions:

- `process_event` takes one EventBridge "Object Created" event, an S3 client,
  and a burst recorder (`BurstDetector` or `DynamoBurstStore`). Clean,
  ignored, skipped, or below-threshold writes stop after detection with
  `ResponseStatus.NO_INCIDENT`. When the burst rule fires, it runs containment
  and rollback and returns an `OrchestrationResult`.
- `respond_to_incident` takes an already-raised `Incident` and runs
  containment across every affected bucket first, then restores the affected
  keys in each bucket with `restore_keys`.
- Only when every key is restored, already clean, or already deleted is the
  status `responded`. Failed or unresolved keys produce `partial` while the
  other keys and containment still complete. Both `OrchestrationResult` and `IncidentResponse` expose
  `to_dict()` for JSON logging or downstream consumers.

## Step Functions

[`infra/state_machine.asl.json`](infra/state_machine.asl.json) defines the
incident response workflow in Amazon States Language:

- `DetectObject` invokes the detection Lambda with the incoming EventBridge
  event and stores the response at `$.detection`.
- `CheckIncident` routes events with a non-null `$.detection.incident` to
  `ContainWriter`; clean, ignored, skipped, and below-threshold events end at
  `NoIncident`.
- `ContainWriter` invokes the containment Lambda with `$.detection.incident`
  and stores the result at `$.containment`. If the writer is not specifically
  identified, containment fails safely and rollback does not start.
- `RollbackObjects` invokes the rollback Lambda with `$.detection.incident`
  and `$.containment`, storing the summary at `$.rollback`.
- `CheckRollbackOutcome` ends at `ResponseComplete` only when
  `all_succeeded` is true and both `failed_count` and `unresolved_count` are
  explicitly zero; otherwise it fails at `PartialResponse` (`PartialRollback`).

`DetectObject` also retries `BurstStateConflict` up to three times, with
full jitter starting at one second. That error means the suspicious write
was not recorded, so retrying it does not count the write twice.

Each Lambda task retries transient service errors
(`Lambda.ServiceException`, `Lambda.AWSLambdaException`,
`Lambda.SdkClientException`, `Lambda.TooManyRequestsException`) up to three
times (six for the serialized containment writer) with exponential backoff
(`IntervalSeconds: 2`, `BackoffRate: 2.0`),
and catches `States.ALL` to save the error at `$.error` and transition to
`DetectionFailed`, `ContainmentFailed`, or `RollbackFailed`.

The task `Resource` fields use three placeholders for Terraform
`templatefile()` substitution:

- `detect_lambda_arn`
- `contain_lambda_arn`
- `rollback_lambda_arn`

[`tests/test_state_machine.py`](tests/test_state_machine.py) checks that the
file is valid JSON, every state links to a real next state, all states are
reachable and can terminate, every Lambda task has retry and catch rules,
and the choice states route incidents and partial rollbacks properly. The
definition has been executed on LocalStack 4.14.0 with stub Python 3.12
Lambdas across the incident, no-incident, partial-rollback, and
detection-failure paths.

## Terraform

The Terraform files under [`infra/`](infra/) define the core AWS resources as
plain AWS configuration, with no LocalStack endpoints hard-coded:

- [`infra/versions.tf`](infra/versions.tf) requires Terraform 1.5 or newer,
  pins `hashicorp/aws` to `~> 5.100` (v6 hangs on `tflocal apply` with
  LocalStack 4.14.0), and declares a plain AWS provider.
- [`infra/variables.tf`](infra/variables.tf) exposes `aws_region`,
  `name_prefix`, optional `bucket_name`, `force_destroy` (default
  `false`), and default resource `tags`.
- [`infra/main.tf`](infra/main.tf) creates:
  - A watched S3 bucket with versioning enabled, SSE-S3 (`AES256`) default
    encryption, public access blocked, and EventBridge notifications enabled.
  - An EventBridge rule matching `aws.s3` `Object Created` events for the
    watched bucket. Its target is the Step Functions state machine (see
    [`infra/step_functions.tf`](infra/step_functions.tf)).
  - A pay-per-request DynamoDB table (`<name_prefix>-burst-state`) with
    partition key `principal` (`S`) and TTL enabled on `expires_at`,
    matching `src/ransom_rewind/burst_store.py`.
  - A pay-per-request DynamoDB table (`<name_prefix>-verification-results`)
    with partition key `bucket` (`S`) and sort key `run_at` (`S`) for
    nightly restore verification results.
- [`infra/lambda.tf`](infra/lambda.tf) creates three Python 3.12 Lambda
  functions, one per step of the state machine:
  - `<name_prefix>-detect` runs `ransom_rewind.handler.lambda_handler` and gets
    the burst table name in `BURST_TABLE`.
  - `<name_prefix>-contain` runs `ransom_rewind.lambda_tasks.contain_handler`.
  - `<name_prefix>-rollback` runs `ransom_rewind.lambda_tasks.rollback_handler`.

  The deployment zip is built from `src/` by the `archive_file` data source
  during `plan` or `apply`, so a fresh checkout needs no separate build step
  and `terraform validate` works without any artifact. Each function gets its
  own CloudWatch log group with a fixed retention. The detection Lambda is
  invoked only by the state machine.
- [`infra/iam.tf`](infra/iam.tf) gives each Lambda its own role with only the
  permissions that step uses, scoped to the watched bucket, the burst table,
  and the function's own log group:
  - detection: `s3:GetObject` and `s3:GetObjectVersion` on the bucket's
    objects, `dynamodb:GetItem` and `dynamodb:PutItem` on the burst table, and
    log writes.
  - containment: `s3:GetBucketPolicy` and `s3:PutBucketPolicy` on the bucket,
    and log writes.
  - rollback: `s3:ListBucketVersions` on the bucket, `s3:GetObject`,
    `s3:GetObjectVersion`, and `s3:PutObject` on its objects, and log writes.
  - The state machine role can only call `lambda:InvokeFunction` on these
    three functions, and only Step Functions in the same account can assume it.

  No policy uses `*` as a resource or a wildcard action.
- [`infra/step_functions.tf`](infra/step_functions.tf) creates the
  `<name_prefix>-response` state machine from `state_machine.asl.json`, filling
  in the three Lambda ARN placeholders with `templatefile`.
- [`infra/outputs.tf`](infra/outputs.tf) exports the bucket, rule, and table
  names and ARNs, the Lambda function, role, and log group names, and the
  state machine name, ARN, and role ARN.

The containment and rollback entry points are in
[`src/ransom_rewind/lambda_tasks.py`](src/ransom_rewind/lambda_tasks.py). Both
take the incident payload written by `Incident.to_dict`. The rollback result
has a top-level `failed_count`, which `CheckRollbackOutcome` reads.

On LocalStack 4.14.0, `tflocal apply` created all 25 resources. Uploading a
file to the watched bucket reached the detection Lambda through S3,
EventBridge, and the rule target: its log group recorded the scored result for
that key. Ten random-byte uploads raised an incident in the detection log, and
the burst state was written to DynamoDB. The state machine ran the detection
step, and the containment and rollback functions added the Deny statement and
restored overwritten files when invoked with an incident. `tflocal destroy`
removed everything again.

EventBridge now starts the state machine directly instead of invoking the
detection Lambda, so each upload is detected once, inside the state machine.
[`infra/step_functions.tf`](infra/step_functions.tf) holds the target, which
uses the `<name_prefix>-eventbridge` role from
[`infra/iam.tf`](infra/iam.tf). That role can only call
`states:StartExecution` on the response state machine, and only EventBridge
in the same account can assume it. The old target and invoke permission for
the detection Lambda were removed. On LocalStack 4.14.0, after `tflocal
apply` created 48 resources, three uploads to the watched bucket started
three executions, all of which succeeded, and the detection Lambda was
invoked three times, once per upload.

The demo runs on LocalStack using `tflocal`, which adds a temporary provider
override at run time. Because the files stay plain AWS, the same configuration
deploys to a real AWS account with plain `terraform`:

```bash
# Format and validate without an AWS account
terraform fmt -check -recursive infra
terraform -chdir=infra init -backend=false
terraform -chdir=infra validate

# Apply and destroy on LocalStack (after sourcing env.sh)
cd infra
tflocal init
tflocal apply -var='localstack_demo=true'
tflocal destroy -var='localstack_demo=true'
```

[`infra/verification.tf`](infra/verification.tf) adds the nightly restore
check:

- A scratch bucket (`<name_prefix>-scratch-<account>-<region>`) with public
  access blocked and SSE-S3 encryption, which receives the restored copies.
- The `<name_prefix>-verify` Lambda, which runs
  `ransom_rewind.verification_store.verify_handler` with `SOURCE_BUCKET`,
  `SCRATCH_BUCKET`, `VERIFICATION_TABLE`, and `SAMPLE_SIZE` in its
  environment, and its own log group.
- A role for that function that can list and read the watched bucket, write,
  read, and delete objects in the scratch bucket, and put items in the
  verification results table. It cannot write to the watched bucket.
- An EventBridge rule `<name_prefix>-nightly-verification` with the schedule
  `var.verification_schedule` (default `cron(0 2 * * ? *)`, 02:00 UTC), its
  target, and the permission that lets only that rule invoke the function.

`verification_sample_size` (default 10) sets how many objects each run
samples. With these additions, `tflocal apply` on LocalStack 4.14.0 created
35 resources, and invoking the verification function recorded a run in the
results table.

CI runs `terraform fmt -check -recursive infra`, `terraform init -backend=false`,
and `terraform validate` on every push and pull request.
[`tests/test_infra.py`](tests/test_infra.py) also checks the provider pin,
absence of LocalStack settings, S3/EventBridge wiring, and DynamoDB key schemas
without requiring the Terraform binary.

## Simulator

[`scripts/simulate.py`](scripts/simulate.py) imitates a ransomware attack for
demos and tests. It lists the objects in a bucket and overwrites each one with
random bytes under the same key. On a versioned bucket the clean copies stay in
the version history, and the new versions have high entropy and content that no
longer matches the file extension, so the detector flags them.

The script only runs on test buckets: the bucket name must start with
`ransom-rewind-test`, the name used in
[docs/local-setup.md](docs/local-setup.md). Any other name is refused before the
script makes an S3 call, and the command exits with a non-zero status.

```bash
# Show what would be overwritten, without writing anything
python scripts/simulate.py --bucket ransom-rewind-test --dry-run

# Overwrite up to 20 objects under docs/
python scripts/simulate.py --bucket ransom-rewind-test --prefix docs/ --limit 20
```

By default each object keeps its size, or grows to 4096 bytes if it is smaller,
so the entropy stays reliably high. `--size` writes a fixed number of bytes
instead. `--endpoint-url` defaults to `AWS_ENDPOINT_URL`, and `--region`
defaults to `AWS_REGION` or `AWS_DEFAULT_REGION`.

## Restore verifier

[`src/ransom_rewind/verifier.py`](src/ransom_rewind/verifier.py) checks that
objects in the watched bucket can actually be restored without corruption.
`verify_restore` lists live keys in the source bucket, picks a random sample
(default 10 keys), restores each sampled object into a separate scratch bucket,
reads the restored copy back, and compares the SHA-256 hashes of the original
and restored bytes.

On a versioned bucket each key is read back using its `VersionId` before being
written to the scratch bucket, exercising the same versioned read path that
rollback relies on. Scratch copies are written under a run-scoped prefix
(`verify/<run_id>/<key>`) and deleted once checked unless `cleanup=False` is
passed. Refusing to run when the source and scratch buckets are the same
prevents test restores from touching the watched bucket.

Each run returns a `VerificationReport` with wall-clock duration, per-key
results (`verified`, `mismatch`, `missing`, or `error`), and the oldest and
newest verified object timestamps, ready for recording RTO and RPO metrics.

## Nightly verification and RTO/RPO records

[`src/ransom_rewind/verification_store.py`](src/ransom_rewind/verification_store.py)
records the result of each verification run in the
`<name_prefix>-verification-results` table and provides `verify_handler`, the
Lambda entry point that the nightly schedule invokes.

- **RTO** is the wall-clock duration of the verification run in seconds:
  listing the bucket, sampling, restoring each sampled object into the scratch
  bucket, reading it back, and comparing hashes.
- **RPO** is the age, at the start of the run, of the newest object version
  that was restored and verified, in seconds. It says how recent the data is
  that the run proved can be recovered. If no sampled object verified, the RPO
  is unknown and left out of the item.

Each item uses the table's keys: `bucket` is the checked bucket, and
`run_at` is the UTC start time in a fixed-width form followed by `#` and the
run id, so items sort by time. The item also stores the run id, scratch
bucket, start and finish times, object and sample counts, the counts per
outcome, whether the run passed, and the newest and oldest verified
timestamps. Writing the same report again overwrites the same item, so a retry
does not add a duplicate. `latest_verification` returns the newest run for a
bucket, which the status page will read.

`verify_handler` reads `SOURCE_BUCKET`, `SCRATCH_BUCKET`,
`VERIFICATION_TABLE`, and optionally `SAMPLE_SIZE` (default 10) from its
environment, runs the verification, stores the record, and returns it. A run
that finds a mismatch, a missing object, or an error is still recorded, with
`passed` set to false.

On LocalStack 4.14.0, after `tflocal apply` and uploading 15 text files, a
direct invocation of `ransom-rewind-verify` sampled 10 objects, verified all
10, and wrote one item with `rto_seconds` 0.146043 and `rpo_seconds`
7.409601. These are emulator timings. The EventBridge rule and its Lambda
target were created with the schedule `cron(0 2 * * ? *)`, but LocalStack
4.14.0 did not fire the rule when it was temporarily changed to
`rate(1 minute)` and watched for about three minutes, so the scheduled
trigger itself was not observed on the emulator.

## Status page

The status page in [`status/`](status/) is plain HTML and a small JavaScript
file. It shows the last verified restore: whether it passed, when it started,
the restore duration (RTO), the recovery point (RPO), the sample size, the
counts per outcome, and the run id. The page refreshes every 60 seconds.

A browser cannot read DynamoDB directly, so
[`src/ransom_rewind/status_server.py`](src/ransom_rewind/status_server.py)
serves the files and one JSON endpoint, `/api/latest`, which returns the
newest record for the bucket from the verification results table. It uses the
standard library HTTP server and the default boto3 client, so it reads
LocalStack when `AWS_ENDPOINT_URL` points at it. If the table cannot be read,
the endpoint returns 502 with a short error and the details go to the server
log.

```bash
python -m ransom_rewind.status_server \\
  --bucket <watched bucket> \\
  --table ransom-rewind-verification-results \\
  --port 8080
```

Then open `http://127.0.0.1:8080/`.

On LocalStack 4.14.0, after applying the Terraform, uploading three files and
invoking `ransom-rewind-verify`, the page showed a passed run with an RTO of
0.06 s, an RPO of 32.38 s, and a sample of 3 of 3 objects. These are emulator
timings. This check found that `latest_verification` used `bucket`, a
DynamoDB reserved word, directly in its key condition. moto accepted it, but
LocalStack rejected the query, so the condition now uses an expression
attribute name.

## Local demo

The demo runs on LocalStack 4.14.0 and needs no AWS account. The same Terraform configuration deploys to a
real AWS account with `terraform`. Production automatic writer attribution is
not yet implemented. Install the requirements from
[docs/local-setup.md](docs/local-setup.md), activate a virtual environment
with the development dependencies, and run:

```bash
make demo
```

[`scripts/demo.py`](scripts/demo.py) starts a new LocalStack container named
`ransom-rewind-demo`, applies the Terraform configuration, uploads ten text,
CSV and PDF files plus one control file, and runs the simulator on the ten
files. It follows the Step Functions executions that EventBridge starts,
checks the synthetic writer role Deny statement in the bucket policy, and compares the SHA-256 hash
of every restored file with the original. Finally it invokes the verification
Lambda and checks that the status page returns the recorded run.

Each stage prints its duration, followed by a summary. Detection, containment
and rollback durations come from the state machine's execution history; the
others are measured by the script. If a stage fails or times out, the command
exits with a non-zero status. All timings come from LocalStack.

The demo always uses LocalStack, regardless of any AWS credentials or
endpoints in the shell. Terraform runs in a temporary copy of the
configuration, so the state in `infra/` is left alone. Downloaded providers
are kept in `infra/.build/demo-providers/` for later runs.

Each run removes the previous demo container and its Lambda containers to
start clean. Other containers are not removed. If port 4566 is already in use,
choose another one. If Docker requires passwordless `sudo`, the script uses it.

```bash
make demo DEMO_ARGS="--port 4567"
```

The container keeps running when the demo finishes. The script prints the
command that starts the status page at `http://127.0.0.1:8080/`. Remove the
demo containers with:

```bash
make demo-clean
```

Options for the script include `--timeout`, the seconds to wait for each
asynchronous step (default 180).

## Demo captures

All screenshots and the animation below come from the same `make demo` run on
LocalStack 4.14.0. The terminal screenshots were taken in Xfce Terminal, and the
status page screenshot was taken in Chrome. Each image is embedded in an SVG
file. Timings are from the emulator. LocalStack stores the Deny statement but
does not enforce it.

![Animation of the demo on LocalStack](docs/images/demo-animation.svg)

*LocalStack: recorded terminal screens from the demo, followed by the bucket
policy. Waiting time during Terraform deployment is shortened.*

![Demo terminal output on LocalStack](docs/images/demo-run.svg)

*LocalStack: end of the demo, showing restored file checks, restore verification
and stage timings.*

![Containment bucket policy on LocalStack](docs/images/demo-policy.svg)

*LocalStack: bucket policy containing the Deny statement added by containment.*

![Restored files on LocalStack](docs/images/demo-restored.svg)

*LocalStack: restored objects, the versions of one file, and matching SHA-256
hashes of its original and restored content.*

![Restore status page on LocalStack](docs/images/demo-status.svg)

*LocalStack: status page in Chrome, showing the verification record read from
DynamoDB. RTO and RPO are emulator measurements.*

To save the output and resource listings from another run, install the AWS CLI,
`jq`, and a Chromium-based browser, then run:

```bash
make demo-capture
```

This runs a new demo and saves the text and images to `demo-capture/`. The
terminal-output images saved by this command are SVG renderings of the captured
text; only its status-page image is a browser screenshot. Options passed through
`CAPTURE_ARGS` include `--port 4567` and `--browser /path/to/browser`. To capture
a demo that has already finished and still has its LocalStack container running,
pass `--demo-log` with the output saved from that run.

## Status

| Part | Status |
| --- | --- |
| Scoring of single objects (entropy and file-type check) with tests | Done |
| CI: lint and tests on Python 3.11 and 3.12, plus Terraform format and validate | Done |
| Burst rule (suspicious writes per principal in a time window) with tests | Done |
| Parsing of EventBridge "Object Created" events with tests | Done |
| Lambda handler: ranged read and scoring of each new object, with tests | Done |
| Burst state in DynamoDB with conditional writes and TTL, with tests | Done |
| Incidents raised by the handler when the burst rule fires, with tests | Done |
| Detection write-up and strict type checks with mypy | Done |
| Containment (bucket policy Deny), with tests | Done |
| Rollback: finding and restoring a key from its clean version, with tests | Done |
| Rollback: batch restore across many keys with progress and retries, with tests | Done |
| Plain-Python orchestration (detect, contain, roll back), with end-to-end tests | Done |
| Step Functions state machine definition, with tests | Done |
| Terraform: watched S3 bucket, EventBridge rule, and DynamoDB tables | Done |
| Terraform: Lambda functions, least-privilege IAM roles, EventBridge target, and Step Functions state machine | Done |
| EventBridge starts the state machine directly, so each upload is detected once | Done |
| Ransomware simulator for test buckets | Done |
| Restore verifier (random sample to scratch bucket, SHA-256 check), with tests | Done |
| Nightly restore check with RTO and RPO in DynamoDB, scheduled in Terraform, with tests | Done |
| Status page reading the latest verification run, with tests | Done |
| Local demo (`make demo`) | Done |
| Screenshots and animation of the local demo | Done |

The day-by-day plan is in [docs/ROADMAP.md](docs/ROADMAP.md).

## Running the tests

You need Python 3.11 or newer. The tests do not need Docker, LocalStack or an
AWS account. Tests ignore AWS endpoint
variables set in the shell so that they do not write to a running LocalStack
instance.

```bash
git clone https://github.com/surya-edict/ransom-rewind.git
cd ransom-rewind
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
make test
make lint
```

`make lint` runs `ruff check`, `ruff format --check` and `mypy` in strict mode
on the package.

## Running against the local emulator

Deployment uses LocalStack 4.14.0 in Docker, together with Terraform, the AWS
CLI and `tflocal`. [docs/local-setup.md](docs/local-setup.md) explains how to
install and start them, which environment variables to set, and how the
emulator differs from real AWS. The Terraform files do not contain any
LocalStack settings, so the same configuration can be applied to a real AWS
account with plain `terraform`.

## Limits

### LocalStack

The demo runs on LocalStack 4.14.0. The same Terraform configuration deploys to
real AWS with `terraform`; leave `localstack_demo` at its default value of
`false` for AWS. LocalStack differs from AWS in these ways:

- **Deny policies are not enforced.** LocalStack stores a bucket policy Deny,
  but the named writer can still write objects. Tests check the policy document,
  not that a write fails.
- **S3 events do not identify individual writers.** The `requester` field is an
  account id rather than a user or role. Burst tests use hand-built events with
  different requesters.
- **Copying an old version onto the same key is rejected.** The emulator rejects
  this `copy-object` operation. Rollback reads the old version with `get-object`
  and writes it back with `put-object`.
- **Data does not persist across restarts.** Stopping or restarting LocalStack
  removes its buckets, tables and functions. Start with a fresh Terraform state
  after a restart.
- **Local Terraform needs extra settings.** Use `tflocal` with
  `S3_HOSTNAME=localhost`. The AWS Terraform provider is pinned to `~> 5.100`,
  which is the version tested with this LocalStack release. These local settings
  are separate from the Terraform files in `infra/`.
- **Object versions can share a timestamp.** `list-object-versions` can return
  versions with the same `LastModified` time. The current version is identified
  by `IsLatest`.
- **Timings and some AWS behaviour are not representative.** LocalStack does
  not reproduce real AWS latency, throttling, IAM enforcement or KMS behaviour.
  All screenshots and the RTO and RPO values shown above come from LocalStack.
  The first Lambda invocation can be slower while its runtime starts.

### Detection and response

- Detection is based on content. It can miss ransomware that leaves files
  looking normal, and it can flag unusual but legitimate files such as
  encrypted backups. That is why one suspicious object is only a hint and the
  burst rule makes the decision.
- Standard S3 EventBridge notifications on AWS do not identify the individual
  IAM writer. Without trusted writer attribution, containment fails and
  rollback does not start.
- Rollback depends on S3 versioning being on. Versions that were deleted, or
  objects that were already encrypted before versioning was enabled, cannot be
  restored.
- Blocking the writer stops more writes to that bucket. It does not remove the
  attacker's access to the rest of the account.

## License

[MIT](LICENSE)
