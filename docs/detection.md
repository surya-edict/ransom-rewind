# Detection

This page describes how Ransom-Rewind decides that a write to S3 looks like
ransomware. There are two stages. The detector in
[`detector.py`](../src/ransom_rewind/detector.py) gives each new object a score
from 0.0 to 1.0. The burst rule in [`burst.py`](../src/ransom_rewind/burst.py)
then counts suspicious objects per writer and decides when they add up to an
attack. All numbers below are the defaults in `DetectorConfig` and
`BurstConfig`.

## Scoring one object

The handler reads the first 64 KiB of the new object with a ranged GET. Only
those bytes are scored, so a large upload costs no more to check than a small
one.

### Entropy

Shannon entropy measures how evenly the byte values are spread, from 0 bits per
byte (one value repeated) to 8 (every value equally common). Plain text sits
around 4 to 5. Encrypted data is close to 8.

The entropy part of the score is a ramp:

| Entropy | Added to the score |
| --- | --- |
| below 6.5 | 0.0 |
| 6.5 to 7.8 | `0.4 * (entropy - 6.5) / (7.8 - 6.5)` |
| 7.8 or more | 0.4 |

### Content against extension

The detector recognises PDF, zip, PNG, JPEG, GIF and gzip by their first bytes,
and plain text by a UTF-8 check. It maps the extensions `.pdf`, `.docx`,
`.xlsx`, `.pptx`, `.zip`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.gz`, `.txt`,
`.csv`, `.log`, `.md` and `.json` to the content they should hold. Extensions
are compared without regard to case. The result is one of:

- **match**: the content is what the extension promises. An empty object always
  matches.
- **mismatch**: the extension is known and the content is something else, for
  example a `.pdf` that does not start with `%PDF-`. This adds 0.6.
- **unknown extension**: the detector does not know the extension, for example
  `.locked` or `.bin`. Nothing is added for the extension itself.

### Putting the parts together

1. A mismatch adds 0.6.
2. The entropy part is added, except when the content has a valid header for a
   compressed format (PDF, zip, PNG, JPEG, GIF or gzip) and there is no
   mismatch. Those formats are close to 8 bits per byte when intact, so their
   entropy says nothing. This applies to unknown extensions as well, so a
   `.tgz` or `.odt` file is not penalised.
3. If the extension is unknown, the content is not recognised as any type, and
   the entropy part is above zero, another 0.2 is added. This covers files that
   ransomware renames, such as `report.pdf.locked`.
4. The total is capped at 1.0. A score of 0.6 or more marks the object as
   suspicious.

Each part that adds to the score also adds a line to `reasons` in the result,
so the log says why an object was flagged.

### Worked example

The encrypted content here is 40,000 random bytes.

| Object | Content | Entropy | Check | Parts | Score | Suspicious |
| --- | --- | --- | --- | --- | --- | --- |
| `notes.txt` | meeting notes | 3.94 | match (text) | none | 0.0 | no |
| `report.pdf` | encrypted | 8.00 | mismatch | 0.6 + 0.4 | 1.0 | yes |
| `report.pdf.locked` | encrypted | 8.00 | unknown extension | 0.4 + 0.2 | 0.6 | yes |
| `invoice.pdf` | plain text | 3.39 | mismatch (text) | 0.6 | 0.6 | yes |
| `data.bin` | 140 byte values, equally common | 7.13 | unknown extension | 0.19 + 0.2 | 0.39 | no |
| `backup.tgz` | a real gzip archive | 7.99 | unknown extension (gzip) | none | 0.0 | no |

For `data.bin` the entropy part is `0.4 * (7.13 - 6.5) / 1.3`, about 0.19. With
the 0.2 for unrecognised content the total is about 0.39, below the threshold.
The `backup.tgz` archive has high entropy, but its gzip header explains it.

## The burst rule

One suspicious object is only a hint. Encrypted backups and odd file types are
uploaded every day. Ransomware differs because it rewrites many objects in a
short time.

The handler passes every suspicious write to the burst rule as
`bucket/key`, counted under the `requester` of the S3 event. The rule fires when
one principal has written 10 distinct objects inside a sliding window of 60
seconds.

- Rewriting the same key counts once.
- A write counts while it is younger than the window. A write exactly 60
  seconds older than the newest event for that principal has expired.
- A late event is counted if it falls inside the window of the newest event
  seen for that principal, and ignored otherwise.
- When the rule fires, the handler returns an incident with the principal and
  the affected objects, and the count for that principal starts again from zero.

In Lambda the counts live in DynamoDB (see
[`burst_store.py`](../src/ransom_rewind/burst_store.py)), so they survive
between calls and stay correct when several calls run at once.

### Example

A principal writes encrypted files to `k0` to `k8` at 10:00:00, 10:00:05, and
so on up to 10:00:40. That is nine distinct keys, so nothing fires.

- The tenth key arrives at 10:01:00. `k0` is now exactly 60 seconds old and has
  expired, so the count is still nine.
- An eleventh key arrives at 10:01:01. The count reaches ten (`k1` to `k10`)
  and the rule fires. The incident starts at 10:00:05, the time of `k1`.

## What detection misses

- Ciphertext written as text, such as base64 or hex, stays valid UTF-8 with an
  entropy of about 6 or lower. In a `.txt` file it matches its extension and
  scores 0.0.
- Ransomware that encrypts only part of each file and leaves the header intact
  is hard to see. A PDF, zip or image with a valid header has its entropy
  ignored, so it scores 0.0, and any change after the first 64 KiB is never
  read.
- A writer that stays below 10 objects a minute never fires the rule. The
  threshold and window can be changed with `BURST_THRESHOLD` and
  `BURST_WINDOW_SECONDS`.
- Writes are grouped by the principal in the event. On LocalStack every event
  carries the account id as the requester, so all writers count as one there.
