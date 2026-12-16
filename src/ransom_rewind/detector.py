"""Score a single S3 object for ransomware-style changes.

Two signals are combined:

* Shannon entropy of the first bytes of the object. Encrypted data looks like
  random noise, so it sits close to 8 bits per byte.
* A check that the content matches the file extension. A ``.pdf`` that does not
  start with ``%PDF-`` has been rewritten by something.

Many normal formats (zip, docx, png, jpg, pdf) are already compressed and have
high entropy on their own. For those, a valid header means the entropy is
expected, so it is not counted. The entropy signal only matters for plain text
and for content we cannot identify.

The score is a number from 0.0 to 1.0. One suspicious object is only a hint.
The burst rule in ``burst.py`` decides when a run of them is an attack.
``docs/detection.md`` describes the scoring with worked examples.
"""

from __future__ import annotations

import codecs
import math
from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath

# How many bytes of an object we look at. Reading more costs money and time
# and does not change the result much.
DEFAULT_SAMPLE_SIZE = 64 * 1024

# Magic bytes at the start of a file, mapped to a short kind name.
_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"\x1f\x8b", "gzip"),
)

# File extension (lowercase, no dot) mapped to the kind of content it should hold.
_EXTENSION_KINDS: dict[str, str] = {
    "pdf": "pdf",
    "docx": "zip",
    "xlsx": "zip",
    "pptx": "zip",
    "zip": "zip",
    "png": "png",
    "jpg": "jpg",
    "jpeg": "jpg",
    "gif": "gif",
    "gz": "gzip",
    "txt": "text",
    "csv": "text",
    "log": "text",
    "md": "text",
    "json": "text",
}

# Kinds that are compressed by design, so high entropy is normal for them.
_COMPRESSED_KINDS = frozenset({"pdf", "zip", "png", "jpg", "gif", "gzip"})


class SignatureResult(StrEnum):
    MATCH = "match"
    MISMATCH = "mismatch"
    UNKNOWN_EXTENSION = "unknown_extension"


@dataclass(frozen=True)
class DetectorConfig:
    """Tunable numbers. The defaults are a starting point, not a final answer."""

    sample_size: int = DEFAULT_SAMPLE_SIZE
    # Entropy below this adds nothing. At or above entropy_high it adds the full weight.
    entropy_low: float = 6.5
    entropy_high: float = 7.8
    entropy_weight: float = 0.4
    mismatch_weight: float = 0.6
    # Extra weight when the extension is unknown and the content is unrecognisable.
    unrecognised_weight: float = 0.2
    # An object with a score at or above this is marked suspicious.
    threshold: float = 0.6

    def __post_init__(self) -> None:
        if self.sample_size < 1:
            raise ValueError("sample_size must be at least 1")
        if not 0.0 <= self.entropy_low < self.entropy_high <= 8.0:
            raise ValueError("entropy_low and entropy_high must satisfy 0 <= low < high <= 8")
        for name in ("entropy_weight", "mismatch_weight", "unrecognised_weight"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must not be negative")
        if not 0.0 < self.threshold <= 1.0:
            raise ValueError("threshold must be above 0 and at most 1")


@dataclass(frozen=True)
class Score:
    """The result for one object. ``reasons`` lists every part that added to ``score``."""

    key: str
    entropy: float
    detected_kind: str | None
    signature: SignatureResult
    score: float
    suspicious: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)


def shannon_entropy(data: bytes) -> float:
    """Return the entropy of ``data`` in bits per byte, from 0.0 to 8.0."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def looks_like_text(data: bytes) -> bool:
    """True if ``data`` is valid UTF-8 with almost no control characters."""
    if not data:
        return True
    # final=False lets the sample end in the middle of a multi-byte character.
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        text = decoder.decode(data, final=False)
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    allowed = {"\n", "\r", "\t", "\f"}
    bad = sum(1 for ch in text if ord(ch) < 32 and ch not in allowed)
    return bad / len(text) < 0.01


def detect_kind(data: bytes) -> str | None:
    """Identify content by its magic bytes, falling back to a text check."""
    for magic, kind in _SIGNATURES:
        if data.startswith(magic):
            return kind
    if data and looks_like_text(data):
        return "text"
    return None


def expected_kind(key: str) -> str | None:
    """The kind of content a key's extension promises, or None if we do not know it."""
    suffix = PurePosixPath(key).suffix.lower().lstrip(".")
    return _EXTENSION_KINDS.get(suffix)


def check_signature(key: str, data: bytes) -> tuple[SignatureResult, str | None]:
    """Compare the content with the extension. Returns the result and the detected kind."""
    detected = detect_kind(data)
    expected = expected_kind(key)
    if expected is None:
        return SignatureResult.UNKNOWN_EXTENSION, detected
    if detected == expected:
        return SignatureResult.MATCH, detected
    # An empty file has no content to contradict its name.
    if not data:
        return SignatureResult.MATCH, detected
    return SignatureResult.MISMATCH, detected


def _ramp(value: float, low: float, high: float) -> float:
    """0.0 at or below ``low``, 1.0 at or above ``high``, linear in between."""
    if value <= low:
        return 0.0
    if value >= high:
        return 1.0
    return (value - low) / (high - low)


def score_object(key: str, data: bytes, config: DetectorConfig | None = None) -> Score:
    """Score one object. ``data`` is the start of the object, not necessarily all of it."""
    cfg = config or DetectorConfig()
    sample = data[: cfg.sample_size]

    entropy = shannon_entropy(sample)
    signature, detected = check_signature(key, sample)

    total = 0.0
    reasons: list[str] = []

    if signature is SignatureResult.MISMATCH:
        total += cfg.mismatch_weight
        found = detected or "unrecognised data"
        reasons.append(f"content is {found}, but the extension says {expected_kind(key)}")

    # High entropy is normal for a compressed file that has a valid header. That
    # holds for extensions the detector does not know too, such as .tgz or .odt.
    entropy_is_expected = (
        signature is not SignatureResult.MISMATCH and detected in _COMPRESSED_KINDS
    )
    if not entropy_is_expected:
        entropy_part = cfg.entropy_weight * _ramp(entropy, cfg.entropy_low, cfg.entropy_high)
        if entropy_part > 0:
            total += entropy_part
            reasons.append(f"entropy is {entropy:.2f} bits per byte")
            if signature is SignatureResult.UNKNOWN_EXTENSION and detected is None:
                total += cfg.unrecognised_weight
                reasons.append("unknown extension and no recognisable content")

    total = min(total, 1.0)
    return Score(
        key=key,
        entropy=entropy,
        detected_kind=detected,
        signature=signature,
        score=round(total, 4),
        suspicious=total >= cfg.threshold,
        reasons=tuple(reasons),
    )
