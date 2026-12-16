import base64
import gzip
import io
import math
import random
import zipfile

import pytest

from ransom_rewind.detector import (
    DetectorConfig,
    SignatureResult,
    check_signature,
    detect_kind,
    expected_kind,
    looks_like_text,
    score_object,
    shannon_entropy,
)

PNG_HEADER = b"\x89PNG\r\n\x1a\n"
JPG_HEADER = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"


def random_bytes(size: int, seed: int = 1) -> bytes:
    return random.Random(seed).randbytes(size)


def make_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", "<w:document>" + "hello world " * 2000 + "</w:document>")
    return buf.getvalue()


def make_pdf() -> bytes:
    # Header plus a compressed-looking body, like a real PDF with embedded streams.
    return b"%PDF-1.7\n" + random_bytes(20_000, seed=7) + b"\n%%EOF\n"


# --- entropy ---


def test_entropy_of_empty_data_is_zero():
    assert shannon_entropy(b"") == 0.0


def test_entropy_of_one_repeated_byte_is_zero():
    assert shannon_entropy(b"a" * 1000) == 0.0


def test_entropy_of_two_equally_common_bytes_is_one_bit():
    assert shannon_entropy(b"ab" * 500) == pytest.approx(1.0)


def test_entropy_of_all_byte_values_is_eight_bits():
    assert shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)


def test_entropy_of_random_bytes_is_close_to_eight():
    assert shannon_entropy(random_bytes(65536)) > 7.99


def test_entropy_of_english_text_is_low():
    text = b"The quarterly report is attached. Please review the figures by Friday. " * 50
    assert shannon_entropy(text) < 5.0


# --- content detection ---


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"%PDF-1.4\n...", "pdf"),
        (make_zip(), "zip"),
        (PNG_HEADER + b"\x00\x00\x00\rIHDR", "png"),
        (JPG_HEADER, "jpg"),
        (b"GIF89a\x01\x00\x01\x00", "gif"),
        (b"\x1f\x8b\x08\x00", "gzip"),
        (b"name,amount\nalice,10\nbob,20\n", "text"),
    ],
)
def test_detect_kind_known_types(data, kind):
    assert detect_kind(data) == kind


def test_detect_kind_returns_none_for_random_bytes():
    assert detect_kind(random_bytes(4096)) is None


def test_detect_kind_returns_none_for_empty_data():
    assert detect_kind(b"") is None


def test_text_check_accepts_utf8_cut_in_the_middle_of_a_character():
    data = "naïve café ".encode() * 10
    assert looks_like_text(data[:-1])


def test_text_check_rejects_binary():
    assert not looks_like_text(b"\x00\x01\x02\x03" * 100)


@pytest.mark.parametrize(
    ("key", "kind"),
    [
        ("report.pdf", "pdf"),
        ("budget.XLSX", "zip"),
        ("notes/readme.txt", "text"),
        ("photo.JPEG", "jpg"),
        ("a/b/data.csv", "text"),
        ("archive.tar.gz", "gzip"),
        ("file.locked", None),
        ("no-extension", None),
    ],
)
def test_expected_kind(key, kind):
    assert expected_kind(key) == kind


# --- extension check ---


def test_signature_matches_for_a_real_docx():
    result, kind = check_signature("contract.docx", make_zip())
    assert result is SignatureResult.MATCH
    assert kind == "zip"


def test_signature_mismatch_when_pdf_is_overwritten():
    result, kind = check_signature("invoice.pdf", random_bytes(2048))
    assert result is SignatureResult.MISMATCH
    assert kind is None


def test_signature_mismatch_when_a_png_holds_a_pdf():
    result, _ = check_signature("logo.png", make_pdf())
    assert result is SignatureResult.MISMATCH


def test_signature_for_unknown_extension():
    result, _ = check_signature("invoice.pdf.locked", random_bytes(2048))
    assert result is SignatureResult.UNKNOWN_EXTENSION


def test_empty_file_is_not_a_mismatch():
    result, _ = check_signature("empty.txt", b"")
    assert result is SignatureResult.MATCH


# --- scoring: normal files must stay quiet ---


@pytest.mark.parametrize(
    ("key", "data"),
    [
        ("report.pdf", make_pdf()),
        ("contract.docx", make_zip()),
        ("sheet.xlsx", make_zip()),
        ("logo.png", PNG_HEADER + random_bytes(30_000, seed=3)),
        ("photo.jpg", JPG_HEADER + random_bytes(30_000, seed=4)),
        ("notes.txt", b"Meeting notes. Action items are listed below.\n" * 200),
        ("sales.csv", b"id,region,total\n" + b"1,north,100\n2,south,250\n" * 300),
        ("empty.txt", b""),
    ],
)
def test_normal_files_are_not_suspicious(key, data):
    result = score_object(key, data)
    assert not result.suspicious
    assert result.score < 0.6


# --- scoring: ransomware-style writes must be caught ---


@pytest.mark.parametrize(
    "key",
    ["report.pdf", "contract.docx", "logo.png", "photo.jpg", "notes.txt", "sales.csv"],
)
def test_encrypted_in_place_is_suspicious(key):
    result = score_object(key, random_bytes(50_000, seed=11))
    assert result.suspicious
    assert result.score == 1.0
    assert result.signature is SignatureResult.MISMATCH
    assert len(result.reasons) == 2


def test_renamed_with_new_extension_is_suspicious():
    result = score_object("report.pdf.locked", random_bytes(50_000, seed=12))
    assert result.suspicious
    assert result.signature is SignatureResult.UNKNOWN_EXTENSION
    assert "unknown extension" in result.reasons[-1]


def test_unknown_extension_with_normal_content_is_not_suspicious():
    result = score_object("settings.conf", b"mode=fast\nretries=3\n" * 100)
    assert not result.suspicious
    assert result.score == 0.0


def test_mismatch_alone_reaches_the_threshold():
    # Plain text saved under a .pdf name: wrong type, but entropy is low.
    result = score_object("invoice.pdf", b"this is not a pdf\n" * 100)
    assert result.signature is SignatureResult.MISMATCH
    assert result.score == pytest.approx(0.6)
    assert result.suspicious


def test_compressed_file_with_an_unknown_extension_is_not_counted():
    # A .tgz is gzip under a name the detector does not know. The valid header
    # explains the high entropy, as it does for a .gz.
    data = gzip.compress(random_bytes(30_000, seed=8))
    result = score_object("backup.tgz", data)
    assert result.signature is SignatureResult.UNKNOWN_EXTENSION
    assert result.detected_kind == "gzip"
    assert result.entropy > 7.8
    assert result.score == 0.0
    assert result.reasons == ()


def test_compressed_content_under_the_wrong_extension_still_counts_entropy():
    data = gzip.compress(random_bytes(30_000, seed=9))
    result = score_object("notes.txt", data)
    assert result.signature is SignatureResult.MISMATCH
    assert result.score == 1.0


def test_entropy_between_the_limits_adds_part_of_the_weight():
    # 140 byte values, each equally common: entropy is log2(140), about 7.13.
    data = bytes(range(140)) * 100
    result = score_object("data.bin", data)
    entropy_part = 0.4 * (math.log2(140) - 6.5) / (7.8 - 6.5)
    assert result.entropy == pytest.approx(math.log2(140))
    assert result.score == pytest.approx(entropy_part + 0.2, abs=1e-4)
    assert not result.suspicious


def test_high_entropy_text_without_a_mismatch_is_not_enough_on_its_own():
    # Base64 is valid text with entropy near 6, below the entropy ramp.
    data = base64.b64encode(random_bytes(30_000, seed=5)) + b"\n"
    result = score_object("blob.txt", data)
    assert result.signature is SignatureResult.MATCH
    assert not result.suspicious


# --- config ---


def test_only_the_sample_is_scored():
    data = b"hello world\n" * 100 + random_bytes(100_000)
    small = DetectorConfig(sample_size=1200)
    assert score_object("notes.txt", data, small).entropy < 5.0


def test_threshold_can_be_raised():
    strict = DetectorConfig(threshold=0.9)
    result = score_object("invoice.pdf", b"this is not a pdf\n" * 100, strict)
    assert not result.suspicious
    assert result.score == pytest.approx(0.6)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"sample_size": 0},
        {"entropy_low": 7.8, "entropy_high": 7.8},
        {"entropy_low": 7.9, "entropy_high": 7.8},
        {"entropy_low": -0.1},
        {"entropy_high": 8.5},
        {"entropy_weight": -0.1},
        {"mismatch_weight": -0.1},
        {"unrecognised_weight": -0.1},
        {"threshold": 0.0},
        {"threshold": 1.1},
    ],
)
def test_bad_config_is_rejected(kwargs):
    with pytest.raises(ValueError, match="must"):
        DetectorConfig(**kwargs)


def test_score_never_exceeds_one():
    heavy = DetectorConfig(mismatch_weight=0.9, entropy_weight=0.9)
    assert score_object("a.pdf", random_bytes(5000), heavy).score == 1.0
