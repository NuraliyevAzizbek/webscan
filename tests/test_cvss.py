import pytest

from webscan.core.cvss import score_vector


@pytest.mark.parametrize(
    ("metrics", "score", "severity"),
    [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "9.8", "CRITICAL"),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "10.0", "CRITICAL"),
        ("A:N/I:N/C:N/S:C/UI:R/PR:H/AC:H/AV:P", "0.0", "NONE"),
        ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", "5.4", "MEDIUM"),
    ],
)
def test_cvss_base_vectors(metrics, score, severity):
    canonical, result, level = score_vector("CVSS:3.1/" + metrics)
    assert (result, level) == (score, severity)
    assert canonical.startswith("CVSS:3.1/AV:")
    assert score_vector(canonical) == (canonical, score, severity)


@pytest.mark.parametrize("suffix", ["", "/AV:N", "/E:P", "/A:X"])
def test_missing_duplicate_or_nonbase_metrics(suffix):
    metrics = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"
    if suffix and suffix != "/A:X":
        metrics += "/A:H"
    with pytest.raises(ValueError):
        score_vector(f"CVSS:3.1/{metrics}{suffix}")
