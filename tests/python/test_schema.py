import pytest

from ai_engine.schema import ATTACK_MAP, label_to_index, normalize_label


# Every label string published in the CICIDS2018 CSV distribution.
CICIDS2018_LABELS = [
    ("Benign", 0),
    ("DoS attacks-GoldenEye", 1),
    ("DoS attacks-Hulk", 1),
    ("DoS attacks-Slowloris", 1),
    ("DoS attacks-SlowHTTPTest", 1),
    ("DDoS attacks-LOIC-HTTP", 2),
    ("DDOS attack-HOIC", 2),
    ("DDOS attack-LOIC-UDP", 2),
    ("PortScan", 3),
    ("FTP-BruteForce", 4),
    ("SSH-Bruteforce", 4),
    ("Brute Force -Web", 5),
    ("Brute Force -XSS", 5),
    ("SQL Injection", 5),
    ("Bot", 6),
    ("Infilteration", 7),  # Official dataset typo for "Infiltration"
]


@pytest.mark.parametrize("raw_label,expected_index", CICIDS2018_LABELS)
def test_published_cicids2018_labels_map(raw_label, expected_index):
    assert label_to_index(raw_label) == expected_index


def test_normalization_handles_case_whitespace_and_dashes():
    assert normalize_label("  DoS  Attacks–HULK ") == "dos attacks-hulk"


def test_unknown_label_is_still_rejected_not_silently_mapped():
    with pytest.raises(ValueError, match="Unknown CICIDS2018 label"):
        label_to_index("a brand new attack family")


def test_map_has_eight_classes():
    assert set(ATTACK_MAP.values()) <= set(range(8))
