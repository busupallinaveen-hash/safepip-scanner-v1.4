"""
Tests for safe_pip.typosquat — Levenshtein similarity engine and threat DB.
No network required.
"""

import pytest
from safe_pip.typosquat import (
    check,
    _levenshtein,
    _similarity,
    _normalise,
    KNOWN_PACKAGES,
    KNOWN_THREATS,
    TYPOSQUAT_THRESHOLD,
)


# ---------------------------------------------------------------------------
# _levenshtein
# ---------------------------------------------------------------------------

class TestLevenshtein:
    def test_identical_strings(self):
        assert _levenshtein("requests", "requests") == 0

    def test_empty_a(self):
        assert _levenshtein("", "abc") == 3

    def test_empty_b(self):
        assert _levenshtein("abc", "") == 3

    def test_both_empty(self):
        assert _levenshtein("", "") == 0

    def test_single_substitution(self):
        assert _levenshtein("cat", "bat") == 1

    def test_single_insertion(self):
        assert _levenshtein("numpy", "numpyy") == 1

    def test_single_deletion(self):
        assert _levenshtein("requests", "requets") == 1

    def test_known_typosquat_pair(self):
        # colourama vs colorama — 1 substitution (u→a)
        assert _levenshtein("colourama", "colorama") == 1

    def test_completely_different(self):
        dist = _levenshtein("abc", "xyz")
        assert dist == 3

    def test_longer_a_shorter_b(self):
        # Ensure a/b swap works
        assert _levenshtein("numpyy", "numpy") == _levenshtein("numpy", "numpyy")

    def test_django_diango(self):
        assert _levenshtein("django", "diango") == 1


# ---------------------------------------------------------------------------
# _similarity
# ---------------------------------------------------------------------------

class TestSimilarity:
    def test_identical(self):
        assert _similarity("requests", "requests") == 100

    def test_both_empty(self):
        assert _similarity("", "") == 100

    def test_one_char_off(self):
        sim = _similarity("numpy", "numpyy")
        assert sim == 83  # 1 - 1/6

    def test_colorama_colourama(self):
        sim = _similarity("colorama", "colourama")
        # 1 char diff over 9 chars → ~89%
        assert sim >= 88

    def test_completely_different(self):
        sim = _similarity("flask", "zzzzz")
        assert sim < 50

    def test_symmetry(self):
        assert _similarity("abc", "abcd") == _similarity("abcd", "abc")


# ---------------------------------------------------------------------------
# _normalise
# ---------------------------------------------------------------------------

class TestNormalise:
    def test_lowercase(self):
        assert _normalise("Flask") == "flask"

    def test_hyphen_unchanged(self):
        assert _normalise("safe-pip") == "safe-pip"

    def test_underscore_to_hyphen(self):
        assert _normalise("my_package") == "my-package"

    def test_dot_to_hyphen(self):
        assert _normalise("my.package") == "my-package"

    def test_consecutive_separators(self):
        assert _normalise("a--b__c") == "a-b-c"

    def test_leading_trailing_stripped(self):
        assert _normalise("-flask-") == "flask"

    def test_mixed_case_separators(self):
        assert _normalise("My_Package.Name") == "my-package-name"


# ---------------------------------------------------------------------------
# check() — known threat database
# ---------------------------------------------------------------------------

class TestCheckKnownThreats:
    def test_colourama_is_known_threat(self):
        r = check("colourama")
        assert r["known_threat"] is True
        assert r["threat_info"]["type"] == "typosquat"
        assert r["threat_info"]["target"] == "colorama"
        assert r["threat_info"]["severity"] == "HIGH"
        assert r["likely_typosquat"] is True
        assert r["similar_legit_package"] == "colorama"

    def test_setup_tools_is_known_threat(self):
        r = check("setup-tools")
        assert r["known_threat"] is True
        assert r["threat_info"]["target"] == "setuptools"

    def test_requets_is_known_threat(self):
        r = check("requets")
        assert r["known_threat"] is True
        assert r["threat_info"]["target"] == "requests"

    def test_diango_is_known_threat(self):
        r = check("diango")
        assert r["known_threat"] is True

    def test_known_threat_top_matches_empty(self):
        # Known threats skip similarity scoring
        r = check("colourama")
        assert r["top_matches"] == []
        assert r["highest_similarity"] == 100

    def test_all_known_threats_detected(self):
        """Every entry in KNOWN_THREATS must be flagged."""
        for name in KNOWN_THREATS:
            r = check(name)
            assert r["known_threat"] is True, f"{name} should be a known threat"


# ---------------------------------------------------------------------------
# check() — legitimate packages (exact match)
# ---------------------------------------------------------------------------

class TestCheckLegitimate:
    def test_requests_is_clean(self):
        r = check("requests")
        assert r["known_threat"] is False
        assert r["likely_typosquat"] is False
        assert r["similar_legit_package"] is None

    def test_numpy_is_clean(self):
        r = check("numpy")
        assert r["known_threat"] is False
        assert r["likely_typosquat"] is False

    def test_django_is_clean(self):
        r = check("django")
        assert r["known_threat"] is False
        assert r["likely_typosquat"] is False

    def test_flask_is_clean(self):
        r = check("flask")
        assert r["known_threat"] is False
        assert r["likely_typosquat"] is False

    def test_exact_match_similarity_100(self):
        r = check("requests")
        assert r["highest_similarity"] == 100

    def test_all_known_packages_clean(self):
        """No package in KNOWN_PACKAGES should be flagged as a typosquat."""
        for pkg in KNOWN_PACKAGES:
            r = check(pkg)
            assert r["known_threat"] is False, f"{pkg} wrongly flagged as threat"
            assert r["likely_typosquat"] is False, f"{pkg} wrongly flagged as typosquat"


# ---------------------------------------------------------------------------
# check() — typosquat detection (not in threat DB)
# ---------------------------------------------------------------------------

class TestCheckTyposquatDetection:
    def test_numpyy_flagged(self):
        r = check("numpyy")
        assert r["likely_typosquat"] is True
        assert r["similar_legit_package"] == "numpy"
        assert r["highest_similarity"] >= 75

    def test_top_matches_sorted_desc(self):
        r = check("numpyy")
        sims = [m["similarity"] for m in r["top_matches"]]
        assert sims == sorted(sims, reverse=True)

    def test_top_matches_max_5(self):
        r = check("requests")
        assert len(r["top_matches"]) <= 5

    def test_short_name_not_flagged(self):
        # 3-char names should not trigger typosquat (length guard)
        r = check("np")
        assert r["likely_typosquat"] is False

    def test_completely_different_name_not_flagged(self):
        r = check("zzz-unique-package-xyz-999")
        assert r["likely_typosquat"] is False
        assert r["known_threat"] is False

    def test_result_keys_present(self):
        r = check("requests")
        for key in ["known_threat", "threat_info", "top_matches",
                    "highest_similarity", "likely_typosquat", "similar_legit_package"]:
            assert key in r, f"Missing key: {key}"

    def test_case_insensitive(self):
        r1 = check("Flask")
        r2 = check("flask")
        assert r1["likely_typosquat"] == r2["likely_typosquat"]

    def test_separator_normalisation(self):
        # setup_tools and setup-tools should both be caught
        r = check("setup_tools")
        assert r["known_threat"] is True or r["likely_typosquat"] is True


# ---------------------------------------------------------------------------
# KNOWN_PACKAGES / KNOWN_THREATS sanity checks
# ---------------------------------------------------------------------------

class TestDatabaseIntegrity:
    def test_known_packages_nonempty(self):
        assert len(KNOWN_PACKAGES) >= 50

    def test_known_packages_all_strings(self):
        for p in KNOWN_PACKAGES:
            assert isinstance(p, str) and len(p) > 0

    def test_known_threats_nonempty(self):
        assert len(KNOWN_THREATS) >= 10

    def test_known_threats_have_required_keys(self):
        for name, info in KNOWN_THREATS.items():
            assert "type" in info, f"{name} missing 'type'"
            assert "severity" in info, f"{name} missing 'severity'"
            assert info["severity"] in ("HIGH", "MEDIUM", "LOW")

    def test_threshold_is_reasonable(self):
        assert 60 <= TYPOSQUAT_THRESHOLD <= 95
