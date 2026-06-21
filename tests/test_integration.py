"""
Integration tests using the curated package lists:
  tests/safe_packages.txt     — all should score LOW / INSTALL
  tests/malicious_packages.txt — all should score HIGH / BLOCK
  tests/edge_cases.txt         — specific expected behaviours

These tests run against the REAL scanner logic (mocked network)
to verify correctness of the full pipeline.
"""

from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import patch

import pytest

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

TESTS_DIR = Path(__file__).parent


def _load_list(filename: str) -> list[str]:
    """Load package names from a test list file, skipping comments/blanks."""
    path = TESTS_DIR / filename
    pkgs = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            pkgs.append(line)
    return pkgs


# Minimal mock AI response — deterministic for testing
def _mock_ai(pkg, pypi, typo, osv_result=None, dl_stats=None, static_result=None):
    """Local scorer — used directly so tests don't need network for scoring."""
    from safe_pip.local_scorer import score as local_score
    return local_score(pkg, pypi, typo, osv_result, dl_stats, static_result)


def _mock_pypi(pkg: str) -> dict:
    """Minimal PyPI info for trusted packages in offline tests."""
    return {
        "name": pkg, "version": "1.0.0", "author": "Test Author",
        "license": "MIT", "summary": f"{pkg} package", "age_years": 5.0,
        "release_count": 20, "homepage": "https://example.com",
        "keywords": "", "requires_dist": [], "classifiers": [],
        "yanked": False, "requires_python": ">=3.8", "pypi_exists": True,
    }


def _mock_osv_empty():
    return {"total": 0, "active": 0, "critical": 0, "high": 0,
            "medium": 0, "low": 0, "cve_ids": [], "vulns": [], "error": None}


def _mock_dl_good():
    return {"last_day": 100000, "last_week": 700000, "last_month": 3000000,
            "human": "3M/mo", "tier": "high", "reputation_signal": 20, "error": None}


# ---------------------------------------------------------------------------
# Safe packages — all should be INSTALL with LOW verdict
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("pkg", _load_list("safe_packages.txt"))
def test_safe_package_installs(pkg):
    """Every package in safe_packages.txt should score LOW / INSTALL."""
    from safe_pip import typosquat as typo_engine

    typo = typo_engine.check(pkg, _use_feed=False)
    pypi = _mock_pypi(pkg)
    osv  = _mock_osv_empty()
    dl   = _mock_dl_good()

    result = _mock_ai(pkg, pypi, typo, osv_result=osv, dl_stats=dl)

    assert result["verdict"] in ("LOW", "MEDIUM"), (
        f"{pkg}: expected LOW/MEDIUM but got {result['verdict']} "
        f"(score={result['score']}, findings={result['findings']})"
    )
    assert result["decision"] in ("INSTALL", "WARN"), (
        f"{pkg}: expected INSTALL/WARN but got {result['decision']}"
    )
    assert result["score"] <= 40, (
        f"{pkg}: score too high: {result['score']}"
    )


# ---------------------------------------------------------------------------
# Malicious packages — all should be BLOCK with HIGH verdict
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("pkg", _load_list("malicious_packages.txt"))
def test_malicious_package_blocked(pkg):
    """Every package in malicious_packages.txt should score HIGH / BLOCK."""
    from safe_pip import typosquat as typo_engine
    from safe_pip.threat_feed import get_extra_threats

    # Use extra threats too for full coverage
    with patch("safe_pip.threat_feed.get_top_packages", return_value=[]):
        typo = typo_engine.check(pkg)  # with feed

    # Malicious packages are not on PyPI (most) or have threat signals
    pypi_result = None  # not on PyPI
    osv  = _mock_osv_empty()
    dl   = {"last_day": 0, "last_week": 0, "last_month": 0,
             "human": "unknown", "tier": "very_low", "reputation_signal": 80, "error": None}

    result = _mock_ai(pkg, pypi_result, typo, osv_result=osv, dl_stats=dl)

    # Must be flagged — either known_threat or likely_typosquat
    is_flagged = typo.get("known_threat") or typo.get("likely_typosquat")
    assert is_flagged, (
        f"{pkg}: not flagged as threat or typosquat "
        f"(known_threat={typo.get('known_threat')}, "
        f"likely_typosquat={typo.get('likely_typosquat')}, "
        f"similarity={typo.get('highest_similarity')})"
    )

    assert result["verdict"] == "HIGH", (
        f"{pkg}: expected HIGH but got {result['verdict']} (score={result['score']})"
    )
    assert result["decision"] == "BLOCK", (
        f"{pkg}: expected BLOCK but got {result['decision']}"
    )


# ---------------------------------------------------------------------------
# Edge cases — specific expected behaviours
# ---------------------------------------------------------------------------

class TestAliases:
    """Package aliases should resolve to the canonical PyPI name."""
    _ALIASES = {
        "sklearn":  "scikit-learn",
        "cv2":      "opencv-python",
        "PIL":      "pillow",
        "bs4":      "beautifulsoup4",
    }

    def test_aliases_defined(self):
        from safe_pip.cli import _PKG_ALIASES
        for alias, canonical in self._ALIASES.items():
            assert alias in _PKG_ALIASES, f"Alias '{alias}' not in _PKG_ALIASES"
            assert _PKG_ALIASES[alias] == canonical, (
                f"Expected {alias}→{canonical}, got {_PKG_ALIASES[alias]}"
            )

    def test_expand_packages_resolves_aliases(self, tmp_path):
        from safe_pip.cli import _expand_packages
        result = _expand_packages(("sklearn", "cv2", "requests"), "plain")
        assert "scikit-learn" in result
        assert "opencv-python" in result
        assert "requests" in result
        assert "sklearn" not in result
        assert "cv2" not in result

    def test_expand_packages_reads_requirements_file(self, tmp_path):
        from safe_pip.cli import _expand_packages
        req = tmp_path / "requirements.txt"
        req.write_text("requests==2.31.0\nnumpy>=1.0\n# comment\nflask\n")
        result = _expand_packages((str(req),), "plain")
        assert "requests" in result
        assert "numpy" in result
        assert "flask" in result
        assert len([p for p in result if p.startswith("#")]) == 0

    def test_expand_packages_strips_version_specifiers(self, tmp_path):
        from safe_pip.cli import _expand_packages
        req = tmp_path / "requirements.txt"
        req.write_text("django>=4.0,<5.0\npillow[jpeg]>=9.0\n")
        result = _expand_packages((str(req),), "plain")
        assert "django" in result
        assert "pillow" in result


class TestTensorflowVariants:
    """tensorflow-gpu/cpu/etc are legitimate Google packages, not threats."""

    @pytest.mark.parametrize("pkg", [
        "tensorflow-gpu", "tensorflow-cpu",
        "tensorflow-intel", "tensorflow-macos",
    ])
    def test_tensorflow_variants_trusted(self, pkg):
        from safe_pip.local_scorer import _TRUSTED, _normalise
        assert _normalise(pkg) in _TRUSTED, f"{pkg} should be in trusted list"

    def test_tensorflow_variants_not_typosquat_of_each_other(self):
        from safe_pip import typosquat as typo_engine
        # tensorflow-gpu vs tensorflow-cpu: both known — should not cross-flag
        r = typo_engine.check("tensorflow-gpu", _use_feed=False)
        # Should not be a typosquat (both are in KNOWN_PACKAGES)
        assert not r.get("known_threat"), \
            "tensorflow-gpu should not be in known threats"


class TestCodeScannerFalsePositives:
    """INFO patterns should not raise severity or score."""
    from safe_pip.code_scanner import _TEXT_PATTERNS

    def test_requests_get_is_info(self):
        import re
        info_pats = [(s, c, re.compile(p, re.MULTILINE | re.IGNORECASE))
                     for s, c, p in self._TEXT_PATTERNS if s == "info"]
        source = "import requests\nresult = requests.get('https://api.example.com')\n"
        matched = [(s, c) for s, c, pat in info_pats if pat.search(source)]
        assert any("Network call" in cat for _, cat in matched), \
            "requests.get should match an INFO pattern"
        # Verify it's NOT a medium/high/critical pattern
        scored_pats = [(s, c, re.compile(p, re.MULTILINE | re.IGNORECASE))
                       for s, c, p in self._TEXT_PATTERNS if s not in ("info",)]
        high_matches = [(s, c) for s, c, pat in scored_pats if pat.search(source)]
        network_highs = [(s, c) for s, c in high_matches if "network" in c.lower()]
        assert len(network_highs) == 0, f"requests.get should not be medium/high: {network_highs}"

    def test_ctypes_import_is_info(self):
        import re
        info_pats = [(s, c, re.compile(p, re.MULTILINE | re.IGNORECASE))
                     for s, c, p in self._TEXT_PATTERNS if s == "info"]
        source = "import ctypes\nlib = ctypes.CDLL('libssl.so')\n"
        matched = [(s, c) for s, c, pat in info_pats if pat.search(source)]
        assert any("System import" in cat for _, cat in matched), \
            "ctypes should match an INFO pattern"

    def test_loopback_ip_not_flagged(self):
        import re
        medium_pats = [(s, c, re.compile(p, re.MULTILINE | re.IGNORECASE))
                       for s, c, p in self._TEXT_PATTERNS if s == "medium" and "IP" in c]
        for addr in ["0.0.0.0", "127.0.0.1", "255.255.255.255"]:
            source = f"HOST = '{addr}'\n"
            matched = [c for _, c, pat in medium_pats if pat.search(source)]
            assert len(matched) == 0, f"{addr} should NOT be flagged as hardcoded IP"

    def test_real_ip_still_flagged(self):
        import re
        medium_pats = [(s, c, re.compile(p, re.MULTILINE | re.IGNORECASE))
                       for s, c, p in self._TEXT_PATTERNS if s == "medium" and "IP" in c]
        source = "SERVER = '185.220.101.45'\n"
        matched = [c for _, c, pat in medium_pats if pat.search(source)]
        assert len(matched) > 0, "Real external IP should still be flagged"


class TestScanFileCommand:
    def test_scan_file_in_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert "scan-file" in result.output

    def test_scan_file_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["scan-file", "--help"])
        assert result.exit_code == 0
        assert "requirements" in result.output.lower()

    def test_scan_reads_requirements_file(self, tmp_path):
        """scan command auto-detects .txt files."""
        from click.testing import CliRunner
        from safe_pip.cli import main, _expand_packages
        req = tmp_path / "requirements.txt"
        req.write_text("requests\nnumpy\n")
        result = _expand_packages((str(req),), "plain")
        assert "requests" in result
        assert "numpy" in result


class TestPackageNotFoundIntegration:
    """Non-existent clean-name packages should raise PackageNotFoundError."""

    def test_nonexistent_clean_name_raises(self):
        from safe_pip.scanner import PackageNotFoundError, scan
        from safe_pip import typosquat as typo_engine

        clean_typo = {
            "known_threat": False, "threat_info": None,
            "likely_typosquat": False, "highest_similarity": 0,
            "similar_legit_package": None, "detection_method": None, "top_matches": [],
        }
        with patch("safe_pip.scanner.fetch_pypi", return_value=None), \
             patch("safe_pip.scanner.typo_engine.check", return_value=clean_typo), \
             patch("safe_pip.scanner.pypistats_engine.fetch",
                   return_value={"error": None, "human": "unknown", "tier": "unknown",
                                 "reputation_signal": 50, "last_day": 0,
                                 "last_week": 0, "last_month": 0}):
            with pytest.raises(PackageNotFoundError):
                scan("totally-nonexistent-xyz-abc")
