"""
Build and packaging sanity checks.
Verifies pyproject.toml is valid and the package metadata is correct.
No network required.
"""

import importlib.metadata
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent


class TestPackageMetadata:

    def test_version_is_string(self):
        from safe_pip import __version__
        assert isinstance(__version__, str)
        assert len(__version__) > 0

    def test_version_format(self):
        from safe_pip import __version__
        parts = __version__.split(".")
        assert len(parts) == 3, f"Expected X.Y.Z, got {__version__}"
        assert all(p.isdigit() for p in parts)

    def test_cli_entry_point_importable(self):
        from safe_pip.cli import main
        assert callable(main)

    def test_all_modules_importable(self):
        modules = [
            "safe_pip",
            "safe_pip.cli",
            "safe_pip.scanner",
            "safe_pip.typosquat",
            "safe_pip.osv",
            "safe_pip.pypistats",
            "safe_pip.policy",
            "safe_pip.display",
            "safe_pip.db",
            "safe_pip.sarif",
        ]
        for mod in modules:
            imported = __import__(mod)
            assert imported is not None, f"Failed to import {mod}"

    def test_pyproject_toml_exists(self):
        assert (ROOT / "pyproject.toml").exists()

    def test_pyproject_has_required_fields(self):
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib  # Python < 3.11 fallback

        with open(ROOT / "pyproject.toml", "rb") as f:
            data = tomllib.load(f)

        project = data.get("project", {})
        assert project.get("name") in ("safe-pip", "safe-pip-scanner")
        assert "version" in project
        assert "description" in project
        assert "requires-python" in project
        assert "dependencies" in project

    def test_entry_point_declared(self):
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib

        with open(ROOT / "pyproject.toml", "rb") as f:
            data = tomllib.load(f)

        scripts = data.get("project", {}).get("scripts", {})
        assert "safe-pip" in scripts
        assert scripts["safe-pip"] == "safe_pip.cli:main"

    def test_readme_exists(self):
        assert (ROOT / "README.md").exists()

    def test_readme_has_install_section(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "pip install safe-pip" in readme

    def test_readme_has_usage_section(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "safe-pip scan" in readme
        assert "safe-pip batch" in readme


class TestDistributionArtifacts:

    def test_wheel_exists(self):
        dist_dir = ROOT / "dist"
        if not dist_dir.exists():
            pytest.skip("dist/ not built yet — run python -m build first")
        wheels = list(dist_dir.glob("*.whl"))
        assert len(wheels) >= 1, "No wheel found in dist/"

    def test_wheel_filename_convention(self):
        dist_dir = ROOT / "dist"
        if not dist_dir.exists():
            pytest.skip("dist/ not built yet")
        wheel = next(dist_dir.glob("*.whl"), None)
        if wheel is None:
            pytest.skip("No wheel found")
        from safe_pip import __version__
        assert "safe_pip" in wheel.name
        assert __version__ in wheel.name

    def test_sdist_exists(self):
        dist_dir = ROOT / "dist"
        if not dist_dir.exists():
            pytest.skip("dist/ not built yet")
        tarballs = list(dist_dir.glob("*.tar.gz"))
        assert len(tarballs) >= 1, "No sdist found in dist/"


class TestCLIIntegration:
    """Smoke tests verifying the CLI entry point works end-to-end."""

    def test_version_flag(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        from safe_pip import __version__
        result = CliRunner().invoke(main, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output

    def test_help_flag(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        result = CliRunner().invoke(main, ["--help"])
        assert result.exit_code == 0
        for cmd in ("scan", "batch", "install", "audit", "history", "config"):
            assert cmd in result.output, f"'{cmd}' missing from --help"

    def test_scan_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        result = CliRunner().invoke(main, ["scan", "--help"])
        assert result.exit_code == 0
        assert "--output" in result.output
        assert "--fail-on-warn" in result.output

    def test_batch_help_has_workers(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        result = CliRunner().invoke(main, ["batch", "--help"])
        assert result.exit_code == 0
        assert "--workers" in result.output
        assert "--sarif" in result.output

    def test_history_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        result = CliRunner().invoke(main, ["history", "--help"])
        assert result.exit_code == 0
        assert "--stats" in result.output
        assert "--search" in result.output
        assert "--verdict" in result.output
        assert "--clear" in result.output

    def test_config_init_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        result = CliRunner().invoke(main, ["config", "init", "--help"])
        assert result.exit_code == 0
        assert "--force" in result.output
