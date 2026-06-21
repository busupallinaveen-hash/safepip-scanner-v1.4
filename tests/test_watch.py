"""
Tests for safe_pip/watch.py — pip shim and PATH management.
"""

import os
import platform
import stat
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from safe_pip import watch as _watch


IS_WINDOWS = platform.system() == "Windows"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_shim_dir(tmp_path):
    """Patch _shim_dir() and _shim_path() to use tmp_path."""
    shim_dir  = tmp_path / "shims"
    shim_path = shim_dir / ("pip.bat" if IS_WINDOWS else "pip")
    return shim_dir, shim_path


# ---------------------------------------------------------------------------
# _find_real_pip
# ---------------------------------------------------------------------------

class TestFindRealPip:
    def test_returns_string_or_none(self):
        result = _watch._find_real_pip()
        assert result is None or isinstance(result, str)

    def test_skips_shim_directory(self, tmp_path, monkeypatch):
        shim_dir, _ = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir", lambda: shim_dir)
        # Even if shim_dir is first on PATH, _find_real_pip skips it
        fake_pip = tmp_path / "real" / ("pip.exe" if IS_WINDOWS else "pip")
        fake_pip.parent.mkdir()
        fake_pip.touch()
        new_path = str(shim_dir) + os.pathsep + str(fake_pip.parent)
        monkeypatch.setenv("PATH", new_path)
        result = _watch._find_real_pip()
        # Should find fake_pip, not shim
        if result:
            assert os.path.normcase(result) != os.path.normcase(str(shim_dir / "pip"))


# ---------------------------------------------------------------------------
# Shim content
# ---------------------------------------------------------------------------

class TestShimContent:
    def test_windows_shim_intercepts_install(self):
        content = _watch._windows_shim_content("safe-pip.exe", "pip.exe")
        assert "install" in content.lower()
        assert "safe-pip.exe" in content

    def test_windows_shim_forwards_other_commands(self):
        content = _watch._windows_shim_content("safe-pip.exe", "pip.exe")
        assert "pip.exe" in content
        # The else branch should forward to real pip
        assert "else" in content.lower() or "ELSE" in content

    def test_unix_shim_intercepts_install(self):
        content = _watch._unix_shim_content("/usr/bin/safe-pip", "/usr/bin/pip")
        assert 'install' in content
        assert "safe-pip" in content

    def test_unix_shim_forwards_other_commands(self):
        content = _watch._unix_shim_content("/usr/bin/safe-pip", "/usr/bin/pip")
        assert "else" in content
        assert "/usr/bin/pip" in content

    def test_unix_shim_is_executable_script(self):
        content = _watch._unix_shim_content("/usr/bin/safe-pip", "/usr/bin/pip")
        assert content.startswith("#!/")


# ---------------------------------------------------------------------------
# enable() / disable() — file operations
# ---------------------------------------------------------------------------

class TestEnableDisable:
    def test_enable_creates_shim_file(self, tmp_path, monkeypatch):
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        # Stub out PATH registration
        monkeypatch.setattr(_watch, "_windows_add_to_path", lambda d: True)
        monkeypatch.setattr(_watch, "_unix_add_to_path",    lambda d: True)

        result = _watch.enable()
        assert result["ok"] is True
        assert shim_path.exists()

    def test_enable_shim_has_correct_content(self, tmp_path, monkeypatch):
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "_windows_add_to_path", lambda d: True)
        monkeypatch.setattr(_watch, "_unix_add_to_path",    lambda d: True)

        _watch.enable()
        content = shim_path.read_text()
        assert "install" in content.lower()
        assert "safe-pip" in content.lower()

    @pytest.mark.skipif(IS_WINDOWS, reason="chmod not applicable on Windows")
    def test_enable_makes_unix_shim_executable(self, tmp_path, monkeypatch):
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "_unix_add_to_path", lambda d: True)

        _watch.enable()
        mode = shim_path.stat().st_mode
        assert mode & stat.S_IXUSR, "Shim should be user-executable"

    def test_disable_removes_shim(self, tmp_path, monkeypatch):
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "_windows_add_to_path",    lambda d: True)
        monkeypatch.setattr(_watch, "_unix_add_to_path",       lambda d: True)
        monkeypatch.setattr(_watch, "_windows_remove_from_path", lambda d: True)
        monkeypatch.setattr(_watch, "_unix_remove_from_path",    lambda d: True)

        _watch.enable()
        assert shim_path.exists()
        result = _watch.disable()
        assert result["ok"] is True
        assert result["removed_shim"] is True
        assert not shim_path.exists()

    def test_disable_when_no_shim_is_harmless(self, tmp_path, monkeypatch):
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "_windows_remove_from_path", lambda d: False)
        monkeypatch.setattr(_watch, "_unix_remove_from_path",    lambda d: False)

        result = _watch.disable()
        assert result["ok"] is True
        assert result["removed_shim"] is False

    def test_enable_idempotent(self, tmp_path, monkeypatch):
        """Calling enable() twice should not raise."""
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "_windows_add_to_path", lambda d: True)
        monkeypatch.setattr(_watch, "_unix_add_to_path",    lambda d: True)

        _watch.enable()
        result = _watch.enable()
        assert result["ok"] is True


# ---------------------------------------------------------------------------
# status()
# ---------------------------------------------------------------------------

class TestStatus:
    def test_status_inactive_when_no_shim(self, tmp_path, monkeypatch):
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        # Stub path check
        monkeypatch.setattr(_watch, "_windows_get_user_path", lambda: "")
        rc_path = tmp_path / ".bashrc"
        monkeypatch.setattr(_watch, "_detect_shell_rc", lambda: rc_path)

        st = _watch.status()
        assert st["active"] is False
        assert st["shim_exists"] is False

    def test_status_active_when_shim_exists_and_on_path(self, tmp_path, monkeypatch):
        shim_dir, shim_path = _make_shim_dir(tmp_path)
        shim_dir.mkdir(parents=True)
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)

        # Create the shim
        shim_path.write_text("shim content")

        if IS_WINDOWS:
            monkeypatch.setattr(_watch, "_windows_get_user_path",
                                lambda: str(shim_dir))
        else:
            rc_path = tmp_path / ".bashrc"
            rc_path.write_text(
                f"{_watch._SHELL_RC_MARKER_START}\nexport PATH\n{_watch._SHELL_RC_MARKER_END}\n"
            )
            monkeypatch.setattr(_watch, "_detect_shell_rc", lambda: rc_path)

        st = _watch.status()
        assert st["shim_exists"] is True
        assert st["on_path"] is True
        assert st["active"] is True

    def test_status_returns_platform(self):
        st = _watch.status()
        assert st["platform"] in ("Windows", "Linux", "Darwin")


# ---------------------------------------------------------------------------
# Unix PATH management
# ---------------------------------------------------------------------------

class TestUnixPathManagement:
    @pytest.mark.skipif(IS_WINDOWS, reason="Unix only")
    def test_add_writes_marker_to_rc(self, tmp_path, monkeypatch):
        rc = tmp_path / ".bashrc"
        rc.write_text("")
        monkeypatch.setattr(_watch, "_detect_shell_rc", lambda: rc)
        changed = _watch._unix_add_to_path("/fake/shims")
        assert changed is True
        content = rc.read_text()
        assert _watch._SHELL_RC_MARKER_START in content
        assert "/fake/shims" in content

    @pytest.mark.skipif(IS_WINDOWS, reason="Unix only")
    def test_add_idempotent(self, tmp_path, monkeypatch):
        rc = tmp_path / ".bashrc"
        rc.write_text("")
        monkeypatch.setattr(_watch, "_detect_shell_rc", lambda: rc)
        _watch._unix_add_to_path("/fake/shims")
        changed = _watch._unix_add_to_path("/fake/shims")
        assert changed is False   # already present

    @pytest.mark.skipif(IS_WINDOWS, reason="Unix only")
    def test_remove_cleans_rc(self, tmp_path, monkeypatch):
        rc = tmp_path / ".bashrc"
        rc.write_text("")
        monkeypatch.setattr(_watch, "_detect_shell_rc", lambda: rc)
        _watch._unix_add_to_path("/fake/shims")
        changed = _watch._unix_remove_from_path("/fake/shims")
        assert changed is True
        content = rc.read_text()
        assert _watch._SHELL_RC_MARKER_START not in content
        assert "/fake/shims" not in content

    @pytest.mark.skipif(IS_WINDOWS, reason="Unix only")
    def test_remove_when_not_present_returns_false(self, tmp_path, monkeypatch):
        rc = tmp_path / ".bashrc"
        rc.write_text("# normal content\n")
        monkeypatch.setattr(_watch, "_detect_shell_rc", lambda: rc)
        changed = _watch._unix_remove_from_path("/fake/shims")
        assert changed is False


# ---------------------------------------------------------------------------
# CLI integration — watch commands
# ---------------------------------------------------------------------------

class TestWatchCli:
    def test_watch_help(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["watch", "--help"])
        assert result.exit_code == 0
        assert "enable" in result.output
        assert "disable" in result.output
        assert "status" in result.output

    def test_watch_status_runs(self):
        from click.testing import CliRunner
        from safe_pip.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["watch", "status"])
        assert result.exit_code == 0
        assert "Watch mode" in result.output

    def test_watch_enable_runs(self, tmp_path, monkeypatch):
        from click.testing import CliRunner
        from safe_pip.cli import main
        shim_dir  = tmp_path / "shims"
        shim_path = shim_dir / ("pip.bat" if IS_WINDOWS else "pip")
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "_windows_add_to_path", lambda d: True)
        monkeypatch.setattr(_watch, "_unix_add_to_path",    lambda d: True)

        runner = CliRunner()
        result = runner.invoke(main, ["watch", "enable"])
        assert result.exit_code == 0
        assert "enabled" in result.output.lower() or "✓" in result.output

    def test_watch_disable_runs(self, tmp_path, monkeypatch):
        from click.testing import CliRunner
        from safe_pip.cli import main
        shim_dir  = tmp_path / "shims"
        shim_path = shim_dir / ("pip.bat" if IS_WINDOWS else "pip")
        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "_windows_remove_from_path", lambda d: False)
        monkeypatch.setattr(_watch, "_unix_remove_from_path",    lambda d: False)

        runner = CliRunner()
        result = runner.invoke(main, ["watch", "disable"])
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# PATHEXT manipulation (Windows only — mocked on all platforms)
# ---------------------------------------------------------------------------

class TestWindowsPathext:
    def test_fix_pathext_moves_bat_before_exe(self, monkeypatch):
        monkeypatch.setattr(_watch, "_windows_get_pathext",
                            lambda: ".COM;.EXE;.BAT;.CMD")
        captured = {}
        monkeypatch.setattr(_watch, "_windows_set_pathext",
                            lambda v: captured.update({"val": v}))
        changed = _watch._windows_fix_pathext()
        assert changed is True
        parts = captured["val"].split(";")
        assert parts.index(".BAT") < parts.index(".EXE")

    def test_fix_pathext_noop_when_already_correct(self, monkeypatch):
        monkeypatch.setattr(_watch, "_windows_get_pathext",
                            lambda: ".COM;.BAT;.EXE;.CMD")
        called = []
        monkeypatch.setattr(_watch, "_windows_set_pathext", lambda v: called.append(v))
        changed = _watch._windows_fix_pathext()
        assert changed is False
        assert called == []

    def test_restore_pathext_moves_bat_after_exe(self, monkeypatch):
        monkeypatch.setattr(_watch, "_windows_get_pathext",
                            lambda: ".COM;.BAT;.EXE;.CMD")
        captured = {}
        monkeypatch.setattr(_watch, "_windows_set_pathext",
                            lambda v: captured.update({"val": v}))
        changed = _watch._windows_restore_pathext()
        assert changed is True
        parts = captured["val"].split(";")
        assert parts.index(".EXE") < parts.index(".BAT")

    def test_restore_pathext_noop_when_already_default(self, monkeypatch):
        monkeypatch.setattr(_watch, "_windows_get_pathext",
                            lambda: ".COM;.EXE;.BAT;.CMD")
        called = []
        monkeypatch.setattr(_watch, "_windows_set_pathext", lambda v: called.append(v))
        changed = _watch._windows_restore_pathext()
        assert changed is False
        assert called == []

    def test_fix_pathext_adds_bat_if_missing(self, monkeypatch):
        monkeypatch.setattr(_watch, "_windows_get_pathext",
                            lambda: ".COM;.EXE;.CMD")
        captured = {}
        monkeypatch.setattr(_watch, "_windows_set_pathext",
                            lambda v: captured.update({"val": v}))
        _watch._windows_fix_pathext()
        parts = captured["val"].split(";")
        assert ".BAT" in parts
        assert parts.index(".BAT") < parts.index(".EXE")


# ---------------------------------------------------------------------------
# PowerShell profile alias
# ---------------------------------------------------------------------------

class TestPowerShellAlias:
    def test_write_ps_alias_creates_profile(self, tmp_path):
        profile = tmp_path / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1"
        changed = _watch._write_ps_alias(profile, "safe-pip.exe", "pip.exe")
        assert changed is True
        assert profile.exists()
        content = profile.read_text()
        assert _watch._PS_MARKER_START in content
        assert "safe-pip.exe" in content
        assert "install" in content

    def test_write_ps_alias_idempotent(self, tmp_path):
        profile = tmp_path / "profile.ps1"
        _watch._write_ps_alias(profile, "safe-pip.exe", "pip.exe")
        changed = _watch._write_ps_alias(profile, "safe-pip.exe", "pip.exe")
        assert changed is False
        # Marker should appear only once
        content = profile.read_text()
        assert content.count(_watch._PS_MARKER_START) == 1

    def test_write_ps_alias_creates_parent_dirs(self, tmp_path):
        profile = tmp_path / "deep" / "nested" / "profile.ps1"
        _watch._write_ps_alias(profile, "safe-pip.exe", "pip.exe")
        assert profile.exists()

    def test_remove_ps_alias_cleans_profile(self, tmp_path):
        profile = tmp_path / "profile.ps1"
        profile.write_text("# existing content\n")
        _watch._write_ps_alias(profile, "safe-pip.exe", "pip.exe")
        changed = _watch._remove_ps_alias(profile)
        assert changed is True
        content = profile.read_text()
        assert _watch._PS_MARKER_START not in content
        assert "safe-pip" not in content
        assert "# existing content" in content   # surrounding content preserved

    def test_remove_ps_alias_noop_if_not_present(self, tmp_path):
        profile = tmp_path / "profile.ps1"
        profile.write_text("# no alias here\n")
        changed = _watch._remove_ps_alias(profile)
        assert changed is False

    def test_remove_ps_alias_missing_file(self, tmp_path):
        profile = tmp_path / "nonexistent.ps1"
        changed = _watch._remove_ps_alias(profile)
        assert changed is False

    def test_ps_profile_has_alias_true(self, tmp_path):
        profile = tmp_path / "profile.ps1"
        _watch._write_ps_alias(profile, "safe-pip", "pip")
        assert _watch._ps_profile_has_alias(profile) is True

    def test_ps_profile_has_alias_false(self, tmp_path):
        profile = tmp_path / "profile.ps1"
        profile.write_text("# nothing here\n")
        assert _watch._ps_profile_has_alias(profile) is False

    def test_ps_profile_has_alias_missing(self, tmp_path):
        profile = tmp_path / "missing.ps1"
        assert _watch._ps_profile_has_alias(profile) is False

    def test_ps_alias_contains_forwarding_logic(self, tmp_path):
        profile = tmp_path / "profile.ps1"
        _watch._write_ps_alias(profile, "C:\\safe-pip.exe", "C:\\pip.exe")
        content = profile.read_text()
        # Must forward non-install commands to real pip
        assert "else" in content.lower()
        assert "C:\\pip.exe" in content or "pip.exe" in content

    def test_find_powershell_profiles_returns_list(self):
        profiles = _watch._find_powershell_profiles()
        assert isinstance(profiles, list)
        assert len(profiles) >= 2   # at least PS5 + PS7 paths

    def test_enable_writes_ps_alias_on_windows(self, tmp_path, monkeypatch):
        """enable() should write PS alias on Windows."""
        shim_dir  = tmp_path / "shims"
        shim_path = shim_dir / "pip.bat"
        profile   = tmp_path / "profile.ps1"

        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "IS_WINDOWS", True)
        monkeypatch.setattr(_watch, "_windows_add_to_path",  lambda d: True)
        monkeypatch.setattr(_watch, "_windows_fix_pathext",  lambda: True)
        monkeypatch.setattr(_watch, "_find_powershell_profiles", lambda: [profile])
        monkeypatch.setattr(_watch, "_ps_execution_policy_ok", lambda: True)

        result = _watch.enable()
        assert result["ok"] is True
        assert str(profile) in result["ps_profiles_written"]
        assert _watch._ps_profile_has_alias(profile)

    def test_disable_removes_ps_alias_on_windows(self, tmp_path, monkeypatch):
        """disable() should remove PS alias on Windows."""
        shim_dir  = tmp_path / "shims"
        shim_path = shim_dir / "pip.bat"
        profile   = tmp_path / "profile.ps1"

        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "IS_WINDOWS", True)
        monkeypatch.setattr(_watch, "_windows_add_to_path",    lambda d: True)
        monkeypatch.setattr(_watch, "_windows_fix_pathext",    lambda: True)
        monkeypatch.setattr(_watch, "_windows_remove_from_path", lambda d: True)
        monkeypatch.setattr(_watch, "_windows_restore_pathext",  lambda: True)
        monkeypatch.setattr(_watch, "_find_powershell_profiles", lambda: [profile])
        monkeypatch.setattr(_watch, "_ps_execution_policy_ok", lambda: True)

        # Enable first
        _watch.enable()
        assert _watch._ps_profile_has_alias(profile)

        # Now disable
        result = _watch.disable()
        assert result["ok"] is True
        assert str(profile) in result["ps_profiles_cleaned"]
        assert not _watch._ps_profile_has_alias(profile)


# ---------------------------------------------------------------------------
# CMD shim — write pip.bat beside pip.exe
# ---------------------------------------------------------------------------

class TestCmdShim:
    def _make_fake_pip_exe(self, tmp_path) -> Path:
        """Create a fake pip.exe for testing."""
        pip_exe = tmp_path / "scripts" / "pip.exe"
        pip_exe.parent.mkdir(parents=True)
        pip_exe.write_bytes(b"fake exe")
        return pip_exe

    def test_write_cmd_shim_creates_bat(self, tmp_path):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        ok, msg = _watch._write_cmd_shim(pip_exe, "safe-pip.exe", "pip.exe")
        assert ok is True
        shim = pip_exe.parent / "pip.bat"
        assert shim.exists()
        content = shim.read_text()
        assert "safe-pip" in content
        assert "install" in content.lower()

    def test_write_cmd_shim_idempotent(self, tmp_path):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        _watch._write_cmd_shim(pip_exe, "safe-pip.exe", "pip.exe")
        ok, msg = _watch._write_cmd_shim(pip_exe, "safe-pip.exe", "pip.exe")
        assert ok is False
        assert "Already installed" in msg

    def test_remove_cmd_shim_deletes_bat(self, tmp_path):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        _watch._write_cmd_shim(pip_exe, "safe-pip.exe", "pip.exe")
        shim = pip_exe.parent / "pip.bat"
        assert shim.exists()
        ok, msg = _watch._remove_cmd_shim(pip_exe)
        assert ok is True
        assert not shim.exists()

    def test_remove_cmd_shim_not_present(self, tmp_path):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        ok, msg = _watch._remove_cmd_shim(pip_exe)
        assert ok is False
        assert "No shim" in msg

    def test_remove_cmd_shim_not_ours(self, tmp_path):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        shim = pip_exe.parent / "pip.bat"
        shim.write_text("@echo off\nrem third-party pip wrapper\n")
        ok, msg = _watch._remove_cmd_shim(pip_exe)
        assert ok is False
        assert "not written by safe-pip" in msg
        assert shim.exists()   # left untouched

    def test_cmd_shim_forwards_non_install(self, tmp_path):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        _watch._write_cmd_shim(pip_exe, "safe-pip.exe", "pip.exe")
        shim = pip_exe.parent / "pip.bat"
        content = shim.read_text()
        # Should forward non-install commands to real pip
        assert "else" in content.lower()
        assert "pip.exe" in content

    def test_cmd_shim_status_installed(self, tmp_path, monkeypatch):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        _watch._write_cmd_shim(pip_exe, "safe-pip.exe", "pip.exe")
        monkeypatch.setattr(_watch, "_find_all_pip_exes", lambda: [pip_exe])
        statuses = _watch._cmd_shim_status()
        assert len(statuses) == 1
        assert statuses[0]["installed"] is True
        assert statuses[0]["pip_exe"] == str(pip_exe)

    def test_cmd_shim_status_not_installed(self, tmp_path, monkeypatch):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        monkeypatch.setattr(_watch, "_find_all_pip_exes", lambda: [pip_exe])
        statuses = _watch._cmd_shim_status()
        assert statuses[0]["installed"] is False

    def test_enable_installs_cmd_shim(self, tmp_path, monkeypatch):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        shim_dir  = tmp_path / "shims"
        shim_path = shim_dir / "pip.bat"

        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "IS_WINDOWS", True)
        monkeypatch.setattr(_watch, "_windows_add_to_path",      lambda d: True)
        monkeypatch.setattr(_watch, "_windows_fix_pathext",       lambda: True)
        monkeypatch.setattr(_watch, "_find_powershell_profiles",  lambda: [])
        monkeypatch.setattr(_watch, "_ps_execution_policy_ok",    lambda: True)
        monkeypatch.setattr(_watch, "_find_all_pip_exes", lambda: [pip_exe])

        result = _watch.enable()
        assert result["ok"] is True
        # CMD shim should have been installed
        assert len(result["cmd_shims_ok"]) > 0
        cmd_shim = pip_exe.parent / "pip.bat"
        assert cmd_shim.exists()
        assert "safe-pip" in cmd_shim.read_text()

    def test_disable_removes_cmd_shim(self, tmp_path, monkeypatch):
        pip_exe = self._make_fake_pip_exe(tmp_path)
        shim_dir  = tmp_path / "shims"
        shim_path = shim_dir / "pip.bat"

        monkeypatch.setattr(_watch, "_shim_dir",  lambda: shim_dir)
        monkeypatch.setattr(_watch, "_shim_path", lambda: shim_path)
        monkeypatch.setattr(_watch, "IS_WINDOWS", True)
        monkeypatch.setattr(_watch, "_windows_add_to_path",        lambda d: True)
        monkeypatch.setattr(_watch, "_windows_fix_pathext",         lambda: True)
        monkeypatch.setattr(_watch, "_windows_remove_from_path",    lambda d: True)
        monkeypatch.setattr(_watch, "_windows_restore_pathext",     lambda: True)
        monkeypatch.setattr(_watch, "_find_powershell_profiles",    lambda: [])
        monkeypatch.setattr(_watch, "_ps_execution_policy_ok",      lambda: True)
        monkeypatch.setattr(_watch, "_find_all_pip_exes", lambda: [pip_exe])

        # Enable first
        _watch.enable()
        assert (pip_exe.parent / "pip.bat").exists()

        # Now disable
        result = _watch.disable()
        assert result["ok"] is True
        assert len(result["cmd_shims_removed"]) > 0
        assert not (pip_exe.parent / "pip.bat").exists()
