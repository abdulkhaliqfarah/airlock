"""Unit tests for airlock.worker's internal command handlers."""

from __future__ import annotations

from airlock.worker import _cmd_selftest


def test_selftest_returns_expected_check_keys() -> None:
    result = _cmd_selftest()
    assert result["ok"] is True
    checks = result["checks"]
    assert set(checks) == {
        "blocks_writes_outside_scratch",
        "allows_writes_in_scratch",
        "blocks_process_exec",
        "blocks_reading_ssh_dir",
    }


def test_selftest_allows_writes_in_current_directory(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = _cmd_selftest()
    assert result["checks"]["allows_writes_in_scratch"] is True
