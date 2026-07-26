"""Smoke tests for the airlock CLI (sandbox layer monkeypatched out)."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from airlock.cli import app
from airlock.sandbox import SandboxError, SandboxResult

runner = CliRunner()


def test_fetch_prints_title_and_text(monkeypatch) -> None:
    fake = SandboxResult(
        data={
            "ok": True,
            "url": "https://example.com/",
            "title": "Example",
            "text": "Body text",
            "excerpt": "Body text",
        },
        sandbox_backend="seatbelt",
    )
    monkeypatch.setattr("airlock.cli.run_sandboxed", lambda args, **k: fake)
    result = runner.invoke(app, ["fetch", "https://example.com/"])
    assert result.exit_code == 0
    assert "Example" in result.stdout
    assert "Body text" in result.stdout


def test_fetch_json_output(monkeypatch) -> None:
    fake = SandboxResult(
        data={
            "ok": True,
            "url": "https://example.com/",
            "title": "Example",
            "text": "Body",
            "excerpt": "Body",
        },
        sandbox_backend="resource-limits",
    )
    monkeypatch.setattr("airlock.cli.run_sandboxed", lambda args, **k: fake)
    result = runner.invoke(app, ["fetch", "https://example.com/", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["title"] == "Example"


def test_fetch_reports_sandbox_errors(monkeypatch) -> None:
    def _raise(args, **kwargs):
        raise SandboxError("boom")

    monkeypatch.setattr("airlock.cli.run_sandboxed", _raise)
    result = runner.invoke(app, ["fetch", "https://example.com/"])
    assert result.exit_code == 1
    assert "boom" in result.stdout


def test_selftest_reports_checks(monkeypatch) -> None:
    fake = SandboxResult(
        data={
            "ok": True,
            "checks": {
                "blocks_writes_outside_scratch": True,
                "allows_writes_in_scratch": True,
                "blocks_process_exec": True,
                "blocks_reading_ssh_dir": None,
            },
        },
        sandbox_backend="seatbelt",
    )
    monkeypatch.setattr("airlock.cli.run_sandboxed", lambda args, **k: fake)
    result = runner.invoke(app, ["selftest"])
    assert result.exit_code == 0
    assert "seatbelt" in result.stdout
    assert "n/a" in result.stdout
