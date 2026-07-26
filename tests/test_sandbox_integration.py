"""End-to-end tests that actually spawn the sandboxed worker process.

These are the tests that matter most for a security tool: they prove the
sandbox really blocks what it claims to, rather than trusting the profile
text alone. Filesystem confinement is only enforced on macOS (Seatbelt);
everywhere else we fall back to resource limits, so those assertions are
platform-gated.
"""

from __future__ import annotations

import sys

import pytest

from airlock.sandbox import run_sandboxed


def test_selftest_reports_a_backend() -> None:
    result = run_sandboxed(["selftest"])
    assert result.sandbox_backend in {"seatbelt", "resource-limits"}
    assert result.data["ok"] is True


def test_selftest_always_allows_writes_in_scratch() -> None:
    result = run_sandboxed(["selftest"])
    assert result.data["checks"]["allows_writes_in_scratch"] is True


def test_selftest_always_blocks_process_exec() -> None:
    # Enforced by the worker's own RLIMIT_NPROC=0, independent of any OS sandbox.
    result = run_sandboxed(["selftest"])
    assert result.data["checks"]["blocks_process_exec"] is True


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt sandboxing is macOS-only")
def test_seatbelt_backend_is_used_on_macos() -> None:
    result = run_sandboxed(["selftest"])
    assert result.sandbox_backend == "seatbelt"


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt sandboxing is macOS-only")
def test_seatbelt_blocks_writes_outside_scratch() -> None:
    result = run_sandboxed(["selftest"])
    assert result.data["checks"]["blocks_writes_outside_scratch"] is True


def test_fetch_a_real_page_end_to_end() -> None:
    result = run_sandboxed(["fetch", "https://example.com/"])
    assert result.data["ok"] is True
    assert result.data["title"]
    assert result.data["text"]
