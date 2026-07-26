"""Unit tests for airlock.sandbox \u2014 profile generation (no real spawning here)."""

from __future__ import annotations

from pathlib import Path

from airlock.sandbox import _build_seatbelt_profile


def test_profile_denies_by_default() -> None:
    profile = _build_seatbelt_profile(Path("/tmp/airlock-example"))
    assert "(deny default)" in profile


def test_profile_scopes_writes_to_scratch_dir() -> None:
    scratch = Path("/tmp/airlock-example-xyz")
    profile = _build_seatbelt_profile(scratch)
    assert f'(allow file-write* (subpath "{scratch}"))' in profile


def test_profile_allows_network_outbound() -> None:
    profile = _build_seatbelt_profile(Path("/tmp/airlock-example"))
    assert "(allow network-outbound)" in profile


def test_profile_only_allows_exec_of_current_interpreter() -> None:
    import sys

    profile = _build_seatbelt_profile(Path("/tmp/airlock-example"))
    assert f'(allow process-exec (literal "{sys.executable}"))' in profile
    # Both the (possibly symlinked) invocation path and its resolved target are
    # allowed, since Seatbelt's checks apply to the resolved path -- but nothing
    # else should ever be exec-able.
    assert profile.count("process-exec") == 2
