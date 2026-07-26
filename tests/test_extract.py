"""Tests for airlock.extract \u2014 minimal content extraction."""

from __future__ import annotations

from pathlib import Path

import pytest
import trafilatura

from airlock.extract import FetchError, browse

FIXTURES = Path(__file__).parent / "fixtures"


def test_browse_extracts_readable_content(monkeypatch) -> None:
    html = (FIXTURES / "sample.html").read_text()

    class _FakeResponse:
        text = html

        def raise_for_status(self) -> None:
            return None

    monkeypatch.setattr("httpx.get", lambda *a, **k: _FakeResponse())

    page = browse("https://example.com/article")
    assert page.title == "Zero Trust, Properly Applied"
    assert "malformed document" in page.text


def test_browse_raises_fetch_error_on_empty_content(monkeypatch) -> None:
    class _FakeResponse:
        text = "<html><head><title>Empty</title></head><body></body></html>"

        def raise_for_status(self) -> None:
            return None

    monkeypatch.setattr("httpx.get", lambda *a, **k: _FakeResponse())

    with pytest.raises(FetchError):
        browse("https://example.com/empty")


def test_browse_wraps_http_errors(monkeypatch) -> None:
    import httpx

    def _raise(*args, **kwargs):
        raise httpx.ConnectError("boom")

    monkeypatch.setattr("httpx.get", _raise)

    with pytest.raises(FetchError):
        browse("https://example.invalid/")


def test_trafilatura_extract_smoke() -> None:
    # Sanity-check our assumptions about the trafilatura API shape we depend on.
    html = (FIXTURES / "sample.html").read_text()
    extracted = trafilatura.extract(html, url="https://example.com/", output_format="markdown")
    assert extracted and "Sandboxing untrusted input parsers" in extracted
