"""Fetch a URL and extract minimal readable content (title, text, excerpt).

Deliberately minimal compared to a full browser's extraction pipeline --
airlock's job is to return the smallest useful summary across the sandbox
boundary, not a rich, link-following browsing experience.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx
import trafilatura

USER_AGENT = "airlock/0.1 (+https://github.com/abdulkhaliqfarah/airlock)"


class FetchError(RuntimeError):
    """Raised when a page cannot be fetched or parsed."""


@dataclass
class Page:
    """A minimal readable summary of a fetched page."""

    url: str
    title: str
    text: str
    excerpt: str


def browse(url: str, *, timeout: float = 10.0) -> Page:
    """Fetch ``url`` and return a minimal readable summary."""
    try:
        response = httpx.get(
            url, headers={"User-Agent": USER_AGENT}, timeout=timeout, follow_redirects=True
        )
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise FetchError(f"Could not fetch {url}: {exc}") from exc

    extracted = trafilatura.extract(response.text, url=url, output_format="markdown")
    metadata = trafilatura.extract_metadata(response.text, default_url=url)
    text = (extracted or "").strip()
    if not text:
        raise FetchError(f"Could not extract readable content from {url}")
    title = (metadata.title if metadata and metadata.title else "") or url
    excerpt = text[:280].rsplit(" ", 1)[0] + "\u2026" if len(text) > 280 else text
    return Page(url=url, title=title, text=text, excerpt=excerpt)
