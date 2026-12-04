"""Fetching remote pages for the import feature and the assistant.

WARNING: INTENTIONALLY VULNERABLE DEMONSTRATION CODE. Do not deploy.
"""

import httpx

MAX_CHARS = 20_000


class FetchError(Exception):
    pass


def _http_get(url: str) -> tuple[int, str]:
    response = httpx.get(url, follow_redirects=True, timeout=10)
    return response.status_code, response.text


def fetch_url(url: str) -> str:
    try:
        status_code, text = _http_get(url)
    except httpx.HTTPError as exc:
        raise FetchError(f"could not fetch {url}: {exc}") from exc
    if status_code >= 400:
        raise FetchError(f"{url} returned HTTP {status_code}")
    return text[:MAX_CHARS]
