"""Fetching remote pages for the import feature and the assistant.

Every URL is validated before any connection is made: only http(s), and the
host must resolve exclusively to public addresses. Redirects are not followed,
because a public URL could otherwise redirect to an internal one.

Residual risk: the address is resolved again when connecting, so a host with
a very short DNS TTL could change answers in between (DNS rebinding). Where the
app runs next to sensitive services, also route these fetches through an
egress proxy or network policy that blocks private ranges.
"""

import ipaddress
import socket
from urllib.parse import urlsplit

import httpx

MAX_CHARS = 20_000
MAX_BYTES = 1_000_000
ALLOWED_SCHEMES = {"http", "https"}


class FetchError(Exception):
    pass


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def validate_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES or not parts.hostname:
        raise FetchError("only http and https URLs are allowed")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
        infos = socket.getaddrinfo(parts.hostname, port, proto=socket.IPPROTO_TCP)
    except (ValueError, UnicodeError, socket.gaierror):
        raise FetchError("could not resolve host") from None
    if not infos or not all(_is_public(info[4][0]) for info in infos):
        raise FetchError("destination is not a public address")


def _http_get(url: str) -> tuple[int, str]:
    with httpx.Client(follow_redirects=False, timeout=10) as client:
        with client.stream("GET", url) as response:
            body = b""
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise FetchError("response is too large")
            return response.status_code, body.decode(response.encoding or "utf-8", "replace")


def fetch_url(url: str) -> str:
    validate_url(url)
    try:
        status_code, text = _http_get(url)
    except httpx.HTTPError:
        raise FetchError("could not fetch the URL") from None
    if not 200 <= status_code < 300:
        raise FetchError(f"the URL returned HTTP {status_code}")
    return text[:MAX_CHARS]
