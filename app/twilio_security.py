"""Twilio X-Twilio-Signature HMAC-SHA1 request & WebSocket validator.

Implements the official Twilio webhook & ConversationRelay WebSocket validation
algorithm:
1. Take the exact full request URL (https://... for webhooks, wss://... for
   ConversationRelay/Media Streams handshakes) including any query string.
2. For HTTP POST form-urlencoded requests, sort form parameter keys in
   case-sensitive ASCII/Unix order and concatenate `key + value` directly to the
   URL with no delimiters.
3. Compute HMAC-SHA1 using the Twilio Auth Token as key and UTF-8 bytes of the
   concatenated string as message.
4. Base64-encode the digest and compare in constant time with X-Twilio-Signature.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit

from starlette.datastructures import Headers


def _normalize_params(
    params: Mapping[str, str] | Iterable[tuple[str, str]] | None,
) -> list[tuple[str, str]]:
    if params is None:
        return []
    if isinstance(params, Mapping):
        items = list(params.items())
    else:
        items = list(params)
    # Twilio sorts parameter keys alphabetically (case-sensitive ASCII order);
    # for repeated keys, preserve stable order or sort by (key, value).
    return sorted(((str(k), str(v)) for k, v in items), key=lambda kv: (kv[0], kv[1]))


def compute_twilio_signature(
    auth_token: str,
    url: str,
    params: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
) -> str:
    """Compute the Base64-encoded HMAC-SHA1 X-Twilio-Signature."""
    if not auth_token:
        raise ValueError("Twilio auth_token must be non-empty")

    payload = url
    for key, value in _normalize_params(params):
        payload += f"{key}{value}"

    digest = hmac.new(
        auth_token.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def validate_twilio_signature(
    auth_token: str,
    url: str,
    signature: str | None,
    params: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
) -> bool:
    """Validate an incoming X-Twilio-Signature in constant time."""
    if not auth_token or not signature:
        return False
    expected = compute_twilio_signature(auth_token, url, params)
    return hmac.compare_digest(expected, signature.strip())


def resolve_public_url(
    raw_url: str,
    headers: Headers | Mapping[str, str],
    public_base_url: str = "",
) -> str:
    """Reconstruct the exact public HTTP(S) URL seen by Twilio behind proxies."""
    parsed = urlsplit(raw_url)
    path_and_query = parsed.path + (f"?{parsed.query}" if parsed.query else "")

    if public_base_url:
        base = public_base_url.rstrip("/")
        return f"{base}{path_and_query}"

    lower_headers = {k.lower(): v for k, v in headers.items()}
    forwarded_proto = lower_headers.get("x-forwarded-proto", "").split(",")[0].strip()
    forwarded_host = lower_headers.get("x-forwarded-host", "").split(",")[0].strip()
    host = forwarded_host or lower_headers.get("host", "") or parsed.netloc
    scheme = forwarded_proto or parsed.scheme or "https"
    return urlunsplit((scheme, host, parsed.path, parsed.query, ""))


def resolve_ws_url(
    raw_url: str,
    headers: Headers | Mapping[str, str],
    public_base_url: str = "",
) -> str:
    """Reconstruct the exact wss:// or ws:// URL for ConversationRelay validation."""
    http_url = resolve_public_url(raw_url, headers, public_base_url)
    parsed = urlsplit(http_url)
    if parsed.scheme in {"https", "wss"}:
        ws_scheme = "wss"
    else:
        ws_scheme = "ws"
    return urlunsplit((ws_scheme, parsed.netloc, parsed.path, parsed.query, ""))
