"""Gmail read-only listing and raw fetch (plan section 4.2).

The Gmail path never writes to disk and never calls any database function.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import httplib2
from google_auth_httplib2 import AuthorizedHttp
from googleapiclient.discovery import build as build_discovery
from googleapiclient.errors import HttpError

from gmail_inbox import config
from gmail_inbox.errors import (
    AuthExpired,
    FetchTimeout,
    GmailUnavailable,
)

MAX_RESULTS_DEFAULT = 10
MAX_RESULTS_LIMIT = 20
MIN_RESULTS = 1


@dataclass(frozen=True)
class RawMessage:
    id: str
    raw_bytes: bytes


def build_service(creds) -> object:
    """Build an authorized Gmail service with a 15 s HTTP timeout."""
    http = AuthorizedHttp(
        creds,
        http=httplib2.Http(timeout=config.HTTP_TIMEOUT_SECONDS),
    )
    return build_discovery(
        "gmail",
        "v1",
        http=http,
        cache_discovery=False,
    )


def _clamp(n) -> int:
    try:
        value = int(n)
    except (TypeError, ValueError):
        value = MAX_RESULTS_DEFAULT
    return max(MIN_RESULTS, min(MAX_RESULTS_LIMIT, value))


def _is_rate_limit_or_server(status: int) -> bool:
    return status == 429 or 500 <= status <= 599


def _wrap_http_error(exc: HttpError) -> Exception:
    status = getattr(exc, "status", None)
    if status is None:
        resp = getattr(exc, "resp", None)
        status = getattr(resp, "status", None)
    if status == 401:
        return AuthExpired("The Google access token expired; reconnect Gmail.")
    if _is_rate_limit_or_server(int(status or 0)):
        return GmailUnavailable(f"Gmail returned {status}; try again shortly.")
    return GmailUnavailable(f"Gmail request failed ({status or 'unknown status'}).")


def _is_timeout(exc: Exception) -> bool:
    if isinstance(exc, (FetchTimeout, TimeoutError)):
        return True
    if isinstance(exc, OSError) and isinstance(exc, httplib2.HttpLib2Error):
        return True
    return "timeout" in type(exc).__name__.lower()


def _fetch_one(service, message_id: str) -> RawMessage:
    try:
        message = (
            service.users()
            .messages()
            .get(userId="me", id=message_id, format="raw", num_retries=2)
            .execute()
        )
        raw = message.get("raw")
        if not raw:
            return RawMessage(id=message_id, raw_bytes=b"")
        import base64

        padding = "=" * (-len(raw) % 4)
        return RawMessage(
            id=message_id,
            raw_bytes=base64.urlsafe_b64decode(raw + padding),
        )
    except HttpError as exc:
        raise _wrap_http_error(exc) from exc
    except Exception as exc:
        if _is_timeout(exc):
            raise FetchTimeout("Gmail request timed out.") from exc
        raise GmailUnavailable(f"Gmail request failed ({type(exc).__name__}).") from exc


def _list_message_ids(service, n: int) -> list[str]:
    try:
        request = (
            service.users()
            .messages()
            .list(
                userId="me",
                labelIds=["INBOX"],
                maxResults=n,
            )
        )
        response = request.execute(num_retries=2)
        return [item["id"] for item in (response.get("messages") or [])]
    except HttpError as exc:
        raise _wrap_http_error(exc) from exc
    except Exception as exc:
        if _is_timeout(exc):
            raise FetchTimeout("Gmail request timed out.") from exc
        raise GmailUnavailable(f"Gmail request failed ({type(exc).__name__}).") from exc


def fetch_recent(creds, n: int = MAX_RESULTS_DEFAULT) -> list[RawMessage]:
    """Return up to ``n`` newest INBOX messages as raw bytes.

    ``n`` is clamped to 1-20. Per-message size caps are applied by the caller
    (``parse_email``/``reader.fetch_recent_capped``); this function keeps only
    the listing and fetch contract from the plan.
    """
    limit = _clamp(n)
    service = build_service(creds)
    ids = _list_message_ids(service, limit)
    return [_fetch_one(service, message_id) for message_id in ids]


def fetch_recent_capped(creds, n: int = MAX_RESULTS_DEFAULT) -> tuple[list[RawMessage], list[str]]:
    """Fetch up to ``n`` INBOX messages, skipping those over ``MAX_BYTES``.

    Returns ``(messages, skipped_ids)`` where skipped entries are recorded as
    "skipped: too large" and never raised as errors.
    """
    limit = _clamp(n)
    service = build_service(creds)
    ids = _list_message_ids(service, limit)
    messages: list[RawMessage] = []
    skipped: list[str] = []
    for message_id in ids:
        try:
            message = _fetch_one(service, message_id)
        except AuthExpired:
            raise
        except GmailUnavailable as exc:
            # A per-message failure should not discard the whole page.
            skipped.append(message_id)
            continue
        if len(message.raw_bytes) > config.MAX_BYTES:
            skipped.append(message_id)
            continue
        messages.append(message)
    return messages, skipped