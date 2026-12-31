"""Shared HTTP plumbing for advisory sources and notifications.

Every source talks to a JSON API over the same unreliable network, so retry
policy, timeouts, and Link-header pagination live here rather than being
reimplemented per source.
"""

import logging
import time
from collections.abc import Callable

import requests

log = logging.getLogger("vulnfeed")

# (connect, read) seconds. Without this a stalled connection blocks until the
# Actions six-hour job limit.
REQUEST_TIMEOUT = (5, 30)

# GitHub's endpoints default to 30 results per page, which silently truncated
# the feed for every busy repo before pagination was added.
PER_PAGE = 100

# Guards against a malformed Link header cycling forever.
MAX_PAGES = 50

MAX_ATTEMPTS = 4

# A server can ask for any wait, even a day. Past this, the next run will do.
MAX_RETRY_WAIT = 60.0

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})


def backoff_seconds(response: requests.Response | None, attempt: int) -> float:
    """Seconds to wait before the next attempt, honouring Retry-After when given."""
    retry_after = response.headers.get("Retry-After") if response is not None else None
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except (TypeError, ValueError):
            log.warning("Ignoring unparseable Retry-After header: %r", retry_after)
    return float(2**attempt)


class DeliveryError(Exception):
    """A POST that failed, described without the URL it was sent to."""


def _with_retries(
    send: Callable[[], requests.Response], label: str, secret: bool = False
) -> requests.Response:
    """Send a request, retrying transient failures with bounded exponential backoff.

    `label` stands for the request in the log. With `secret`, exceptions are
    logged by type only, because their text contains the URL.
    """
    for attempt in range(MAX_ATTEMPTS):
        is_last = attempt == MAX_ATTEMPTS - 1
        try:
            response = send()
        except requests.RequestException as exc:
            if is_last:
                raise
            delay = backoff_seconds(None, attempt)
            reason = type(exc).__name__ if secret else exc
            log.warning("%s failed (%s); retrying in %.0fs", label, reason, delay)
            time.sleep(delay)
            continue

        if not is_last and response.status_code in RETRY_STATUSES:
            delay = backoff_seconds(response, attempt)
            if delay <= MAX_RETRY_WAIT:
                log.warning("%s returned %s; retrying in %.0fs", label, response.status_code, delay)
                time.sleep(delay)
                continue
            # Trying again sooner than asked can get a client blocked for longer.
            log.warning("%s asked for a wait of %.0fs, which is too long; giving up", label, delay)

        response.raise_for_status()
        return response

    raise RuntimeError("retry loop exhausted without returning")  # pragma: no cover


def get_with_retries(url: str, headers: dict, params: dict | None = None) -> requests.Response:
    """GET a URL, retrying transient failures."""
    return _with_retries(
        lambda: requests.get(url, headers=headers, params=params, timeout=REQUEST_TIMEOUT),
        label=f"GET {url}",
    )


def post_query(url: str, query: dict) -> dict:
    """POST a query to a JSON API and return its answer, retrying transient failures."""
    return _with_retries(
        lambda: requests.post(url, json=query, timeout=REQUEST_TIMEOUT), label=f"POST {url}"
    ).json()


def post_json(url: str, payload: dict) -> None:
    """POST to a URL that is itself a credential, keeping it out of logs and errors."""
    # At debug level urllib3 logs the path of every request.
    logging.getLogger("urllib3").setLevel(logging.INFO)
    try:
        response = _with_retries(
            lambda: requests.post(
                url, json=payload, timeout=REQUEST_TIMEOUT, allow_redirects=False
            ),
            label="Webhook POST",
            secret=True,
        )
    except requests.HTTPError as exc:
        raise DeliveryError(f"HTTP {exc.response.status_code}") from None
    except requests.RequestException as exc:
        raise DeliveryError(type(exc).__name__) from None
    # Following one turns the POST into a GET. Rocket.Chat answers that with a success
    # and posts nothing.
    if response.is_redirect:
        raise DeliveryError(f"HTTP {response.status_code}, the webhook URL redirects elsewhere")


def paginate(
    url: str,
    headers: dict,
    params: dict | None = None,
    max_pages: int | None = None,
    context: str = "",
) -> list[dict]:
    """Collect every page of a JSON list endpoint by following Link rel="next"."""
    limit = max_pages or MAX_PAGES
    items: list[dict] = []

    for _ in range(limit):
        response = get_with_retries(url, headers=headers, params=params)
        batch = response.json()
        if not batch:
            break
        items.extend(batch)

        next_url = response.links.get("next", {}).get("url")
        if not next_url:
            break
        # The Link header URL already carries per_page and page.
        url, params = next_url, None
    else:
        log.warning("Stopped paginating %s after %d pages", context or url, limit)

    return items
