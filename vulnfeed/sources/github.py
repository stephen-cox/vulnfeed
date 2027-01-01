"""Advisories filed in a repository's own GitHub security tab.

Note the limit of this source: it returns only advisories authored in the
repository itself. Advisories published against the project's packages by third
parties live in the global advisory database and need a different source.
"""

import logging

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult
from vulnfeed.sources.http import PER_PAGE, paginate

log = logging.getLogger("vulnfeed")

GITHUB_API_ROOT = "https://api.github.com"


def _headers(token: str | None) -> dict:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_repo_advisories(repo: str, token: str | None = None) -> list[dict]:
    """Fetch every security advisory published in one repository's security tab.

    Asking for published ones matters. GitHub also returns drafts and private reports
    if the token belongs to someone who may see them, and this feed is public.
    """
    return paginate(
        f"{GITHUB_API_ROOT}/repos/{repo}/security-advisories",
        headers=_headers(token),
        params={"per_page": PER_PAGE, "state": "published"},
        context=repo,
    )


def normalise(advisory: dict, label: str) -> dict:
    """Add the origin label. This API's own shape is the shared one."""
    return {**advisory, "repo": label}


def fetch_advisories(feed_config: dict, token: str | None = None) -> SourceResult:
    """Fetch every repo in one `source: github` config entry.

    Failures are isolated per repo: a renamed, deleted, private, or transiently
    unavailable repo is recorded and skipped so the others still publish.
    """
    result = SourceResult()

    for repo in map(str, entries(feed_config, "repos")):
        try:
            found = fetch_repo_advisories(repo, token=token)
            advisories = result.normalise_all(repo, found, normalise)
        except Exception as exc:
            result.record_failure(repo, exc)
            continue

        result.record_success(repo, advisories)

    return result
