"""CVEs affecting a repository, from OSV.dev.

Outside researchers can have a CVE assigned to a project directly, through
VulnCheck or HackerOne for example. The project's security tab never shows it,
and the GitHub database can only be searched by package, which leaves out
applications that are not published as one. OSV links CVEs to repositories.

Most of what it returns is copies of the project's own advisories. Those are
kept because they often carry a CVE number the advisory lacks.
"""

import logging
import re
import textwrap

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from sources import SourceResult
from sources.http import MAX_PAGES, post_query

log = logging.getLogger("vulnfeed")

QUERY_URL = "https://api.osv.dev/v1/query"

# Marks copies that come from here, in the feed as well as in memory.
LABEL_PREFIX = "osv:"

MAX_SUMMARY_LENGTH = 160

CVSS_VERSIONS = {"CVSS_V3": CVSS3, "CVSS_V4": CVSS4}

# The lowest score for each rating, which is the same in CVSS v3 and v4.
RATINGS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))

ADVISORY_LINK = re.compile(r"https://github\.com/(?P<repo>[^/]+/[^/]+)/security/advisories/GHSA-")


def fetch_repo_vulnerabilities(repo: str) -> list[dict]:
    """Fetch every OSV record for one GitHub repository."""
    # OSV stores these names in lower case. Any other case matches nothing, and
    # says so only by returning an empty result.
    query = {"package": {"ecosystem": "GIT", "name": f"https://github.com/{repo.lower()}"}}
    vulnerabilities: list[dict] = []

    for _ in range(MAX_PAGES):
        page = post_query(QUERY_URL, query)
        vulnerabilities.extend(page.get("vulns", []))
        if not page.get("next_page_token"):
            break
        query = {**query, "page_token": page["next_page_token"]}
    else:
        log.warning("Stopped paginating OSV results for %s after %d pages", repo, MAX_PAGES)

    return vulnerabilities


def _cvss(vulnerability: dict) -> dict | None:
    """Score the record's CVSS vector; OSV gives the vector alone."""
    for severity in vulnerability.get("severity") or []:
        parse = CVSS_VERSIONS.get(severity.get("type"))
        if parse is None:
            continue
        vector = severity.get("score")
        try:
            return {"score": float(parse(vector).base_score), "vector_string": vector}
        except (CVSSError, TypeError, AttributeError):
            log.warning("Ignoring unusable CVSS vector %r on %s", vector, vulnerability["id"])
    return None


def normalise(vulnerability: dict, label: str) -> dict:
    """Bring an OSV record into the shared advisory shape."""
    identifiers = [vulnerability["id"], *(vulnerability.get("aliases") or [])]
    cve_id = next((i for i in identifiers if i.startswith("CVE-")), None)
    # Only an alias is the same vulnerability. A record can also link to
    # advisories it is merely related to, such as one whose fix was incomplete.
    ghsa_id = next((i for i in identifiers if i.startswith("GHSA-")), None)

    links = [
        ADVISORY_LINK.match(reference.get("url") or "")
        for reference in vulnerability.get("references") or []
    ]
    cvss = _cvss(vulnerability)
    details = vulnerability.get("details") or ""

    return {
        "ghsa_id": ghsa_id or vulnerability["id"],
        "cve_id": cve_id,
        "html_url": f"https://osv.dev/vulnerability/{vulnerability['id']}",
        "summary": vulnerability.get("summary")
        or textwrap.shorten(details, MAX_SUMMARY_LENGTH, placeholder="…")
        or vulnerability["id"],
        "description": details,
        "severity": next(
            (rating for lowest, rating in RATINGS if cvss and cvss["score"] >= lowest), None
        ),
        "published_at": vulnerability.get("published"),
        "withdrawn_at": vulnerability.get("withdrawn"),
        "cvss": cvss,
        "cwes": [
            {"cwe_id": cwe_id}
            for cwe_id in (vulnerability.get("database_specific") or {}).get("cwe_ids") or []
        ],
        "repo": label,
        # Whose advisory this may be a copy of. Unlike the ID, a link is enough here:
        # it only decides whether to wait for a repository that could not be fetched.
        "published_by": next((link["repo"].lower() for link in links if link), None),
    }


def fetch_advisories(feed_config: dict, token: str | None = None) -> SourceResult:
    """Fetch every repo in one `source: osv` config entry. OSV needs no token."""
    result = SourceResult()

    for repo in feed_config.get("repos", []):
        label = f"{LABEL_PREFIX}{repo}"
        try:
            advisories = [normalise(v, label) for v in fetch_repo_vulnerabilities(repo)]
        except Exception as exc:
            result.record_failure(label, exc)
            continue

        if not advisories:
            # As with packages, a misspelled name is not an error to the API.
            result.record_warning(f"No CVEs found for {label}; check the repository name")

        result.record_success(label, advisories)

    return result
