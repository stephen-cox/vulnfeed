"""CVEs affecting a repository or package, from OSV.dev.

Outside researchers can have a CVE assigned to a project directly, through
VulnCheck or HackerOne for example. The project's security tab never shows it,
and the GitHub database can only be searched by package, which leaves out
applications that are not published as one. OSV links CVEs to repositories.

Most of what it returns is copies of the project's own advisories. Those are
kept because they often carry a CVE number the advisory lacks.

CVE records can come weeks after the advisory, and some are never linked to their
repository. Some security teams, Drupal's for one, also give OSV their own records
on the day, filed under a package. Ubuntu, Debian and Bitnami copy CVEs for the software
they package, which finds the ones that a search by repository misses.
"""

import json
import logging
import re
import textwrap
from io import BytesIO
from zipfile import ZipFile

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult
from vulnfeed.sources.http import MAX_PAGES, get_with_retries, post_query

log = logging.getLogger("vulnfeed")

QUERY_URL = "https://api.osv.dev/v1/query"

# Every record for one ecosystem. OSV rebuilds it within minutes of a change.
EXPORT_URL = "https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/all.zip"

# Marks copies that come from here, in the feed as well as in memory.
LABEL_PREFIX = "osv:"

MAX_SUMMARY_LENGTH = 160

CVSS_VERSIONS = {"CVSS_V3": CVSS3, "CVSS_V4": CVSS4}

# The lowest score for each rating, which is the same in CVSS v3 and v4.
RATINGS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def rating_of(cvss: dict | None) -> str | None:
    """The severity that a CVSS score stands for."""
    return next((rating for lowest, rating in RATINGS if cvss and cvss["score"] >= lowest), None)


MARKDOWN_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
# A CVE's own ID, or the end of a copy's, as in DEBIAN-CVE-2026-1.
CVE_ID = re.compile(r"CVE-\d{4}-\d+$")
ADVISORY_LINK = re.compile(r"https://github\.com/(?P<repo>[^/]+/[^/]+)/security/advisories/GHSA-")


def repository_name(repo: str) -> str:
    """A config entry as shown to readers: `owner/name`, or a URL without its scheme."""
    return str(repo).removeprefix("https://").rstrip("/")


def _repository_url(repo: str) -> str:
    """The name OSV files a repository under. `owner/name` alone means GitHub."""
    url = repo if "://" in repo else f"https://github.com/{repo}"
    # OSV stores these names in lower case. Any other case matches nothing, and
    # says so only by returning an empty result.
    return url.rstrip("/").lower()


def package_name(package: dict) -> str:
    """A package as shown to readers. The ecosystem is in OSV's own spelling."""
    if not isinstance(package, dict):
        return str(package)
    return f"{package.get('ecosystem')}:{package.get('name')}"


def _query(target: str | dict) -> dict:
    """What to ask OSV for a config entry, which is a repository or a package."""
    if isinstance(target, str):
        return {"ecosystem": "GIT", "name": _repository_url(target)}
    return {"ecosystem": target["ecosystem"], "name": target["name"]}


def fetch_vulnerabilities(package: dict) -> list[dict]:
    """Fetch every OSV record for one package. To OSV, a repository is one too."""
    query: dict = {"package": package}
    vulnerabilities: list[dict] = []

    for _ in range(MAX_PAGES):
        page = post_query(QUERY_URL, query)
        vulnerabilities.extend(page.get("vulns", []))
        if not page.get("next_page_token"):
            break
        query = {**query, "page_token": page["next_page_token"]}
    else:
        log.warning(
            "Stopped paginating OSV results for %s after %d pages", package["name"], MAX_PAGES
        )

    return vulnerabilities


def is_wildcard(name: str) -> bool:
    """Whether a package name, or the label made from it, stands for many packages."""
    return name.endswith("*")


def fetch_matching(package: dict, listed: set[str]) -> list[tuple[dict, str]]:
    """Fetch every OSV record for packages matching a name such as `drupal/*`.

    Returns each with the names it matched. The API has no such search, so this
    reads the whole ecosystem's export. Records for a package in `listed` are left
    out: it has an entry of its own, whose label should be the one that is used.
    """
    prefix = package["name"].rstrip("*")
    export = get_with_retries(EXPORT_URL.format(ecosystem=package["ecosystem"]), headers={})
    matches = []

    with ZipFile(BytesIO(export.content)) as archive:
        for filename in archive.namelist():
            content = archive.read(filename)
            # Parsing only what can match takes a fraction of the time.
            if prefix.encode() not in content:
                continue
            vulnerability = json.loads(content)
            names = {
                (affected.get("package") or {}).get("name") or ""
                for affected in vulnerability.get("affected") or []
            }
            matched = sorted(name for name in names if name.startswith(prefix))
            if matched and not names & listed:
                matches.append((vulnerability, ", ".join(matched)))

    return matches


def _repeats_cves(vulnerability: dict) -> bool:
    """Whether this is a distribution's notice of fixes for CVEs it also has records of.

    DSA-6699-1 from Debian covers 14, without a rating or a description. A notice that
    names no CVE is kept, because nothing else would mention that fix.
    """
    upstream = vulnerability.get("upstream") or []
    return any(CVE_ID.search(str(name)) for name in upstream) and _is_first_hand(vulnerability)


def _cvss(vulnerability: dict) -> dict | None:
    """Score the record's CVSS vector; OSV gives the vector alone."""
    severities = list(vulnerability.get("severity") or [])
    # Bitnami rates each affected package instead. Its records only have one.
    for affected in vulnerability.get("affected") or []:
        severities += affected.get("severity") or []

    for severity in severities:
        parse = CVSS_VERSIONS.get(severity.get("type"))
        if parse is None:
            continue
        vector = severity.get("score")
        try:
            return {"score": float(parse(vector).base_score), "vector_string": vector}
        except (CVSSError, TypeError, AttributeError):
            log.warning("Ignoring unusable CVSS vector %r on %s", vector, vulnerability["id"])
    return None


def _title(vulnerability: dict, package: str | None) -> str:
    """The record's summary, or the start of its details if it has none.

    `package` is given when the label does not say which one this is about.
    """
    if vulnerability.get("summary"):
        return f"{package}: {vulnerability['summary']}" if package else vulnerability["summary"]
    # Titles are plain text, so Markdown would show up as punctuation.
    details = MARKDOWN_LINK.sub(r"\1", vulnerability.get("details") or "")
    details = details.replace("*", "").replace("`", "")
    if package:
        details = f"{package}: {details}"
    elif _is_first_hand(vulnerability):
        details = f"{vulnerability['id']}: {details}"
    return textwrap.shorten(details, MAX_SUMMARY_LENGTH, placeholder="…") or vulnerability["id"]


def _is_first_hand(vulnerability: dict) -> bool:
    """Whether a security team wrote this record itself, as with DRUPAL-CORE-2026-020.

    DEBIAN-CVE-2026-1 and BIT-node-2026-1 are copies of a CVE.
    """
    name = vulnerability["id"]
    return not (CVE_ID.search(name) or name.startswith(("GHSA-", "BIT-")))


def normalise(vulnerability: dict, label: str, package: str | None = None) -> dict:
    """Bring an OSV record into the shared advisory shape."""
    identifiers = [vulnerability["id"], *(vulnerability.get("aliases") or [])]
    cve_id = next((match[0] for i in identifiers if (match := CVE_ID.search(i))), None)
    # Only an alias is the same vulnerability. A record can also link to
    # advisories it is merely related to, such as one whose fix was incomplete.
    ghsa_id = next((i for i in identifiers if i.startswith("GHSA-")), None)

    links = [
        ADVISORY_LINK.match(reference.get("url") or "")
        for reference in vulnerability.get("references") or []
    ]
    cvss = _cvss(vulnerability)
    own_id = vulnerability["id"]
    html_url = f"https://osv.dev/vulnerability/{own_id}"

    if _is_first_hand(vulnerability) or vulnerability.get("upstream"):
        # The advisory itself says more than OSV does, such as which release to get. So
        # does a distribution's page for a CVE, about which of its releases have a fix.
        source = next((r.get("url") or "" for r in vulnerability.get("references") or []), "")
        if source.startswith("https://"):
            html_url = source

    if _is_first_hand(vulnerability):
        # GitHub's copy comes later. Taking its ID then would make subscribers see
        # the advisory twice, and the CVE number is enough to match the two.
        if cve_id:
            ghsa_id = None
    else:
        # So that a copy is still the same item when the CVE's own record turns up.
        own_id = cve_id or own_id

    return {
        "ghsa_id": ghsa_id or own_id,
        "cve_id": cve_id,
        "html_url": html_url,
        "summary": _title(vulnerability, package),
        "description": vulnerability.get("details") or "",
        "severity": rating_of(cvss),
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


def _normalise_match(match: tuple[dict, str], label: str) -> dict:
    vulnerability, package = match
    return normalise(vulnerability, label, package)


def fetch_advisories(feed_config: dict, token: str | None = None) -> SourceResult:
    """Fetch every repo and package in one `source: osv` entry. OSV needs no token."""
    result = SourceResult()

    packages = entries(feed_config, "packages")
    targets = [(repo, repository_name(repo)) for repo in entries(feed_config, "repos")]
    targets += [(package, package_name(package)) for package in packages]
    listed = {str(package.get("name")) for package in packages if isinstance(package, dict)}

    for target, name in targets:
        label = f"{LABEL_PREFIX}{name}"
        try:
            query = _query(target)
            if is_wildcard(query["name"]):
                matches = fetch_matching(query, listed)
                advisories = result.normalise_all(label, matches, _normalise_match)
            else:
                found = [v for v in fetch_vulnerabilities(query) if not _repeats_cves(v)]
                advisories = result.normalise_all(label, found, normalise)
        except Exception as exc:
            result.record_failure(label, exc)
            continue

        if not advisories:
            # A misspelled name is not an error to the API.
            result.record_warning(f"No CVEs found for {label}; check the name")

        result.record_success(label, advisories)

    return result
