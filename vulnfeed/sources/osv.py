"""CVEs affecting a repository or package, from OSV.dev.

Outside researchers can have a CVE assigned to a project directly, through
VulnCheck or HackerOne for example. The project's security tab never shows it,
and the GitHub database can only be searched by package, which leaves out
applications that are not published as one. OSV links CVEs to repositories.

Most of what it returns is copies of the project's own advisories. Those are
kept because they often carry a CVE number the advisory lacks.

CVE records can come weeks after the advisory, and some are never linked to their
repository. Some security teams, Drupal's for one, also give OSV their own records
on the day, filed under a package. Ubuntu and Debian copy CVEs for the software they
package, and say which of their releases have a fix.
"""

import json
import logging
import re
import textwrap
from collections.abc import Iterator
from functools import partial
from io import BytesIO
from zipfile import ZipFile

import requests
from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult
from vulnfeed.sources.http import MAX_PAGES, get_with_retries, post_query

log = logging.getLogger("vulnfeed")

QUERY_URL = "https://api.osv.dev/v1/query"
RECORD_URL = "https://api.osv.dev/v1/vulns/{}"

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

# For a repository OSV names commits, and keeps the versions it worked them out from: what
# the CVE's author wrote, then what NVD made of it, and last a guess from the description.
VERSION_SOURCES = ("AFFECTED_FIELD", "CPE_RANGE", "CPE_STRING", "DESCRIPTION")

# Their versions are of their own packages, which is a different matter from which version
# of the software itself is affected.
DISTRIBUTIONS = ("Ubuntu", "Debian")

# Matches `Ubuntu:24.04:LTS` and `Ubuntu:Pro:20.04:LTS`, but not Ubuntu's FIPS editions.
DISTRIBUTION_RELEASE = re.compile(
    rf"(?P<name>{'|'.join(DISTRIBUTIONS)}):(?P<pro>Pro:)?(?P<release>\d+(?:\.\d+)?)(?::LTS)?"
)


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


def _searched_for(name: str, query: dict) -> bool:
    """Whether a package is the one that was asked for, or one that a wildcard matches."""
    wanted = query["name"]
    return name.startswith(wanted.rstrip("*")) if is_wildcard(wanted) else name == wanted


def _version_ranges(events: list[dict]) -> Iterator[dict]:
    """A list of events as version ranges, in the shape that GitHub's advisories have."""
    ranges: list[dict] = []
    for event in events:
        if "introduced" in event:
            ranges.append(dict(event))
        elif ranges:
            ranges[-1] |= event

    for found in ranges:
        first, fixed, last = (found.get(k) for k in ("introduced", "fixed", "last_affected"))
        limits = [f">= {first}"] if first not in ("0", "") else []
        if fixed:
            limits.append(f"< {fixed}")
        elif last:
            limits = [f"= {last}"] if first == last else [*limits, f"<= {last}"]
        version_range = ", ".join(limits) or "all versions"
        yield {"vulnerable_version_range": version_range, "patched_versions": fixed}


def _affected_versions(vulnerability: dict, query: dict) -> list[dict]:
    """The versions affected of what was asked for. A record can cover other software too."""
    if query["ecosystem"] in DISTRIBUTIONS:
        return []

    by_source: dict[str, list[dict]] = {}
    for affected in vulnerability.get("affected") or []:
        name = (affected.get("package") or {}).get("name") or ""
        for version_range in affected.get("ranges") or []:
            if query["ecosystem"] == "GIT":
                repository = _repository_url(version_range.get("repo") or "")
                if repository.removesuffix(".git") != query["name"]:
                    continue
                extra = version_range.get("database_specific") or {}
                for extracted in extra.get("extracted_events") or []:
                    found = by_source.setdefault(extracted.get("source") or "", [])
                    found.extend(_version_ranges(extracted.get("range") or []))
            elif _searched_for(name, query):
                # Only a wildcard leaves it open which package this is about.
                package = {"package": {"name": name}} if is_wildcard(query["name"]) else {}
                found = by_source.setdefault("", [])
                found.extend(
                    package | entry for entry in _version_ranges(version_range.get("events") or [])
                )

    sources = (by_source.get(source) for source in (*VERSION_SOURCES, ""))
    versions: list[dict] = []
    for entry in next(filter(None, sources), []):
        if entry not in versions:
            versions.append(entry)
    return sorted(versions, key=last_version, reverse=True)


def last_version(entry: dict) -> list[int]:
    """Sorts version ranges by where they end, so that the latest release can go first."""
    version = entry["patched_versions"] or entry["vulnerable_version_range"].rpartition(" ")[2]
    return [int(number) for number in re.findall(r"\d+", version)]


def _without_version(package: str) -> str:
    """`postgresql` for `postgresql-16`, and `php` for `php8.3`."""
    return re.sub(r"-?\d+(\.\d+)*$", "", package)


def distribution_fixes(vulnerability: dict, package: str) -> list[str]:
    """Which releases of Ubuntu or Debian have a fix in their own package, newest first.

    Each release can have another version of the same software, in a package named after
    it: PostgreSQL is `postgresql-16` in Ubuntu 24.04 and `postgresql-14` in 22.04.
    """
    fixed: dict[tuple, str] = {}
    unfixed: dict[tuple, set[str]] = {}
    for affected in vulnerability.get("affected") or []:
        found = affected.get("package") or {}
        release = DISTRIBUTION_RELEASE.fullmatch(found.get("ecosystem") or "")
        name = found.get("name") or ""
        if not release or _without_version(name) != _without_version(package):
            continue
        # The number is there to sort by.
        number = tuple(map(int, release["release"].split(".")))
        where = (release["name"], number, release["release"])
        events = [e for r in affected.get("ranges") or [] for e in r.get("events") or []]
        version = next((event["fixed"] for event in events if "fixed" in event), None)
        if version:
            note = " (Ubuntu Pro)" if release["pro"] else ""
            found_in = f"{release['name']} {release['release']}"
            fixed[(*where, name)] = f"{found_in}: fixed in {name} {version}{note}"
        else:
            unfixed.setdefault(where, set()).add(name)

    lines = [fixed[key] for key in sorted(fixed, reverse=True)]
    done = {(distribution, number, release) for distribution, number, release, _ in fixed}
    for distribution in DISTRIBUTIONS:
        waiting = [where for where in unfixed if where[0] == distribution and where not in done]
        if waiting:
            releases = ", ".join(where[2] for where in sorted(waiting, reverse=True))
            names = {name for where in waiting for name in unfixed[where]}
            software = names.pop() if len(names) == 1 else _without_version(package)
            lines.append(f"{distribution} {releases}: no fix yet for {software}")
    return lines


def fetch_ubuntus_details(cve_id: str, package: str) -> dict:
    """The score of one CVE, and which releases of Ubuntu have a fix for it in a package."""
    try:
        record = get_with_retries(RECORD_URL.format(f"UBUNTU-{cve_id}"), headers={}).json()
    except requests.HTTPError as exc:
        # Ubuntu only has records of what it ships.
        if exc.response is not None and exc.response.status_code == 404:
            return {}
        raise
    return {"cvss": _cvss(record), "distribution_fixes": distribution_fixes(record, package)}


def _lists(vulnerability: dict, package: str) -> bool:
    """Whether a record is about a package, possibly among others."""
    affected = vulnerability.get("affected") or []
    return any((entry.get("package") or {}).get("name") == package for entry in affected)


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


def title_of(vulnerability: dict, package: str | None) -> str:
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


def normalise(
    vulnerability: dict, label: str, package: str | None = None, query: dict | None = None
) -> dict:
    """Bring an OSV record into the shared advisory shape.

    `query` is what was asked for, which tells which of the record's versions to give.
    """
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
        "summary": title_of(vulnerability, package),
        "description": vulnerability.get("details") or "",
        "severity": rating_of(cvss),
        "published_at": vulnerability.get("published"),
        "withdrawn_at": vulnerability.get("withdrawn"),
        "cvss": cvss,
        "cwes": [
            {"cwe_id": cwe_id}
            for cwe_id in (vulnerability.get("database_specific") or {}).get("cwe_ids") or []
        ],
        "vulnerabilities": _affected_versions(vulnerability, query) if query else [],
        "distribution_fixes": distribution_fixes(vulnerability, query["name"]) if query else [],
        "repo": label,
        # Whose advisory this may be a copy of. Unlike the ID, a link is enough here:
        # it only decides whether to wait for a repository that could not be fetched.
        "published_by": next((link["repo"].lower() for link in links if link), None),
    }


def _normalise_match(match: tuple[dict, str], label: str, query: dict) -> dict:
    vulnerability, package = match
    return normalise(vulnerability, label, package, query)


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
                to_advisory = partial(_normalise_match, query=query)
                advisories = result.normalise_all(label, matches, to_advisory)
            else:
                found = [v for v in fetch_vulnerabilities(query) if not _repeats_cves(v)]
                if isinstance(target, dict) and target.get("without"):
                    found = [v for v in found if not _lists(v, target["without"])]
                to_advisory = partial(normalise, query=query)
                advisories = result.normalise_all(label, found, to_advisory)
        except Exception as exc:
            result.record_failure(label, exc)
            continue

        if not advisories:
            # A misspelled name is not an error to the API.
            result.record_warning(f"No CVEs found for {label}; check the name")

        result.record_success(label, advisories)

    return result
