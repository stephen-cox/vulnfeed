"""CVEs from the CVE Program's own list, within an hour or so of being published.

Every other database copies this one: Ubuntu takes about a day, and OSV can take weeks. A
record is written by whoever assigned the CVE, usually the project or its security team,
and says which versions are affected.

The list is kept on GitHub, with a file of each day's changes that is replaced every hour.
Only those of the last few days are read, so `SourceResult.oldest` records how far back
they go. Without that, whatever was found before would look withdrawn.
"""

import json
import logging
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, time, timedelta
from functools import partial
from io import BytesIO
from zipfile import ZipFile

import requests

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult, osv
from vulnfeed.sources.http import get_with_retries
from vulnfeed.sources.rss import RATINGS, SEVERITIES

log = logging.getLogger("vulnfeed")

LABEL_PREFIX = "cve:"

CHANGES_URL = "https://github.com/CVEProject/cvelistV5/releases/download/{release}/{filename}"
RECORD_URL = "https://www.cve.org/CVERecord?id="

# How many days of changes to read, today included. One would do if no run ever failed.
DAYS = 5

# Old records change all the time, and that is not news.
MAX_AGE = timedelta(days=90)

# What some authors write where there is nothing to say.
NO_TEXT = {"", "none", "n/a"}

# What stands for "from the first version on" where a version should be.
NO_VERSION = {"", "0", "0.0", "0.0.0", "*", "-", "n/a", "unspecified", "unknown"}


def _fetch_changes(day: date, last_hour: int | None = None) -> bytes | None:
    """The latest file of everything that changed on a day, or None if there is none.

    `last_hour` is for today. Each file has its hour in the name, and some are missing.
    """
    names = [] if last_hour is not None else [("at_end_of_day", "at_end_of_day")]
    for hour in range(23 if last_hour is None else last_hour, -1, -1):
        names.append((f"{hour:02}00Z", f"at_{hour:02}00Z"))

    for release, file in names:
        url = CHANGES_URL.format(
            release=f"cve_{day}_{release}", filename=f"{day}_delta_CVEs_{file}.zip"
        )
        try:
            return get_with_retries(url, headers={}).content
        except requests.HTTPError as exc:
            if exc.response.status_code != 404:
                raise
    return None


def fetch_records(now: datetime, is_wanted: Callable[[dict], bool]) -> tuple[list[dict], datetime]:
    """The records that changed lately, and the time since when none is missing."""
    found: list[dict] = []
    seen: set[str] = set()
    oldest = None

    for days_ago in range(DAYS):
        day = now.date() - timedelta(days=days_ago)
        content = _fetch_changes(day, None if days_ago else now.hour)
        if content is None:
            if days_ago:
                # Anything from before this could be missing for that reason alone.
                break
            # The first file of the day comes half an hour after midnight.
            continue
        with ZipFile(BytesIO(content)) as archive:
            # A later day's version of the same record has been read already.
            for filename in set(archive.namelist()) - seen:
                seen.add(filename)
                record = json.loads(archive.read(filename))
                # There can be 10,000 a day, which would not fit in memory.
                if is_wanted(record):
                    found.append(record)
        oldest = datetime.combine(day, time.min, UTC)

    if oldest is None:
        raise ValueError("the CVE list has no files for the last few days")
    return found, oldest


def _plain(name: str | None) -> str:
    """A name as it is compared, in which `argo-cd` and `Argo CD` are the same."""
    wildcard = "/*" if osv.is_wildcard(name or "") else ""
    return re.sub(r"[\W_]+", "", name or "").lower() + wildcard


def _product(affected: dict) -> str:
    return affected.get("product") or affected.get("packageName") or ""


def _names(affected: dict) -> set[str]:
    """Everything that a product can go by in the config."""
    maker, product = _plain(affected.get("vendor")), _plain(_product(affected))
    return {product, maker + product, f"{maker}/*"}


def _affected(record: dict, wanted: set[str]) -> list[dict]:
    """What a record says about certain products. It can cover other software too."""
    listed = record["containers"]["cna"].get("affected") or []
    return [affected for affected in listed if wanted & _names(affected)]


def _is_recent(record: dict, now: datetime) -> bool:
    published = record["cveMetadata"].get("datePublished") or ""
    # The shortest form there is, with which the others can be compared as text.
    return published[:10] >= f"{now - MAX_AGE:%Y-%m-%d}"


def _version_range(version: dict) -> dict | None:
    """One of a record's entries for affected versions, in the shape GitHub's have."""
    first, fixed = version.get("version") or "", version.get("lessThan")
    last = version.get("lessThanOrEqual")
    if not fixed and not last:
        # A single version, or a range in words.
        known = first.lower() not in NO_VERSION
        return {"vulnerable_version_range": first, "patched_versions": None} if known else None

    limits = [] if first.lower() in NO_VERSION else [f">= {first}"]
    fixed = None if fixed == "*" else fixed
    if fixed:
        limits.append(f"< {fixed}")
    elif last and last != "*":
        limits.append(f"<= {last}")
    return {
        "vulnerable_version_range": ", ".join(limits) or "all versions",
        "patched_versions": fixed,
    }


def _versions(affected: list[dict], with_names: bool) -> list[dict]:
    """The affected versions of each product, latest release first."""
    found: list[dict] = []
    for product in affected:
        package = {"package": {"name": _product(product)}} if with_names else {}
        for version in product.get("versions") or []:
            entry = _version_range(version) if version.get("status") == "affected" else None
            # Editions of a product are listed one by one, often with the same versions.
            if entry and package | entry not in found:
                found.append(package | entry)
    return sorted(found, key=osv.last_version, reverse=True)


def _cvss(record: dict) -> dict | None:
    """The author's worst score, or else the worst of those that others have added."""
    containers = record["containers"]
    for container in (containers["cna"], *(containers.get("adp") or [])):
        scores = [
            {"score": float(cvss["baseScore"]), "vector_string": cvss.get("vectorString")}
            for metric in container.get("metrics") or []
            for version, cvss in metric.items()
            # Version 2 has another scale.
            if version.startswith(("cvssV3", "cvssV4")) and cvss.get("baseScore") is not None
        ]
        if scores:
            return max(scores, key=lambda cvss: cvss["score"])
    return None


def _rating_in_words(record: dict) -> str | None:
    """The rating of authors that use their own, as Apache does."""
    for metric in record["containers"]["cna"].get("metrics") or []:
        content = (metric.get("other") or {}).get("content") or {}
        rating = content.get("text") or content.get("value")
        if str(rating).lower() in RATINGS:
            return RATINGS[str(rating).lower()]
    return None


def _in_english(texts: list[dict] | None) -> str:
    """One of a record's texts, which can be in several languages."""
    found = [
        (text.get("value") or "").strip()
        for text in texts or []
        if (text.get("lang") or "en").lower().startswith("en")
    ]
    return "\n\n".join(text for text in found if text.lower().strip(".") not in NO_TEXT)


def _best_link(record: dict) -> str:
    """The project's own announcement if the record links to one, or else the record itself."""
    references = [
        reference
        for reference in record["containers"]["cna"].get("references") or []
        if (reference.get("url") or "").startswith("https://")
    ]
    for is_wanted in (
        lambda reference: "vendor-advisory" in (reference.get("tags") or []),
        lambda reference: osv.ADVISORY_LINK.match(reference["url"]),
        # Release notes, or a forum post such as Moodle's.
        lambda reference: re.search(r"release|/discuss", reference["url"]),
        # Any other link is only telling if it is alone. GitLab's issues are often private.
        lambda reference: len(references) == 1 and "/work_items/" not in reference["url"],
    ):
        if found := next(filter(is_wanted, references), None):
            return found["url"]
    return f"{RECORD_URL}{record['cveMetadata']['cveId']}"


def normalise(record: dict, label: str, product: str) -> dict:
    """Bring a CVE record into the shared advisory shape."""
    cna, metadata = record["containers"]["cna"], record["cveMetadata"]
    cve_id = metadata["cveId"]
    affected = _affected(record, {_plain(product)})

    text = _in_english(cna.get("descriptions"))
    description = [text]
    for heading, field in (("Solution", "solutions"), ("Workaround", "workarounds")):
        if advice := _in_english(cna.get(field)):
            description.append(f"#### {heading}\n\n{advice}")

    # A wildcard leaves it open which product this is about.
    names = sorted({_product(entry) for entry in affected}) if osv.is_wildcard(product) else []
    title = cna.get("title") or ""
    unnamed = [name for name in names if name.lower() not in title.lower()]
    summary = osv.title_of(
        {"id": cve_id, "summary": title, "details": text},
        ", ".join(names) if len(unnamed) == len(names) else None,
    )

    link = _best_link(record)
    repository = osv.ADVISORY_LINK.match(link)

    # The two can differ a lot, and either could be the one that got it wrong.
    cvss = _cvss(record)
    ratings = {osv.rating_of(cvss), _rating_in_words(record)}

    return {
        "ghsa_id": cve_id,
        "cve_id": cve_id,
        "html_url": link,
        "summary": summary,
        "description": "\n\n".join(filter(None, description)),
        "severity": next((rating for rating in SEVERITIES if rating in ratings), None),
        "published_at": metadata.get("datePublished"),
        "cvss": cvss,
        "cwes": [
            {"cwe_id": problem["cweId"]}
            for problem_type in cna.get("problemTypes") or []
            for problem in problem_type.get("descriptions") or []
            if problem.get("cweId")
        ],
        "vulnerabilities": _versions(affected, with_names=bool(names)),
        "repo": label,
        "published_by": repository["repo"].lower() if repository else None,
    }


def fetch_advisories(feed_config: dict, token: str | None = None) -> SourceResult:
    """Find every product in one `source: cve` config entry. The list needs no token."""
    result = SourceResult()

    products = {}
    for entry in entries(feed_config, "products"):
        product = str(entry or "")
        if _plain(product).strip("/*"):
            products[f"{LABEL_PREFIX}{product}"] = product
        else:
            log.error("Skipping cve entry: product %r has no words to match", product)
            result.failed.append(f"cve product {product!r}")
    if not products:
        return result

    now = datetime.now(UTC)
    names = {_plain(product) for product in products.values()}

    def is_wanted(record: dict) -> bool:
        return (
            record["cveMetadata"].get("state") == "PUBLISHED"
            and _is_recent(record, now)
            and bool(_affected(record, names))
        )

    try:
        records, oldest = fetch_records(now, is_wanted)
    except Exception as exc:
        for label in products:
            result.record_failure(label, exc)
        return result

    for label, product in products.items():
        try:
            matching = [record for record in records if _affected(record, {_plain(product)})]
            to_advisory = partial(normalise, product=product)
            advisories = result.normalise_all(label, matching, to_advisory)
        except Exception as exc:
            result.record_failure(label, exc)
            continue

        # Few products have a new CVE every week, so finding nothing is not worth a warning.
        result.oldest[label] = oldest
        result.record_success(label, advisories)

    return result
