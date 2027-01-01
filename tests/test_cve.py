"""Tests for the source that reads the CVE Program's own list."""

import json
from datetime import UTC, date, datetime, timedelta
from email.utils import format_datetime
from io import BytesIO
from unittest.mock import Mock, patch
from zipfile import ZipFile

import pytest
import requests

from vulnfeed.advisory import affected_packages
from vulnfeed.aggregate import deduplicate_advisories
from vulnfeed.feed import read_published_advisories
from vulnfeed.notifications import Settings, advisories_to_announce
from vulnfeed.run import main
from vulnfeed.sources import cve

V3_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
ADVISORY_URL = "https://github.com/Owner/Repo/security/advisories/GHSA-aaaa-aaaa-aaaa"
NOON = datetime(2027, 1, 1, 12, 47, tzinfo=UTC)


def days_ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.123Z")


def score(value: float, version: str = "cvssV3_1") -> dict:
    return {"format": "CVSS", version: {"baseScore": value, "vectorString": V3_CRITICAL}}


def record(number: int = 1, product: str | None = "App", days: float = 0.01, **cna) -> dict:
    cve_id = f"CVE-2026-{number}"
    return {
        "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "datePublished": days_ago(days)},
        "containers": {
            "cna": {
                "title": f"Title of {cve_id}",
                "descriptions": [{"lang": "en", "value": f"Details of {cve_id}."}],
                "affected": [affected(product)],
                "metrics": [score(9.8)],
                "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": "CWE-287"}]}],
                "references": [{"url": "https://example.com/a"}, {"url": "https://example.com/b"}],
            }
            | cna
        },
    }


def affected(product: str | None = "App", vendor: str | None = "Owner", **extra) -> dict:
    version = {"version": "1.0", "lessThan": "1.5", "status": "affected", "versionType": "semver"}
    return {"vendor": vendor, "product": product, "versions": [version]} | extra


class FakeList:
    """The daily files of changes on GitHub, where a wrong name is a 404."""

    def __init__(self) -> None:
        self.files: dict[str, bytes | Exception] = {}
        self.calls: list[tuple] = []

    def add(self, release: str, *records: dict) -> None:
        """Put records in a file, such as that of `2027-01-01_1200Z`."""
        buffer = BytesIO()
        with ZipFile(buffer, "w") as archive:
            for entry in records:
                name = f"deltaCves/{entry['cveMetadata']['cveId']}.json"
                archive.writestr(name, json.dumps(entry))
        day, _, time = release.partition("_")
        filename = f"{day}_delta_CVEs_at_{time.removeprefix('at_')}.zip"
        self.files[f"{RELEASES}/cve_{release}/{filename}"] = buffer.getvalue()

    def today(self, *records: dict) -> None:
        self.add(f"{datetime.now(UTC):%Y-%m-%d}_0000Z", *records)

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        found = self.files.get(url)
        if isinstance(found, Exception):
            raise found
        response = Mock(status_code=200 if found else 404, headers={}, content=found)
        if not found:
            response.raise_for_status.side_effect = requests.HTTPError(response=response)
        return response


RELEASES = "https://github.com/CVEProject/cvelistV5/releases/download"


@pytest.fixture
def cves():
    fake = FakeList()
    with (
        patch("vulnfeed.sources.http.requests.get", side_effect=fake.get),
        patch("vulnfeed.sources.http.time.sleep"),
    ):
        yield fake


def fetch(*products, **kwargs):
    return cve.fetch_advisories({"source": "cve", "products": list(products)}, **kwargs)


def fetch_one(cves, entry: dict, product: str = "App") -> dict:
    cves.today(entry)
    (advisory,) = fetch(product).advisories
    return advisory


def test_a_record_is_normalised(cves) -> None:
    entry = record(solutions=[{"lang": "en", "value": "Upgrade to 1.5."}])
    entry["cveMetadata"]["datePublished"] = published = days_ago(0)

    assert fetch_one(cves, entry) == {
        "ghsa_id": "CVE-2026-1",
        "cve_id": "CVE-2026-1",
        "html_url": "https://www.cve.org/CVERecord?id=CVE-2026-1",
        "summary": "Title of CVE-2026-1",
        "description": "Details of CVE-2026-1.\n\n#### Solution\n\nUpgrade to 1.5.",
        "severity": "critical",
        "published_at": published,
        "cvss": {"score": 9.8, "vector_string": V3_CRITICAL},
        "cwes": [{"cwe_id": "CWE-287"}],
        "vulnerabilities": [
            {"vulnerable_version_range": ">= 1.0, < 1.5", "patched_versions": "1.5"}
        ],
        "repo": "cve:App",
        "published_by": None,
    }


@pytest.mark.parametrize(
    ("wanted", "vendor", "product", "matches"),
    [
        ("argo-cd", "Argo Project", "Argo CD", True),
        ("Apache HTTP Server", "Apache Software Foundation", "Apache HTTP Server", True),
        # With the maker, for a name that says little by itself.
        ("nodejs node", "nodejs", "node", True),
        ("nodejs node", "Someone", "node", False),
        ("MariaDB Server", "MariaDB", "server", True),
        # Only the whole name counts, as plugins are named after what they are for.
        ("Jenkins", "Jenkins Project", "Jenkins Git Plugin", False),
        ("PostgreSQL", "n/a", "PostgreSQL", True),
        ("GitLab", None, None, False),
        # Everything by one maker, and nothing that is only named after it.
        ("Kubernetes/*", "Kubernetes", "kube-apiserver", True),
        ("Kubernetes/*", "HAProxy", "Kubernetes Ingress Controller", False),
        ("Kubernetes/*", None, "Kubernetes", False),
    ],
)
def test_products_match_by_their_full_name(cves, wanted, vendor, product, matches) -> None:
    cves.today(record(affected=[affected(product, vendor)]))

    assert bool(fetch(wanted).advisories) == matches


def test_a_package_stands_in_for_a_product_without_a_name(cves) -> None:
    """Moodle's CVEs are assigned by Fedora, which only names the package."""
    entry = record(affected=[affected(None, None, packageName="moodle")])

    assert fetch_one(cves, entry, "Moodle")["cve_id"] == "CVE-2026-1"


def test_only_the_versions_of_the_product_itself_are_given(cves) -> None:
    other = affected("Other", versions=[{"version": "7", "status": "affected"}])

    assert affected_packages(fetch_one(cves, record(affected=[other, affected()]))) == [
        ">= 1.0, < 1.5 (patched: 1.5)"
    ]


def test_a_wildcard_says_which_product_it_is_about(cves) -> None:
    parts = [affected("client"), affected("server")]
    cves.today(record(1, affected=parts), record(2, affected=parts, title="A flaw in the Client"))
    unnamed, named = sorted(fetch("Owner/*").advisories, key=lambda found: found["cve_id"])

    assert unnamed["summary"] == "client, server: Title of CVE-2026-1"
    assert named["summary"] == "A flaw in the Client"
    assert affected_packages(named) == [
        "client >= 1.0, < 1.5 (patched: 1.5)",
        "server >= 1.0, < 1.5 (patched: 1.5)",
    ]


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ({"version": "0", "lessThan": "2.1"}, ["< 2.1 (patched: 2.1)"]),
        ({"version": "2.4.17", "lessThanOrEqual": "2.4.71"}, [">= 2.4.17, <= 2.4.71"]),
        # nginx's older branches, which get no fix.
        ({"version": "1.9.5", "lessThan": "*"}, [">= 1.9.5"]),
        ({"version": "0", "lessThanOrEqual": "*"}, ["all versions"]),
        ({"version": "12.4.0"}, ["12.4.0"]),
        # Whole ranges, as written by GitHub and by Oracle.
        ({"version": ">= 7.5.0, < 7.5.3"}, [">= 7.5.0, < 7.5.3"]),
        ({"version": "8.4.0-8.4.13"}, ["8.4.0-8.4.13"]),
        ({"version": "n/a"}, []),
        ({"version": "1.5", "status": "unaffected"}, []),
    ],
)
def test_versions_are_read_in_every_form(cves, version, expected) -> None:
    entry = record(affected=[affected(versions=[{"status": "affected"} | version])])

    assert affected_packages(fetch_one(cves, entry)) == expected


def test_versions_are_listed_once_with_the_latest_first(cves) -> None:
    versions = [
        {"version": "9.0", "lessThan": "9.0.9", "status": "affected"},
        {"version": "10.0", "lessThan": "10.0.2", "status": "affected"},
    ]
    editions = [affected(versions=versions), affected("app", versions=versions)]

    assert affected_packages(fetch_one(cves, record(affected=editions))) == [
        ">= 10.0, < 10.0.2 (patched: 10.0.2)",
        ">= 9.0, < 9.0.9 (patched: 9.0.9)",
    ]


def in_words(rating: str, key: str = "text") -> dict:
    return {"other": {"type": "Textual description of severity", "content": {key: rating}}}


@pytest.mark.parametrize(
    ("own", "added", "severity", "points"),
    [
        ([score(9.3, "cvssV4_0"), score(7.5)], [score(5.0)], "critical", 9.3),
        # CISA fills in a score when the author gave none.
        ([], [score(7.5)], "high", 7.5),
        ([in_words("moderate")], [], "medium", None),
        ([in_words("Important", "value")], [], "high", None),
        # Apache called this critical, and CISA gave it 8.1. The next was the other way round.
        ([in_words("critical")], [score(8.1)], "critical", 8.1),
        ([in_words("important")], [score(9.8)], "critical", 9.8),
        # Version 2 has no critical.
        ([score(10.0, "cvssV2_0")], [], None, None),
        ([in_words("who knows")], [], None, None),
    ],
)
def test_the_worst_rating_counts(cves, own, added, severity, points) -> None:
    entry = record(metrics=own)
    entry["containers"]["adp"] = [{"title": "CVE Program Container"}, {"metrics": added}]
    advisory = fetch_one(cves, entry)

    assert advisory["severity"] == severity
    assert (advisory["cvss"] or {}).get("score") == points


@pytest.mark.parametrize(
    ("references", "expected"),
    [
        (
            [{"url": ADVISORY_URL}, {"url": "https://x.org/1", "tags": ["vendor-advisory"]}],
            "https://x.org/1",
        ),
        ([{"url": "https://x.org/releases/2"}, {"url": ADVISORY_URL}], ADVISORY_URL),
        (
            [{"url": "https://x.org/1"}, {"url": "https://x.org/releases/2"}],
            "https://x.org/releases/2",
        ),
        ([{"url": "https://x.org/1"}], "https://x.org/1"),
        ([{"url": "https://x.org/1"}, {"url": "https://x.org/2"}], None),
        ([{"url": "javascript:alert(1)", "tags": ["vendor-advisory"]}], None),
        (None, None),
    ],
)
def test_the_link_is_to_the_projects_own_page_if_it_has_one(cves, references, expected) -> None:
    advisory = fetch_one(cves, record(references=references))

    assert advisory["html_url"] == expected or expected is None
    assert expected or advisory["html_url"] == "https://www.cve.org/CVERecord?id=CVE-2026-1"
    assert advisory["published_by"] == ("owner/repo" if expected == ADVISORY_URL else None)


def test_only_what_is_in_english_and_says_something_is_kept(cves) -> None:
    advisory = fetch_one(
        cves,
        record(
            title=None,
            descriptions=[
                {"lang": "es", "value": "Detalles."},
                {"lang": "en-US", "value": "Text."},
            ],
            workarounds=[{"lang": "en", "value": "None."}],
            solutions=None,
        ),
    )

    assert advisory["description"] == advisory["summary"] == "Text."


def read(now: datetime = NOON) -> tuple[list[str], str]:
    records, oldest = cve.fetch_records(now, lambda _: True)
    return sorted(entry["containers"]["cna"]["title"] for entry in records), f"{oldest:%m-%d %H:%M}"


def test_the_latest_file_of_each_day_is_read(cves) -> None:
    """Some hours have none, and a day's last one has another kind of name."""
    cves.add("2027-01-01_1000Z", record(1, title="too early"))
    cves.add("2027-01-01_1100Z", record(1, title="today"))
    cves.add("2026-12-31_at_end_of_day", record(1, title="out of date"), record(2, title="before"))
    # Without its final file, the last of the hourly ones has nearly everything.
    cves.add("2026-12-30_2200Z", record(3, title="the day before that"))

    assert read() == (["before", "the day before that", "today"], "12-30 00:00")
    read_today = [url for url, _ in cves.calls if "2027-01-01" in url]
    assert read_today == [
        f"{RELEASES}/cve_2027-01-01_{hour}00Z/2027-01-01_delta_CVEs_at_{hour}00Z.zip"
        for hour in (12, 11)
    ]


def test_a_day_without_a_file_is_as_far_back_as_it_goes(cves) -> None:
    """Otherwise everything that was published on that day would look withdrawn."""
    cves.add("2027-01-01_1200Z", record(1, title="today"))
    cves.add("2026-12-30_at_end_of_day", record(2, title="before the gap"))

    assert read() == (["today"], "01-01 00:00")


def test_the_first_file_of_the_day_can_be_still_to_come(cves) -> None:
    just_after_midnight = datetime(2027, 1, 1, 0, 10, tzinfo=UTC)
    cves.add("2026-12-31_2300Z", record(1, title="yesterday"))

    assert read(just_after_midnight) == (["yesterday"], "12-31 00:00")


def test_it_goes_back_a_few_days_and_no_further(cves) -> None:
    for days in range(1, 20):
        day = date(2027, 1, 1) - timedelta(days=days)
        cves.add(f"{day}_at_end_of_day", record(days, title=str(day)))

    found, oldest = read()
    assert (len(found), oldest) == (cve.DAYS - 1, "12-28 00:00")


def test_rejected_and_old_records_are_left_out(cves) -> None:
    rejected = record(1)
    rejected["cveMetadata"]["state"] = "REJECTED"
    cves.today(rejected, record(2, days=400), record(3, days=30))

    assert [found["cve_id"] for found in fetch("App").advisories] == ["CVE-2026-3"]


def test_a_malformed_record_does_not_cost_the_others(cves) -> None:
    broken = record(1, metrics=[{"cvssV3_1": {"baseScore": "high"}}])
    cves.today(broken, record(2))
    result = fetch("App")

    assert [found["cve_id"] for found in result.advisories] == ["CVE-2026-2"]
    assert "Left out 1 of 2 records from cve:App" in result.warnings[0]


def test_finding_nothing_is_normal(cves) -> None:
    cves.today(record())
    result = fetch("Quiet")

    assert (result.advisories, result.warnings, result.failed) == ([], [], [])
    assert result.succeeded == ["cve:Quiet"]


@pytest.mark.parametrize("product", ["", "/*", "!!", None])
def test_an_entry_without_a_name_is_refused(cves, product) -> None:
    cves.today(record(affected=[affected("", "")]), record(2))
    result = fetch(product, "App")

    assert [found["cve_id"] for found in result.advisories] == ["CVE-2026-2"]
    assert len(result.failed) == 1


@pytest.mark.parametrize(
    "problem",
    [
        requests.ConnectionError("down"),
        # Only a 404 means that there is no such file.
        requests.HTTPError("403", response=Mock(status_code=403)),
        b"<html>",
        None,
    ],
)
def test_every_product_fails_when_the_list_cannot_be_read(cves, problem) -> None:
    if problem:
        for hour in range(24):
            cves.add(f"{datetime.now(UTC):%Y-%m-%d}_{hour:02}00Z")
        cves.files = dict.fromkeys(cves.files, problem)
        # Going by this one alone would hide that today's is missing.
        cves.add(f"{datetime.now(UTC) - timedelta(days=1):%Y-%m-%d}_at_end_of_day", record())

    result = fetch("App", "Other")

    assert result.failed == ["cve:App", "cve:Other"]
    assert (result.succeeded, result.oldest) == ([], {})


def test_the_github_token_is_not_sent(cves) -> None:
    """The list is public, and the token is for this repository."""
    cves.today(record())
    fetch("App", token="ghp_secret")

    assert cves.calls
    assert "ghp_secret" not in repr(cves.calls)


@pytest.fixture
def run(tmp_path, cves):
    def _run(*records: dict, products: str = "[App]") -> dict[str, dict]:
        config = tmp_path / "config.yaml"
        config.write_text(f"feeds:\n  - source: cve\n    products: {products}\n")
        cves.files.clear()
        cves.today(*records)
        assert main(str(config), str(tmp_path / "feed.xml")) == 0
        published = read_published_advisories(str(tmp_path / "feed.xml")) or []
        return {item["cve_id"]: item for item in published}

    return _run


def test_what_was_found_earlier_stays_published(run) -> None:
    """Only the last days are read, so anything older has to come from the feed."""
    run(record(1, days=3), record(2, days=0))
    found = run(record(3, days=0))

    # The second was published today and is gone from today's list, so it was withdrawn.
    assert set(found) == {"CVE-2026-1", "CVE-2026-3"}
    assert found["CVE-2026-1"]["repo"] == "cve:App"


def test_a_new_rating_for_an_older_cve_replaces_what_was_published(run) -> None:
    unrated = record(1, days=3, metrics=[])
    assert run(unrated)["CVE-2026-1"]["severity"] == "unknown"

    assert run(record(1, days=3))["CVE-2026-1"]["severity"] == "critical"


def test_what_it_added_to_an_advisory_stays_once_it_is_no_longer_read(tmp_path, cves) -> None:
    """The project's own feed goes back for months, and the list for a few days."""
    config, output = tmp_path / "config.yaml", str(tmp_path / "feed.xml")
    config.write_text(
        "feeds:\n  - source: rss\n    feeds: [{name: App, url: 'https://x.org/rss'}]\n"
        "  - source: cve\n    products: [App]\n"
    )
    # The second shows that the feed goes further back than the first.
    items = "".join(
        f"<item><title>{title}</title><link>https://x.org/{days}</link>"
        f"<pubDate>{format_datetime(datetime.now(UTC) - timedelta(days=days))}</pubDate></item>"
        for title, days in (("CVE-2026-1111: In their words", 9), ("An older one", 99))
    )
    cves.files["https://x.org/rss"] = f"<rss><channel>{items}</channel></rss>".encode()

    found = []
    for records in ([record(1111, days=8)], [record(2222)]):
        cves.today(*records)
        assert main(str(config), output) == 0
        published = read_published_advisories(output) or []
        found.append(next(item for item in published if item["cve_id"] == "CVE-2026-1111"))

    assert found[0]["repo"] == "rss:App"
    assert found[0]["severity"] == "critical"
    assert affected_packages(found[0]) == [">= 1.0, < 1.5 (patched: 1.5)"]
    assert found[1] == found[0]


def test_one_cve_in_two_products_is_one_item(run) -> None:
    both = record(affected=[affected("App"), affected("App Pro")])

    assert len(run(both, products="[App, App Pro]")) == 1


def listed(**extra) -> dict:
    """A copy from the CVE list as the aggregator gets it."""
    return {
        "ghsa_id": "CVE-2026-1",
        "cve_id": "CVE-2026-1",
        "html_url": "https://www.cve.org/CVERecord?id=CVE-2026-1",
        "summary": "From the list",
        "description": "Details.",
        "severity": "critical",
        "published_at": days_ago(2),
        "vulnerabilities": [{"vulnerable_version_range": "< 2"}],
        "repo": "cve:App",
    } | extra


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(
    ("other", "kept"),
    [
        # OSV's has the same text without the title, and no more than the day it arrived.
        ({"repo": "osv:Ubuntu:app", "published_at": days_ago(3)}, "From the list"),
        ({"repo": "osv:owner/app"}, "From the list"),
        ({"repo": "rss:App"}, "Other"),
        ({"repo": "owner/app", "ghsa_id": "GHSA-1"}, "Other"),
        ({"repo": "npm:app", "ghsa_id": "GHSA-1"}, "Other"),
    ],
)
def test_it_comes_after_the_projects_own_copy_and_before_osvs(other, kept, reverse) -> None:
    copies = [listed(), listed(summary="Other", vulnerabilities=[]) | other]
    (merged,) = deduplicate_advisories(copies[::-1] if reverse else copies)

    assert merged["summary"] == kept
    # Whichever it is, the versions in the list are added to it.
    assert merged["vulnerabilities"] == [{"vulnerable_version_range": "< 2"}]
    assert advisories_to_announce([merged], [listed()], Settings("critical")) == []


def test_a_rating_from_elsewhere_fills_in_for_one_that_was_unknown() -> None:
    """The record is no longer read by then, so it is the published one that is kept."""
    published = listed(severity="unknown", published_description="<p>Details.</p>")
    (merged,) = deduplicate_advisories([published, listed(repo="osv:Ubuntu:app", severity="high")])

    assert (merged["repo"], merged["severity"]) == ("cve:App", "high")
