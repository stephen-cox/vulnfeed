"""Tests for the OSV.dev source, and for merging its CVEs with other copies."""

import json
from datetime import UTC, datetime, timedelta
from io import BytesIO
from unittest.mock import Mock, patch
from zipfile import ZipFile

import pytest
import requests
import yaml

from vulnfeed.aggregate import deduplicate_advisories
from vulnfeed.feed import read_published_advisories
from vulnfeed.notifications import Settings, advisories_to_announce
from vulnfeed.run import main
from vulnfeed.sources import osv

V3_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V4_MEDIUM = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
ADVISORY_URL = "https://github.com/Owner/Repo/security/advisories/"


def days_ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def vulnerability(cve: str = "CVE-2026-1", alias: str | None = None, **extra) -> dict:
    """An OSV record. With `alias`, one for an advisory the project published itself."""
    record = {
        "id": cve,
        "summary": f"Summary of {cve}",
        "details": f"Details of {cve}.",
        "published": days_ago(2),
        "severity": [{"type": "CVSS_V3", "score": V3_CRITICAL}],
        "database_specific": {"cwe_ids": ["CWE-287"]},
        "references": [{"type": "WEB", "url": "https://example.com/report"}],
    }
    if alias:
        record["aliases"] = ["BIT-repo-2026-1", alias]
        record["references"] = [{"type": "ADVISORY", "url": ADVISORY_URL + alias}]
    return record | extra


def repo_advisory(ghsa_id: str = "GHSA-aaaa-aaaa-aaaa", days: float = 3, **extra) -> dict:
    return {
        "ghsa_id": ghsa_id,
        "html_url": ADVISORY_URL + ghsa_id,
        "summary": f"Summary of {ghsa_id}",
        "description": "## Impact\n\nThe project's own words.",
        "severity": "low",
        "published_at": days_ago(days),
        "cvss": {"score": None, "vector_string": None},
        "cwes": [],
    } | extra


def drupal_record(**extra) -> dict:
    """One the Drupal security team wrote: no summary, no severity, and out first."""
    return {
        "id": "DRUPAL-CORE-2026-1",
        "aliases": ["CVE-2026-1"],
        "details": "***Update:** seen in `use`.* The [JSON:API](https://example.com) module leaks.",
        "published": days_ago(20),
        "references": [{"type": "WEB", "url": "https://www.drupal.org/sa-core-2026-1"}],
    } | extra


def bitnami_record(number: int = 1, **extra) -> dict:
    """Bitnami's copy of a CVE. It comes later, and is rated for each package."""
    return {
        "id": f"BIT-app-2026-{number}",
        "aliases": [f"CVE-2026-{number}"],
        "summary": f"App flaw {number}",
        "details": "An attacker can read memory.",
        "published": days_ago(1),
        "database_specific": {"severity": "Critical"},
        "affected": [
            {
                "package": {"ecosystem": "Bitnami", "name": "app"},
                "severity": [{"type": "CVSS_V3", "score": V3_CRITICAL}],
            }
        ],
        "references": [{"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1"}],
    } | extra


def debian_record(number: int = 1, **extra) -> dict:
    """Debian's copy of a CVE, which names it only as `upstream`."""
    return {
        "id": f"DEBIAN-CVE-2026-{number}",
        "upstream": [f"CVE-2026-{number}"],
        "details": "App before 2.0 has a use-after-free.",
        "published": days_ago(2),
        "severity": [{"type": "CVSS_V3", "score": V3_CRITICAL}],
        "references": [{"type": "ADVISORY", "url": "https://security-tracker.debian.org/x"}],
    } | extra


class FakeOSV:
    """Answers queries as api.osv.dev does, including `{}` for an unknown name."""

    def __init__(self, page_size: int = 1000) -> None:
        self.repos: dict[str, list[dict]] = {}
        self.page_size = page_size
        self.calls: list[dict] = []
        self.exports: dict[str, list[dict]] = {}

    def get(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        ecosystem = url.removesuffix("/all.zip").rpartition("/")[2]
        if ecosystem not in self.exports:
            raise requests.HTTPError("404")
        buffer = BytesIO()
        with ZipFile(buffer, "w") as archive:
            for record in self.exports[ecosystem]:
                archive.writestr(f"{record['id']}.json", json.dumps(record))
        return Mock(status_code=200, headers={}, content=buffer.getvalue())

    def post(self, url, json=None, **kwargs):
        self.calls.append({"url": url, "json": json, **kwargs})
        found = self.repos.get(json["package"]["name"], [])
        if isinstance(found, Exception):
            raise found
        start = int(json.get("page_token") or 0)
        end = start + self.page_size
        body: dict = {"vulns": found[start:end]} if found else {}
        if end < len(found):
            body["next_page_token"] = str(end)
        return Mock(status_code=200, headers={}, json=lambda: body)


@pytest.fixture
def api():
    fake = FakeOSV()
    with (
        patch("vulnfeed.sources.http.requests.post", side_effect=fake.post),
        patch("vulnfeed.sources.http.requests.get", side_effect=fake.get),
        patch("vulnfeed.sources.http.time.sleep"),
    ):
        yield fake


def fetch(*repos, **kwargs):
    return osv.fetch_advisories({"source": "osv", "repos": list(repos)}, **kwargs)


def test_capitalised_names_match(api) -> None:
    """OSV stores names in lower case and answers any other case with nothing."""
    api.repos["https://github.com/owner/repo"] = [vulnerability()]

    result = fetch("Owner/Repo")

    assert [a["cve_id"] for a in result.advisories] == ["CVE-2026-1"]
    assert result.advisories[0]["repo"] == "osv:Owner/Repo"
    assert result.succeeded == ["osv:Owner/Repo"]


@pytest.mark.parametrize(
    "entry", ["https://gitlab.com/Group/Repo", "https://gitlab.com/Group/Repo/"]
)
def test_a_repository_elsewhere_is_given_by_its_url(api, entry) -> None:
    api.repos["https://gitlab.com/group/repo"] = [vulnerability()]

    result = fetch(entry)

    assert [a["repo"] for a in result.advisories] == ["osv:gitlab.com/Group/Repo"]
    assert result.succeeded == ["osv:gitlab.com/Group/Repo"]


def test_an_entry_that_is_not_text_does_not_stop_the_others(api) -> None:
    api.repos["https://github.com/owner/repo"] = [vulnerability()]

    result = fetch(None, "owner/repo")

    assert result.failed == ["osv:None"]
    assert len(result.advisories) == 1


def test_a_package_is_searched_by_ecosystem_and_name(api) -> None:
    api.repos["Vendor/Widget"] = [vulnerability()]
    package = {"ecosystem": "Packagist", "name": "Vendor/Widget"}

    result = osv.fetch_advisories({"source": "osv", "packages": [package]})

    assert api.calls[0]["json"] == {"package": package}
    assert [a["repo"] for a in result.advisories] == ["osv:Packagist:Vendor/Widget"]


def module_record(module: str, number: int, **extra) -> dict:
    return (
        drupal_record(
            id=f"DRUPAL-CONTRIB-2026-{number}",
            aliases=[f"CVE-2026-{number}"],
            details="This module does things.",
            affected=[{"package": {"ecosystem": "Packagist:x", "name": module}}],
        )
        | extra
    )


def fetch_packages(*names, **kwargs):
    packages = [{"ecosystem": "Packagist", "name": name} for name in names]
    return osv.fetch_advisories({"source": "osv", "packages": packages}, **kwargs)


def test_a_wildcard_matches_every_package_that_starts_the_same_way(api) -> None:
    api.exports["Packagist"] = [
        module_record("drupal/key_auth", 1),
        module_record("drupal/webform", 2, summary="Webform leaks"),
        module_record("other/drupal", 3, details="Mentions drupal/ in passing."),
        module_record("x", 4, details="drupal/", affected=[{"ranges": []}]),
    ]

    result = fetch_packages("drupal/*", token="ghp_secret")

    assert [(a["ghsa_id"], a["summary"]) for a in result.advisories] == [
        ("DRUPAL-CONTRIB-2026-1", "drupal/key_auth: This module does things."),
        ("DRUPAL-CONTRIB-2026-2", "drupal/webform: Webform leaks"),
    ]
    assert {a["repo"] for a in result.advisories} == {"osv:Packagist:drupal/*"}
    assert "ghp_secret" not in repr(api.calls)


@pytest.mark.parametrize("names", [("drupal/core", "drupal/*"), ("drupal/*", "drupal/core")])
def test_a_package_with_its_own_entry_is_left_out_of_a_wildcard(api, names) -> None:
    both = [{"package": {"name": "drupal/core"}}, {"package": {"name": "drupal/drupal"}}]
    core = drupal_record(affected=both)
    api.repos["drupal/core"] = [core]
    api.exports["Packagist"] = [core, module_record("drupal/webform", 2)]

    result = fetch_packages(*names)

    assert {a["ghsa_id"]: a["repo"] for a in result.advisories} == {
        "DRUPAL-CORE-2026-1": "osv:Packagist:drupal/core",
        "DRUPAL-CONTRIB-2026-2": "osv:Packagist:drupal/*",
    }
    assert len(result.advisories) == 2


def test_a_wildcard_that_matches_nothing_is_reported(api) -> None:
    api.exports["Packagist"] = [module_record("drupal/webform", 1)]

    assert "osv:Packagist:durpal/*" in fetch_packages("durpal/*").warnings[0]


def test_wildcard_items_are_kept_when_the_download_fails(tmp_path, api) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "feeds:\n  - source: osv\n    repos: [owner/repo]\n"
        "    packages: [{ecosystem: Packagist, name: drupal/*}]\n"
    )
    api.repos["https://github.com/owner/repo"] = [vulnerability("CVE-2026-9")]
    api.exports["Packagist"] = [module_record("drupal/webform", 1)]
    assert main(str(config), str(tmp_path / "feed.xml")) == 0
    before = published(tmp_path)

    api.exports.clear()
    assert main(str(config), str(tmp_path / "feed.xml")) == 0

    assert "DRUPAL-CONTRIB-2026-1" in before
    assert published(tmp_path) == before


def test_a_wildcard_is_not_topped_up_like_a_quiet_project(tmp_path, api) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "feed: {max_items: 1, min_per_project: 2}\nfeeds:\n  - source: osv\n"
        "    packages: [{ecosystem: Packagist, name: drupal/*}]\n"
    )
    api.exports["Packagist"] = [module_record(f"drupal/module_{n}", n) for n in range(1, 7)]

    assert main(str(config), str(tmp_path / "feed.xml")) == 0

    assert len(published(tmp_path)) == 1


@pytest.mark.parametrize("package", [{"name": "vendor/widget"}, {"ecosystem": "npm"}, None])
def test_an_incomplete_package_does_not_stop_the_others(tmp_path, api, package) -> None:
    good = {"ecosystem": "Packagist", "name": "vendor/widget"}
    api.repos["vendor/widget"] = [vulnerability()]
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump({"feeds": [{"source": "osv", "packages": [package, good]}]}))

    result = osv.fetch_advisories({"source": "osv", "packages": [package, good]})

    assert len(result.failed) == 1
    assert len(result.advisories) == 1
    assert main(str(config), str(tmp_path / "feed.xml")) == 0


def test_every_page_is_fetched(api) -> None:
    api.page_size = 2
    api.repos["https://github.com/owner/repo"] = [vulnerability(f"CVE-2026-{n}") for n in range(5)]

    assert len(fetch("owner/repo").advisories) == 5


def test_a_repository_with_no_results_is_reported(api) -> None:
    result = fetch("owner/tpyo")

    assert "osv:owner/tpyo" in result.warnings[0]
    assert result.failed == []


def test_one_failure_does_not_stop_the_others(api) -> None:
    api.repos["https://github.com/owner/down"] = requests.ConnectionError("boom")
    api.repos["https://github.com/owner/repo"] = [vulnerability()]

    result = fetch("owner/down", "owner/repo")

    assert result.failed == ["osv:owner/down"]
    assert len(result.advisories) == 1


def test_a_malformed_record_does_not_cost_the_others(api) -> None:
    api.repos["https://github.com/owner/repo"] = [
        vulnerability("CVE-2026-1", aliases=[None]),
        vulnerability("CVE-2026-2"),
    ]
    api.exports["Packagist"] = [
        module_record("drupal/one", 1, aliases=[None]),
        module_record("drupal/two", 2),
        module_record("drupal/three", 3, affected=[{"package": {"ecosystem": "drupal/"}}]),
    ]

    result = osv.fetch_advisories(
        {"repos": ["owner/repo"], "packages": [{"ecosystem": "Packagist", "name": "drupal/*"}]}
    )

    assert result.failed == []
    assert [a["ghsa_id"] for a in result.advisories] == ["CVE-2026-2", "DRUPAL-CONTRIB-2026-2"]
    assert ["1 of 2 records" in warning for warning in result.warnings] == [True, True]


def test_the_github_token_is_not_sent(api) -> None:
    api.repos["https://github.com/owner/repo"] = [vulnerability()]

    fetch("owner/repo", token="ghp_secret")

    assert api.calls
    assert "ghp_secret" not in repr(api.calls)


def test_a_record_is_normalised(api) -> None:
    advisory = osv.normalise(vulnerability("CVE-2026-1"), "osv:owner/repo")

    assert advisory["ghsa_id"] == advisory["cve_id"] == "CVE-2026-1"
    assert advisory["html_url"] == "https://osv.dev/vulnerability/CVE-2026-1"
    assert advisory["summary"] == "Summary of CVE-2026-1"
    assert advisory["description"] == "Details of CVE-2026-1."
    assert advisory["severity"] == "critical"
    assert advisory["cvss"] == {"score": 9.8, "vector_string": V3_CRITICAL}
    assert advisory["cwes"] == [{"cwe_id": "CWE-287"}]


def test_a_record_without_a_summary_uses_its_details() -> None:
    record = vulnerability(details="Rocket.Chat before 8.7.0 " + "is affected " * 40)
    del record["summary"]

    summary = osv.normalise(record, "osv:owner/repo")["summary"]

    assert summary.startswith("Rocket.Chat before 8.7.0 is affected")
    assert len(summary) <= 160


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ([{"type": "CVSS_V4", "score": V4_MEDIUM}], "medium"),
        (
            [{"type": "CVSS_V3", "score": V3_CRITICAL.replace("C:H/I:H/A:H", "C:N/I:N/A:L")}],
            "medium",
        ),
        ([{"type": "CVSS_V3", "score": V3_CRITICAL.replace("C:H/I:H/A:H", "C:N/I:N/A:N")}], None),
        ([{"type": "CVSS_V3", "score": "CVSS:3.1/nonsense"}], None),
        ([{"type": "Ubuntu", "score": "high"}], None),
        ([], None),
    ],
)
def test_severity_comes_from_the_cvss_vector(severity, expected) -> None:
    advisory = osv.normalise(vulnerability(severity=severity), "osv:owner/repo")

    assert advisory["severity"] == expected


def test_a_security_teams_own_record_leads_to_its_advisory() -> None:
    advisory = osv.normalise(drupal_record(), "osv:Packagist:drupal/core")

    assert advisory["html_url"] == "https://www.drupal.org/sa-core-2026-1"
    assert (
        advisory["summary"] == "DRUPAL-CORE-2026-1: Update: seen in use. The JSON:API module leaks."
    )
    assert advisory["description"] == drupal_record()["details"]


@pytest.mark.parametrize(
    ("aliases", "expected"),
    [
        (["CVE-2026-1"], "DRUPAL-CORE-2026-1"),
        (["CVE-2026-1", "GHSA-aaaa-aaaa-aaaa"], "DRUPAL-CORE-2026-1"),
        (None, "DRUPAL-CORE-2026-1"),
        # With no CVE number, this is the only way to match it to GitHub's copy.
        (["GHSA-aaaa-aaaa-aaaa"], "GHSA-aaaa-aaaa-aaaa"),
    ],
)
def test_a_security_teams_own_record_keeps_its_id(aliases, expected) -> None:
    """GitHub's copy comes later, and a new ID would show the advisory as unread."""
    assert osv.normalise(drupal_record(aliases=aliases), "osv:x")["ghsa_id"] == expected


@pytest.mark.parametrize("references", [None, [], [{"type": "WEB", "url": "javascript:alert(1)"}]])
def test_without_a_usable_link_osvs_page_is_used(references) -> None:
    advisory = osv.normalise(drupal_record(references=references), "osv:x")

    assert advisory["html_url"] == "https://osv.dev/vulnerability/DRUPAL-CORE-2026-1"


@pytest.mark.parametrize(
    ("record", "summary", "link"),
    [
        # OSV has no page for many of the CVEs themselves.
        (bitnami_record(), "App flaw 1", "https://osv.dev/vulnerability/BIT-app-2026-1"),
        # A distribution's own page says which of its releases have the fix.
        (
            debian_record(),
            "App before 2.0 has a use-after-free.",
            "https://security-tracker.debian.org/x",
        ),
        (
            debian_record(references=None),
            "App before 2.0 has a use-after-free.",
            "https://osv.dev/vulnerability/DEBIAN-CVE-2026-1",
        ),
    ],
)
def test_a_copy_of_a_cve_goes_by_the_cve(record, summary, link) -> None:
    """The CVE's own record can come later, and a new ID would show it as unread."""
    advisory = osv.normalise(record, "osv:x")

    assert advisory["ghsa_id"] == advisory["cve_id"] == "CVE-2026-1"
    assert advisory["summary"] == summary
    assert advisory["severity"] == "critical"
    assert advisory["cvss"] == {"score": 9.8, "vector_string": V3_CRITICAL}
    assert advisory["html_url"] == link


def test_a_rating_for_the_whole_record_comes_before_one_for_a_package() -> None:
    record = bitnami_record(severity=[{"type": "CVSS_V4", "score": V4_MEDIUM}])

    assert osv.normalise(record, "osv:x")["severity"] == "medium"


@pytest.mark.parametrize(
    "upstream",
    [["CVE-2026-1", "DEBIAN-CVE-2026-1"], ["UBUNTU-CVE-2026-1"]],
)
def test_a_distributions_notice_is_left_out_if_its_cves_have_records(api, upstream) -> None:
    """Most have no rating, so each would also be announced as if critical."""
    api.repos["app"] = [
        debian_record(1),
        {
            "id": "DSA-1-1",
            "summary": "app - security update",
            "published": days_ago(1),
            "upstream": upstream,
        },
        {"id": "DSA-2-1", "summary": "app - security update", "published": days_ago(1)},
    ]

    result = osv.fetch_advisories({"packages": [{"ecosystem": "Debian", "name": "app"}]})

    assert [a["ghsa_id"] for a in result.advisories] == ["CVE-2026-1", "DSA-2-1"]
    assert result.failed == result.warnings == []


def test_a_cve_found_in_several_lists_is_one_item_that_stays_the_same(tmp_path, api) -> None:
    config, feed = tmp_path / "config.yaml", str(tmp_path / "feed.xml")
    config.write_text(
        "feeds:\n  - source: osv\n    repos: [owner/app]\n    packages:\n"
        "      - {ecosystem: Bitnami, name: app-bitnami}\n"
        "      - {ecosystem: Debian, name: app-debian}\n"
    )
    seen = []
    for name, record in (
        ("app-debian", debian_record()),
        ("app-bitnami", bitnami_record()),
        ("https://github.com/owner/app", vulnerability(published=days_ago(2))),
    ):
        api.repos[name] = [record]
        assert main(str(config), feed) == 0
        (item,) = read_published_advisories(feed) or []
        seen.append(item)

    assert {item["ghsa_id"] for item in seen} == {"CVE-2026-1"}
    assert advisories_to_announce([seen[2]], [seen[0]], Settings("low")) == []


def test_a_withdrawn_record_is_marked() -> None:
    record = vulnerability(withdrawn="2026-01-01T00:00:00Z")

    assert osv.normalise(record, "osv:owner/repo")["withdrawn_at"] == "2026-01-01T00:00:00Z"


def from_osv(*args, **kwargs) -> dict:
    return osv.normalise(vulnerability(*args, **kwargs), "osv:Owner/Repo")


@pytest.mark.parametrize("osv_first", [True, False])
def test_osv_only_fills_gaps_in_the_projects_own_advisory(osv_first) -> None:
    own = repo_advisory(repo="Owner/Repo")
    copies = [from_osv(alias="GHSA-aaaa-aaaa-aaaa"), own]

    (merged,) = deduplicate_advisories(copies if osv_first else copies[::-1])

    assert merged["cve_id"] == "CVE-2026-1"
    assert merged["cvss"]["score"] == 9.8
    assert merged["cwes"] == [{"cwe_id": "CWE-287"}]
    for kept in (
        "ghsa_id",
        "repo",
        "html_url",
        "published_at",
        "summary",
        "description",
        "severity",
    ):
        assert merged[kept] == own[kept]


def test_osv_never_overrides_what_an_advisory_says() -> None:
    own = repo_advisory(
        repo="Owner/Repo",
        cve_id="CVE-2026-1",
        cvss={"score": 3.1, "vector_string": "CVSS:3.1/AV:L"},
        cwes=[{"cwe_id": "CWE-79"}],
    )

    assert deduplicate_advisories([from_osv(), own]) == [own]


def test_a_package_copy_is_preferred_to_an_osv_copy() -> None:
    package = repo_advisory(repo="pip:widget", cve_id="CVE-2026-1", description="Database text")

    (merged,) = deduplicate_advisories([from_osv(), package])

    assert merged["repo"] == "pip:widget"
    assert merged["description"] == "Database text"


def test_merging_three_copies_does_not_depend_on_their_order() -> None:
    from itertools import permutations

    own = repo_advisory(repo="Owner/Repo")
    package = repo_advisory(
        repo="pip:widget", description="Database text", cwes=[{"cwe_id": "CWE-1"}]
    )
    copies = [own, package, from_osv(alias="GHSA-aaaa-aaaa-aaaa")]

    results = [deduplicate_advisories(list(order)) for order in permutations(copies)]

    assert all(result == results[0] for result in results)
    assert results[0][0]["repo"] == "Owner/Repo"
    assert results[0][0]["cve_id"] == "CVE-2026-1"


def test_a_cve_that_only_links_to_an_advisory_stays_separate() -> None:
    """An incomplete fix gets its own CVE, which links to the advisory it follows.

    Treating the link as a match would hide the new vulnerability.
    """
    record = vulnerability(
        references=[{"type": "WEB", "url": ADVISORY_URL + "GHSA-aaaa-aaaa-aaaa"}]
    )

    result = deduplicate_advisories(
        [repo_advisory(repo="Owner/Repo"), osv.normalise(record, "osv:Owner/Repo")]
    )

    assert {a["ghsa_id"] for a in result} == {"GHSA-aaaa-aaaa-aaaa", "CVE-2026-1"}


@pytest.fixture
def run(tmp_path, api):
    """Run main() with one repository watched through both GitHub and OSV."""

    def _run(own, vulnerabilities) -> int:
        config = tmp_path / "config.yaml"
        config.write_text(
            "feeds:\n  - source: github\n    repos: [Owner/Repo]\n"
            "  - source: osv\n    repos: [Owner/Repo]\n"
        )
        api.repos["https://github.com/owner/repo"] = vulnerabilities
        outcome = (
            {"side_effect": own}
            if isinstance(own, Exception)
            else {"return_value": [dict(item) for item in own]}
        )
        with patch("vulnfeed.sources.github.fetch_repo_advisories", **outcome):
            return main(str(config), str(tmp_path / "feed.xml"))

    return _run


def published(tmp_path) -> dict[str, dict]:
    return {a["ghsa_id"]: a for a in read_published_advisories(str(tmp_path / "feed.xml")) or []}


def test_third_party_cves_are_published_beside_the_projects_own(run, tmp_path) -> None:
    own = repo_advisory()

    assert (
        run([own], [vulnerability("CVE-2026-1", own["ghsa_id"]), vulnerability("CVE-2026-2")]) == 0
    )

    items = published(tmp_path)
    assert {key: item["repo"] for key, item in items.items()} == {
        own["ghsa_id"]: "Owner/Repo",
        "CVE-2026-2": "osv:Owner/Repo",
    }
    assert items[own["ghsa_id"]]["cve_id"] == "CVE-2026-1"
    assert items["CVE-2026-2"]["severity"] == "critical"


def test_items_from_a_repository_elsewhere_are_kept_when_it_fails(tmp_path, api) -> None:
    """The label has to survive being written to the feed and read back."""
    config = tmp_path / "config.yaml"
    config.write_text(
        "feeds:\n  - source: osv\n    repos: [owner/repo, 'https://gitlab.com/group/repo']\n"
    )
    api.repos["https://github.com/owner/repo"] = [vulnerability("CVE-2026-1")]
    api.repos["https://gitlab.com/group/repo"] = [vulnerability("CVE-2026-2")]
    assert main(str(config), str(tmp_path / "feed.xml")) == 0

    api.repos["https://gitlab.com/group/repo"] = requests.ConnectionError("boom")
    assert main(str(config), str(tmp_path / "feed.xml")) == 0

    assert published(tmp_path)["CVE-2026-2"]["repo"] == "osv:gitlab.com/group/repo"


def test_a_later_cve_record_only_adds_to_the_advisory(tmp_path, api) -> None:
    """Drupal's CVE records come weeks after its advisories, and have more fields."""
    config = tmp_path / "config.yaml"
    config.write_text(
        "feeds:\n  - source: osv\n    repos: ['https://git.drupalcode.org/project/drupal']\n"
        "    packages: [{ecosystem: Packagist, name: drupal/core}]\n"
    )
    feed = str(tmp_path / "feed.xml")
    api.repos["drupal/core"] = [drupal_record()]
    assert main(str(config), feed) == 0
    (before,) = read_published_advisories(feed) or []

    github_copy = vulnerability("GHSA-aaaa-aaaa-aaaa", aliases=["CVE-2026-1"])
    api.repos["drupal/core"] = [
        github_copy,
        drupal_record(aliases=["CVE-2026-1", "GHSA-aaaa-aaaa-aaaa"]),
    ]
    api.repos["https://git.drupalcode.org/project/drupal"] = [vulnerability("CVE-2026-1")]
    assert main(str(config), feed) == 0
    (after,) = read_published_advisories(feed) or []

    for kept in ("ghsa_id", "repo", "html_url", "published_at", "summary"):
        assert after[kept] == before[kept]
    assert before["severity"] == "unknown"
    assert after["severity"] == "critical"
    assert after["cvss"]["score"] == "9.8"
    assert advisories_to_announce([after], [before], Settings("low")) == []


def test_osv_failing_keeps_its_items(run, tmp_path) -> None:
    run([repo_advisory()], [vulnerability("CVE-2026-2")])

    assert run([repo_advisory()], requests.ConnectionError("boom")) == 0
    assert "CVE-2026-2" in published(tmp_path)


@pytest.mark.parametrize("aliased", [True, False])
def test_a_failed_repository_does_not_bring_back_its_old_advisories(tmp_path, aliased) -> None:
    """OSV dates an advisory by its CVE, which can come months later.

    With the repository's own copy missing, that date would make it look new.
    """
    config = tmp_path / "config.yaml"
    config.write_text(
        "feed:\n  max_items: 1\nfeeds:\n"
        "  - source: github\n    repos: [Owner/Repo, owner/other]\n"
        "  - source: osv\n    repos: [Owner/Repo]\n"
    )
    feed = tmp_path / "feed.xml"
    api = FakeOSV()
    api.repos["https://github.com/owner/repo"] = [
        vulnerability("CVE-2026-9", "GHSA-olds-olds-olds", published=days_ago(1))
    ]
    if not aliased:
        del api.repos["https://github.com/owner/repo"][0]["aliases"]
    own = [
        repo_advisory("GHSA-newe-newe-newe", 5),
        repo_advisory("GHSA-olds-olds-olds", 90, cve_id="CVE-2026-9"),
    ]
    down = False

    def fetch_repo(repo, token=None):
        if repo == "owner/other":
            return []
        if down:
            raise requests.ConnectionError("boom")
        return [dict(item) for item in own]

    with (
        patch("vulnfeed.sources.http.requests.post", side_effect=api.post),
        patch("vulnfeed.sources.github.fetch_repo_advisories", side_effect=fetch_repo),
    ):
        assert main(str(config), str(feed)) == 0
        before = read_published_advisories(str(feed))
        down = True
        assert main(str(config), str(feed)) == 0
        after = read_published_advisories(str(feed))

    assert before is not None and after is not None
    assert [a["ghsa_id"] for a in before] == ["GHSA-newe-newe-newe"]
    assert [a["ghsa_id"] for a in after] == ["GHSA-newe-newe-newe"]
    assert advisories_to_announce(after, before, Settings("low")) == []


def test_the_run_fails_when_only_osv_could_be_reached(run, tmp_path) -> None:
    """A bad GitHub token would otherwise go unnoticed behind a green run."""
    run([repo_advisory()], [])
    before = (tmp_path / "feed.xml").read_bytes()

    assert run(requests.HTTPError("401"), [vulnerability()]) == 1
    assert (tmp_path / "feed.xml").read_bytes() == before


def test_osv_can_be_the_only_source(tmp_path, api) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("feeds:\n  - source: osv\n    repos: [Owner/Repo]\n")
    api.repos["https://github.com/owner/repo"] = [
        vulnerability("CVE-2026-1", "GHSA-aaaa-aaaa-aaaa")
    ]

    assert main(str(config), str(tmp_path / "feed.xml")) == 0
    assert list(published(tmp_path)) == ["GHSA-aaaa-aaaa-aaaa"]
