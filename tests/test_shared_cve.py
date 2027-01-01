"""One CVE can concern several projects, such as when it is in a library they share."""

from datetime import UTC, datetime, timedelta
from itertools import permutations
from unittest.mock import patch

import pytest
import requests

from vulnfeed.aggregate import deduplicate_advisories
from vulnfeed.feed import read_published_advisories
from vulnfeed.notifications import Settings, advisories_to_announce
from vulnfeed.run import main

CVE = "CVE-2026-1000"


def copy(repo: str, ghsa_id: str = CVE, **extra) -> dict:
    return {
        "ghsa_id": ghsa_id,
        "cve_id": CVE,
        "html_url": f"https://example.com/{ghsa_id}",
        "summary": f"{repo} is affected",
        "description": f"How to fix {repo}.",
        "severity": "critical",
        "published_at": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        "repo": repo,
    } | extra


TRAEFIK = copy("traefik/traefik", "GHSA-traefik")
ARGO = copy("argoproj/argo-cd", "GHSA-argo")


def items(*copies: dict) -> set[tuple[str, str]]:
    """What is published, which must not depend on the order of the sources."""
    results = [
        sorted((a["repo"], a["ghsa_id"]) for a in deduplicate_advisories([dict(c) for c in order]))
        for order in permutations(copies)
    ]
    assert all(result == results[0] for result in results)
    return set(results[0])


def test_each_projects_own_advisory_is_published() -> None:
    """One of them vanished, with its link and its fix."""
    published = deduplicate_advisories([TRAEFIK, ARGO])

    assert sorted(published, key=lambda a: a["repo"]) == [ARGO, TRAEFIK]


def test_copies_are_merged_into_the_project_they_are_about() -> None:
    cwes = [{"cwe_id": "CWE-400"}]
    copies = [
        TRAEFIK,
        ARGO,
        copy("go:github.com/argoproj/argo-cd/v3", "GHSA-argo", cwes=cwes),
        copy("osv:traefik/traefik", cvss={"score": 7.5, "vector_string": "CVSS:3.1/AV:N"}),
    ]

    assert items(*copies) == {
        ("traefik/traefik", "GHSA-traefik"),
        ("argoproj/argo-cd", "GHSA-argo"),
    }
    merged = {a["repo"]: a for a in deduplicate_advisories(copies)}
    assert merged["argoproj/argo-cd"]["cwes"] == cwes
    assert merged["traefik/traefik"]["cvss"]["score"] == 7.5
    assert "cvss" not in merged["argoproj/argo-cd"]


def test_osvs_record_of_another_project_is_not_a_copy() -> None:
    assert items(TRAEFIK, copy("osv:argoproj/argo-cd")) == {
        ("traefik/traefik", "GHSA-traefik"),
        ("osv:argoproj/argo-cd", CVE),
    }


def test_a_record_covering_two_projects_is_kept_for_the_one_without_an_advisory() -> None:
    """OSV returns the same record, with the same ID, for each repository."""
    assert items(TRAEFIK, copy("osv:traefik/traefik"), copy("osv:argoproj/argo-cd")) == {
        ("traefik/traefik", "GHSA-traefik"),
        ("osv:argoproj/argo-cd", CVE),
    }


def test_a_record_covering_two_projects_is_one_item() -> None:
    """Two items with one ID would confuse RSS readers, which would show either."""
    records = [copy("osv:traefik/traefik"), copy("osv:argoproj/argo-cd")]

    assert len(deduplicate_advisories(records)) == 1


@pytest.mark.parametrize("own_id", ["GHSA-wordpress", CVE])
def test_a_mirror_is_the_same_project(own_id) -> None:
    """WordPress is watched under both names, and 136 CVEs are filed under each."""
    assert items(
        copy("WordPress/wordpress-develop", own_id),
        copy("osv:WordPress/WordPress"),
        copy("osv:WordPress/wordpress-develop"),
    ) == {("WordPress/wordpress-develop", own_id)}


def test_two_repositories_of_one_owner_each_keep_their_own_advisory() -> None:
    """What they published themselves is never a copy, and OSV's record joins its own."""
    workflows = copy("argoproj/argo-workflows", "GHSA-workflows")

    assert items(ARGO, workflows, copy("osv:argoproj/argo-cd")) == {
        ("argoproj/argo-cd", "GHSA-argo"),
        ("argoproj/argo-workflows", "GHSA-workflows"),
    }


def test_capitals_do_not_make_another_project() -> None:
    """GitHub ignores them, so the config can spell a name differently each time."""
    assert items(TRAEFIK, copy("osv:Traefik/Traefik")) == {("traefik/traefik", "GHSA-traefik")}


def test_gitlab_projects_are_told_apart_by_owner() -> None:
    first, second = "osv:gitlab.com/one/app", "osv:gitlab.com/two/app"

    assert len(items(copy(first, "A"), copy(second, "B"))) == 2
    assert len(items(copy(first, "A"), copy("osv:gitlab.com/one/mirror", "B"))) == 1


def test_a_package_that_could_belong_to_either_is_shown_on_its_own() -> None:
    """Its label does not say, and guessing could hide what a third project published."""
    package = copy("pip:open-webui", "GHSA-package", cwes=[{"cwe_id": "CWE-400"}])

    # With a second copy of the same kind, which is still one item.
    assert items(TRAEFIK, ARGO, package, copy("rss:Some site", "SITE-1")) == {
        ("traefik/traefik", "GHSA-traefik"),
        ("argoproj/argo-cd", "GHSA-argo"),
        ("pip:open-webui", "GHSA-package"),
    }


def test_a_package_belongs_to_the_only_project_there_is() -> None:
    assert items(TRAEFIK, copy("go:github.com/traefik/traefik/v3", "GHSA-package")) == {
        ("traefik/traefik", "GHSA-traefik")
    }


@pytest.mark.parametrize(
    ("seen", "now", "announced"),
    [
        (TRAEFIK, ARGO, ["GHSA-argo"]),
        (copy("osv:traefik/traefik"), ARGO, ["GHSA-argo"]),
        # The same project, now under the ID of its own advisory.
        (copy("osv:argoproj/argo-cd"), ARGO, []),
        (copy("go:github.com/argoproj/argo-cd/v3", "GHSA-package"), ARGO, []),
    ],
)
def test_a_cve_seen_in_one_project_is_still_news_in_another(seen, now, announced) -> None:
    found = advisories_to_announce([seen, now], [seen], Settings("critical"))

    assert [a["ghsa_id"] for a in found] == announced


def test_both_stay_published_while_a_repository_cannot_be_fetched(tmp_path) -> None:
    """The feed is read back then, and labels are all that is left to go by."""
    config, feed = tmp_path / "config.yaml", str(tmp_path / "feed.xml")
    config.write_text(
        "feeds:\n  - source: github\n    repos: [traefik/traefik, argoproj/argo-cd]\n"
    )
    answers = {"traefik/traefik": [TRAEFIK], "argoproj/argo-cd": [ARGO]}

    def fetch(repo, token=None):
        if isinstance(answers[repo], Exception):
            raise answers[repo]
        return answers[repo]

    with patch("vulnfeed.sources.github.fetch_repo_advisories", side_effect=fetch):
        for _ in range(3):
            assert main(str(config), feed) == 0
            published = read_published_advisories(feed) or []
            assert {a["ghsa_id"] for a in published} == {"GHSA-traefik", "GHSA-argo"}
            answers["argoproj/argo-cd"] = requests.ConnectionError("down")
