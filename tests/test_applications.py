"""Tests for working out which application an advisory is about."""

import pytest

from vulnfeed.applications import application_of, load_applications
from vulnfeed.page import generate_index

CONFIG = {
    "applications": [
        {"name": "Apache HTTP Server", "also": ["apache2", "httpd"]},
        "Argo CD",
        "Composer",
        {"name": "Docker", "also": "moby"},
        "GitLab",
        "Node.js",
        "PHP",
        "PostgreSQL",
        "Rocket.Chat",
        "Solr",
    ]
}


@pytest.mark.parametrize(
    ("label", "application"),
    [
        ("php/php-src", "PHP"),
        ("rss:PHP news", "PHP"),
        ("osv:Ubuntu:php8.3", "PHP"),
        ("osv:Ubuntu:postgresql-16", "PostgreSQL"),
        ("argoproj/argo-cd", "Argo CD"),
        ("go:github.com/argoproj/argo-cd/v3", "Argo CD"),
        ("kev:node.js", "Node.js"),
        ("cve:nodejs node", "Node.js"),
        ("RocketChat/Rocket.Chat", "Rocket.Chat"),
        ("npm:@rocket.chat/livechat", "Rocket.Chat"),
        ("cve:Apache HTTP Server", "Apache HTTP Server"),
        ("osv:Ubuntu:apache2", "Apache HTTP Server"),
        ("osv:apache/httpd", "Apache HTTP Server"),
        ("maven:org.apache.solr:solr-core", "Solr"),
        ("moby/buildkit", "Docker"),
        ("cve:moby/*", "Docker"),
        ("osv:gitlab.com/gitlab-org/gitlab", "GitLab"),
        ("composer:composer/composer", "Composer"),
    ],
)
def test_an_application_is_found_under_every_kind_of_label(label, application) -> None:
    assert application_of(label, load_applications(CONFIG)) == application


@pytest.mark.parametrize(
    ("label", "name"),
    [
        ("owner/repo", "owner/repo"),
        ("osv:owner/repo", "owner/repo"),
        # Neither the registry nor the host is what the advisory is about.
        ("composer:vendor/widget", "vendor/widget"),
        ("osv:gitlab.com/group/repo", "gitlab.com/group/repo"),
        ("osv:Ubuntu:phpmyadmin", "Ubuntu:phpmyadmin"),
    ],
)
def test_anything_else_goes_by_its_own_name(label, name) -> None:
    assert application_of(label, load_applications(CONFIG)) == name
    assert application_of(label, {}) == name


def test_the_first_match_wins() -> None:
    applications = load_applications({"applications": ["Widget Pro", "Widget"]})

    assert application_of("cve:Widget Pro", applications) == "Widget Pro"
    assert application_of("cve:Widget", applications) == "Widget"


@pytest.mark.parametrize(
    "applications",
    [None, "PHP", ["PHP", None, 7, "***", {}, {"also": "x"}, {"name": "PHP", "also": None}]],
)
def test_malformed_entries_do_not_stop_the_page(applications) -> None:
    """It is built after everything is fetched, so an error here would lose the whole run."""
    config = {"applications": applications}
    advisory = {"ghsa_id": "GHSA-1", "repo": "owner/repo"}

    assert application_of("owner/repo", load_applications(config)) == "owner/repo"
    assert "<option>owner/repo</option>" in generate_index(config, [advisory])
