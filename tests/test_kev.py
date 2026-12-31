"""Tests for the source of vulnerabilities CISA lists as exploited."""

import re
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch

import pytest
import requests

from vulnfeed.feed import read_published_advisories
from vulnfeed.page import generate_index
from vulnfeed.run import main
from vulnfeed.sources import kev


def day(days_ago: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days_ago)).strftime("%Y-%m-%d")


def entry(cve: str = "CVE-2026-1", vendor="WordPress", product="Core", **extra) -> dict:
    return {
        "cveID": cve,
        "vendorProject": vendor,
        "product": product,
        "vulnerabilityName": f"{vendor} {product} SQL Injection Vulnerability",
        "dateAdded": day(1),
        "shortDescription": f"{product} contains a SQL injection vulnerability.",
        "requiredAction": "Apply mitigations.",
        "dueDate": day(-14),
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "https://example.com/release ; BOD 26-04: https://example.com/bod ; "
        f"https://nvd.nist.gov/vuln/detail/{cve}",
        "cwes": ["CWE-89"],
    } | extra


def advisory(ghsa_id="GHSA-1", severity="low", days_ago=1, **extra) -> dict:
    return {
        "ghsa_id": ghsa_id,
        "html_url": f"https://github.com/owner/repo/security/advisories/{ghsa_id}",
        "summary": f"Summary of {ghsa_id}",
        "description": "Body",
        "severity": severity,
        "published_at": f"{day(days_ago)}T00:00:00Z",
    } | extra


class Catalogue:
    def __init__(self) -> None:
        self.entries: list[dict] = []
        self.error: Exception | None = None
        self.calls: list[tuple] = []

    def get(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error:
            raise self.error
        return Mock(
            status_code=200, headers={}, json=lambda: {"vulnerabilities": list(self.entries)}
        )


@pytest.fixture
def cisa():
    catalogue = Catalogue()
    with (
        patch("vulnfeed.sources.http.requests.get", side_effect=catalogue.get),
        patch("vulnfeed.sources.http.time.sleep"),
    ):
        yield catalogue


def fetch(*products, **kwargs):
    return kev.fetch_advisories({"source": "kev", "products": list(products)}, **kwargs)


# Names as CISA has written them, which vary even for one product.
@pytest.mark.parametrize(
    ("product", "vendor", "listed", "matches"),
    [
        ("wordpress core", "WordPress", "Core", True),
        ("wordpress core", "WordPress", "WordPress Core", True),
        ("wordpress core", "WordPress", "File Manager Plugin", False),
        ("wordpress core", "cPanel", "cPanel & WHM and WP2 (WordPress Squared)", False),
        ("Argo CD", "Argo Project", "Argo CD", True),
        ("zammad", "Zammad GmbH", "Zammad", True),
        ("rocket.chat", "Rocket.Chat", "Rocket.Chat", True),
        ("rocket.chat", "RocketChat", "Server", True),
        ("open webui", "Open WebUI", "open-webui", True),
        ("go", "Google", "Chromium V8", False),
        ("argo cd", "Cargo CD", "Server", False),
        ("argo cd", "Argo", "CDN", False),
    ],
)
def test_products_match_by_whole_words(cisa, product, vendor, listed, matches) -> None:
    cisa.entries = [entry(vendor=vendor, product=listed)]

    assert bool(fetch(product).advisories) is matches


def test_an_entry_is_normalised(cisa) -> None:
    cisa.entries = [entry()]

    (item,) = fetch("wordpress core").advisories

    assert item["ghsa_id"] == "KEV-CVE-2026-1"
    assert item["cve_id"] == "CVE-2026-1"
    assert item["repo"] == "kev:wordpress core"
    assert item["severity"] == "exploited"
    assert item["published_at"] == day(1)
    assert item["html_url"].startswith("https://www.cisa.gov/")
    assert item["html_url"].endswith("CVE-2026-1")
    assert item["cwes"] == [{"cwe_id": "CWE-89"}]
    assert "SQL injection vulnerability." in item["description"]
    assert "https://example.com/release" in item["description"]


def test_the_catalogue_is_fetched_once_without_the_github_token(cisa) -> None:
    result = fetch("wordpress core", "zammad", token="ghp_secret")

    assert result.succeeded == ["kev:wordpress core", "kev:zammad"]
    assert len(cisa.calls) == 1
    assert "ghp_secret" not in repr(cisa.calls)


@pytest.mark.parametrize("product", ["", " - ", None])
def test_a_product_with_no_words_is_refused(cisa, product) -> None:
    """An empty name would match everything CISA lists."""
    cisa.entries = [entry()]

    result = fetch(product, "wordpress core")

    assert len(result.failed) == 1
    assert len(result.advisories) == 1


@pytest.fixture
def run(tmp_path, cisa):
    def _run(advisories, feed_settings="") -> int:
        config = tmp_path / "config.yaml"
        config.write_text(
            f"{feed_settings}feeds:\n  - source: github\n    repos: [owner/repo]\n"
            "  - source: kev\n    products: [wordpress core]\n"
        )
        with patch(
            "vulnfeed.sources.github.fetch_repo_advisories",
            return_value=[dict(a) for a in advisories],
        ):
            return main(str(config), str(tmp_path / "feed.xml"))

    return _run


def published(tmp_path) -> dict[str, dict]:
    return {a["ghsa_id"]: a for a in read_published_advisories(str(tmp_path / "feed.xml")) or []}


def test_an_exploited_cve_is_an_item_of_its_own(run, cisa, tmp_path) -> None:
    """The advisory may be weeks old, marked LOW, and already read."""
    cisa.entries = [entry()]

    run([advisory(cve_id="CVE-2026-1", days_ago=20)])

    items = published(tmp_path)
    assert set(items) == {"GHSA-1", "KEV-CVE-2026-1"}
    assert items["GHSA-1"]["severity"] == "low"
    assert items["KEV-CVE-2026-1"]["severity"] == "exploited"
    assert items["KEV-CVE-2026-1"]["cve_id"] == "CVE-2026-1"


def test_an_old_cve_newly_exploited_is_published(run, cisa, tmp_path) -> None:
    """Argo CD's CVE-2024-37152 was two years old when CISA listed it."""
    cisa.entries = [entry("CVE-2024-1"), entry("CVE-2021-1", dateAdded="2021-11-03")]

    run([advisory(cve_id="CVE-2024-1", days_ago=900)], "feed:\n  max_age_days: 365\n")

    assert set(published(tmp_path)) == {"KEV-CVE-2024-1"}


def test_items_stay_when_the_list_cannot_be_fetched(run, cisa, tmp_path) -> None:
    cisa.entries = [entry()]
    run([advisory()])
    cisa.error = requests.ConnectionError("boom")

    assert run([advisory()]) == 0
    assert set(published(tmp_path)) == {"GHSA-1", "KEV-CVE-2026-1"}


def test_a_changed_format_counts_as_a_failure(run, cisa, tmp_path) -> None:
    cisa.entries = [entry()]
    run([advisory()])
    broken = Mock(status_code=200, headers={}, json=lambda: {"items": []})

    with patch("vulnfeed.sources.http.requests.get", return_value=broken):
        assert run([advisory()]) == 0

    assert "KEV-CVE-2026-1" in published(tmp_path)


@pytest.mark.parametrize("missing", ["dateAdded", "cveID"])
def test_an_incomplete_entry_does_not_stop_the_run(run, cisa, tmp_path, missing) -> None:
    """It ended the run, so nothing from any source was published."""
    incomplete = entry("CVE-2026-2")
    del incomplete[missing]
    cisa.entries = [incomplete, entry()]

    assert run([advisory()]) == 0
    assert set(published(tmp_path)) == {"GHSA-1", "KEV-CVE-2026-1"}
    assert "1 of 2 records" in fetch("wordpress core").warnings[0]


def test_items_stay_when_every_entry_is_incomplete(run, cisa, tmp_path) -> None:
    cisa.entries = [entry()]
    run([advisory()])
    del cisa.entries[0]["dateAdded"]

    assert run([advisory()]) == 0
    assert set(published(tmp_path)) == {"GHSA-1", "KEV-CVE-2026-1"}


def test_a_list_of_something_else_counts_as_a_failure(cisa) -> None:
    cisa.entries = ["CVE-2026-1"]

    assert fetch("wordpress core").failed == ["kev:wordpress core"]


def contrast(first: str, second: str) -> float:
    def luminance(colour: str) -> float:
        channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    lighter, darker = sorted((luminance(first), luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def test_the_page_has_a_legible_exploited_badge() -> None:
    item = kev.normalise(entry(), "kev:wordpress core")
    config = {"feeds": [{"source": "kev", "products": ["wordpress core"]}]}

    html = generate_index(config, [item])

    assert '<span class="badge exploited">EXPLOITED</span>' in html
    assert ".badge.exploited" in html
    assert "<li>wordpress core</li>" in html
    colours = re.findall(r"--exploited-bg: (#[0-9a-f]{6});", html)
    assert len(colours) == 2  # light and dark
    assert all(contrast(colour, "#ffffff") >= 4.5 for colour in colours)
