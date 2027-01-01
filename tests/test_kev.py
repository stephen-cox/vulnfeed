"""Tests for the source of vulnerabilities CISA lists as exploited."""

import re
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch

import pytest
import requests

from vulnfeed.advisory import affected_packages, cvss_score, ubuntu_page
from vulnfeed.aggregate import aggregate_advisories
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
        # Ubuntu's records in OSV, by CVE.
        self.ubuntu: dict[str, dict | Exception] = {}

    def get(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if "/vulns/UBUNTU-" in args[0]:
            return self._record(args[0].rpartition("UBUNTU-")[2])
        if self.error:
            raise self.error
        return Mock(
            status_code=200, headers={}, json=lambda: {"vulnerabilities": list(self.entries)}
        )

    def _record(self, cve: str) -> Mock:
        found = self.ubuntu.get(cve)
        if isinstance(found, Exception):
            raise found
        response = Mock(status_code=200 if found else 404, headers={}, json=lambda: found)
        if not found:
            response.raise_for_status.side_effect = requests.HTTPError(response=response)
        return response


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


@pytest.mark.parametrize("projects", [1, 2])
def test_an_exploited_item_has_the_versions_in_the_advisory(projects) -> None:
    """That is when readers most need to know whether they are affected."""
    exploited = kev.normalise(entry(), "kev:wordpress core")
    advisories = [
        advisory(
            f"GHSA-{n}",
            repo=f"owner{n}/repo",
            cve_id="CVE-2026-1",
            cvss={"score": 8.1},
            vulnerabilities=[{"vulnerable_version_range": "< 7.1.2"}],
        )
        for n in range(projects)
    ]
    # Even one that is too old to be in the feed itself.
    found = aggregate_advisories([exploited, *advisories], max_items=1, now=None)[0]

    assert (found["ghsa_id"], found["severity"]) == ("KEV-CVE-2026-1", "exploited")
    # With advisories of two projects, there is no telling which one this is about.
    assert affected_packages(found) == (["< 7.1.2"] if projects == 1 else [])
    assert cvss_score(found) == ("8.1" if projects == 1 else None)


KERNEL = {"name": "linux kernel", "ubuntu": "linux"}


def kernel_entry(number: int, days_ago: int = 1) -> dict:
    return entry(f"CVE-2026-{number}", "Linux", "Kernel", dateAdded=day(days_ago))


def ubuntus_record(version: str) -> dict:
    def package(name: str, fixed: str) -> dict:
        return {
            "package": {"ecosystem": "Ubuntu:24.04:LTS", "name": name},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed}]}],
        }

    return {
        "id": "UBUNTU-CVE-2026-1",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
        # There are kernels for every cloud, with numbers of their own.
        "affected": [package("linux-aws", "6.8.0-1060.63"), package("linux", version)],
    }


def test_ubuntus_fixes_are_added_to_what_only_cisa_reports(cisa) -> None:
    """Every kernel flaw on the list is announced, and the first question is what to install."""
    cisa.entries = [kernel_entry(1)]
    cisa.ubuntu["CVE-2026-1"] = ubuntus_record("6.8.0-146.146")
    (found,) = fetch(KERNEL).advisories

    assert found["repo"] == "kev:linux kernel"
    assert found["severity"] == "exploited"
    assert found["distribution_fixes"] == ["Ubuntu 24.04: fixed in linux 6.8.0-146.146"]
    assert cvss_score(found) == "7.8"
    assert ubuntu_page(found) == "https://ubuntu.com/security/CVE-2026-1"


def test_what_ubuntu_does_not_ship_is_still_reported(cisa) -> None:
    cisa.entries = [kernel_entry(1)]
    result = fetch(KERNEL)

    assert [found["cve_id"] for found in result.advisories] == ["CVE-2026-1"]
    assert result.warnings == []


def test_ubuntus_records_failing_does_not_cost_the_entries(cisa) -> None:
    cisa.entries = [kernel_entry(1, days_ago=3), kernel_entry(2, days_ago=2)]
    cisa.ubuntu = dict.fromkeys(("CVE-2026-1", "CVE-2026-2"), requests.ConnectionError("down"))
    result = fetch(KERNEL)

    assert len(result.advisories) == 2
    assert result.succeeded == ["kev:linux kernel"]
    assert result.warnings == ["Could not read Ubuntu's records for kev:linux kernel: down"]
    # Giving up takes a while, so it is done once.
    assert {args[0][-10:] for args, _ in cisa.calls if "UBUNTU" in args[0]} == {"CVE-2026-2"}


def test_only_the_latest_entries_are_looked_up(cisa) -> None:
    """There are dozens, and a record of the kernel is half a megabyte."""
    cisa.entries = [kernel_entry(100 + n, days_ago=40 - n) for n in range(kev.LOOKED_UP + 5)]
    fetch(KERNEL, "wordpress core")

    looked_up = {args[0].rpartition("-")[2] for args, _ in cisa.calls if "UBUNTU" in args[0]}
    assert looked_up == {str(105 + n) for n in range(kev.LOOKED_UP)}


@pytest.mark.parametrize("product", [{"ubuntu": "linux"}, {"name": ""}, {}])
def test_a_mapping_without_a_name_is_refused(cisa, product) -> None:
    result = fetch(product, "wordpress core")

    assert len(result.failed) == 1
    assert result.succeeded == ["kev:wordpress core"]


def test_the_page_lists_a_product_by_its_name() -> None:
    html = generate_index({"feeds": [{"source": "kev", "products": [KERNEL]}]}, [])

    assert "<li>linux kernel</li>" in html
