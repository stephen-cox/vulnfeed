"""Tests for the HTML published as each item's description."""

from html.parser import HTMLParser

import pytest

from vulnfeed.feed import describe_advisory, generate_feed, read_published_advisories

ADVISORY = {
    "ghsa_id": "GHSA-1",
    "html_url": "https://example.com/1",
    "summary": "Summary",
    "severity": "high",
    "published_at": "2026-03-01T00:00:00Z",
    "repo": "owner/repo",
}


def describe(body: str, **extra) -> str:
    return describe_advisory({**ADVISORY, "description": body, **extra})


class Tags(HTMLParser):
    def __init__(self, html: str) -> None:
        super().__init__()
        self.found: list[tuple[str, dict]] = []
        self.feed(html)

    def handle_starttag(self, tag, attrs) -> None:
        self.found.append((tag, dict(attrs)))


def test_markdown_is_rendered() -> None:
    html = describe(
        "## Impact\n\nRun `id` as **root**:\n\n```sh\ncurl -d 'a<b' x\n```\n\n- one\n- two"
    )

    assert "<h2>Impact</h2>" in html
    assert "<code>id</code> as <strong>root</strong>" in html
    assert "curl -d 'a&lt;b' x" in html
    assert "<li>one</li>" in html


def test_disclosure_tags_are_hidden_and_their_contents_kept() -> None:
    """GitHub renders these as a collapsible section, not as text."""
    html = describe(
        "Intro\n\n<details>\n<summary>Script</summary>\n\n```py\nrun()\n```\n\n</details>\n\n"
        "<Details open><summary>Output</summary>\n\nTimeout.\n\n</details>\n---\n\nEnd"
    )

    assert "details" not in html.lower()
    assert "summary" not in html
    assert "Script" in html and "run()" in html and "Output" in html and "Timeout." in html
    assert "<p></p>" not in html
    assert "<h2></h2>" not in html


@pytest.mark.parametrize(
    "body",
    [
        "Send `<details>` twice",
        "```html\n<details>\n```",
        "Paste &lt;details> here",
        r"Paste \<details> here",
        "Paste <details open ontoggle=alert(1)> here",
        "Paste <details/open/ontoggle=alert(1)> here",
    ],
)
def test_quoted_and_exploit_disclosure_tags_stay_visible(body) -> None:
    html = describe(body)

    assert "&lt;details" in html
    assert "details" not in {tag for tag, _ in Tags(html).found}


def test_a_table_cell_holding_only_a_disclosure_tag_keeps_its_place() -> None:
    html = describe("| A | B |\n|---|---|\n| <details> | two |")

    assert html.count("<td>") == 2


def test_github_tables_are_rendered() -> None:
    assert "<td>1.2</td>" in describe("| Version |\n|---|\n| 1.2 |")


@pytest.mark.parametrize(
    "body",
    [
        "<script>alert(1)</script>",
        "Paste <img src=x onerror=alert(1)> here",
        "<div>\n<iframe src='https://evil.test'></iframe>\n</div>",
        "[click](javascript:alert(1))",
        "[click](data:text/html;base64,PHNjcmlwdD4=)",
        "<javascript:alert(1)>",
        '[x](https://ok.test "\\" onmouseover=alert(1) ")',
    ],
)
def test_advisory_html_and_unsafe_links_are_inert(body) -> None:
    """Advisories quote exploits, and readers render this field as HTML."""
    for tag, attributes in Tags(describe(body)).found:
        assert tag in {"p", "a"}
        assert set(attributes) <= {"href", "title"}
        assert attributes.get("href", "https:").startswith("https:")


def test_quoted_tags_and_placeholders_stay_visible() -> None:
    """These vanished when a reader took them for real tags."""
    html = describe("Send <script> to /api/<name>")

    assert "Send &lt;script&gt; to /api/&lt;name&gt;" in html


def test_urls_become_links_but_file_names_do_not() -> None:
    """.py, .sh and .md are real top-level domains, so guessing would link to strangers."""
    html = describe("See https://example.com/a?b=1&c=2. Affects setup.py, run.sh and evil.com")

    links = [attributes["href"] for tag, attributes in Tags(html).found if tag == "a"]
    assert links == ["https://example.com/a?b=1&c=2"]


def test_metadata_is_escaped_and_not_read_as_markdown() -> None:
    html = describe(
        "Body",
        cve_id="CVE-2026-1",
        cwes=[{"cwe_id": "CWE-79"}],
        vulnerabilities=[
            {
                "package": {"ecosystem": "pip", "name": "__init__*"},
                "vulnerable_version_range": ">= 1, < 2",
            }
        ],
    )

    assert html == (
        "<p>CVE-2026-1 · CWE-79</p>\n"
        "<p>Affected:</p>\n"
        "<ul>\n<li>pip/__init__* &gt;= 1, &lt; 2</li>\n</ul>\n"
        "<hr />\n"
        "<p>Body</p>\n"
    )


@pytest.mark.parametrize("entity", ["&#27;", "&#0;", "&#8;", "&#xFFFE;", "&#xD800;"])
def test_character_references_cannot_smuggle_in_invalid_xml(entity) -> None:
    """They are decoded after the raw text has been cleaned."""
    assert generate_feed([{**ADVISORY, "description": f"a{entity}b"}])


def test_cvss_is_recovered_from_a_feed_in_the_old_plain_text_format(tmp_path) -> None:
    """The first rebuild after this change reads a feed published before it."""
    old = {
        **ADVISORY,
        "published_description": "CVE-2026-1 · CVSS 9.8 (CVSS:3.1/AV:N) · CWE-79\n\n---\n\n## Body",
    }
    feed = tmp_path / "feed.xml"
    feed.write_bytes(generate_feed([old]))

    recovered = read_published_advisories(str(feed))

    assert recovered[0]["cvss"] == {"score": "9.8", "vector_string": "CVSS:3.1/AV:N"}
