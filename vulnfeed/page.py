"""The landing page, made from templates/index.html."""

import os
import re
from datetime import UTC, datetime
from html import escape
from string import Template

from vulnfeed.advisory import UNKNOWN_DATE, cvss_summary, published_at
from vulnfeed.applications import application_of, load_applications
from vulnfeed.config import entries, feed_entries
from vulnfeed.sources import ghsa, kev, osv, rss

TEMPLATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")

# Worst first. Anything else is shown as it is, and counts as unknown.
SEVERITY_CLASSES = (kev.EXPLOITED, "critical", "high", "medium", "low")


def _load_template(name: str) -> Template:
    with open(os.path.join(TEMPLATE_PATH, name)) as template_file:
        return Template(template_file.read())


def _format_date(advisory: dict) -> str:
    published = published_at(advisory)
    if published == UNKNOWN_DATE:
        return "date unknown"
    return published.strftime("%-d %b %Y")


def render_advisory(advisory: dict, applications: dict[str, re.Pattern] | None = None) -> str:
    application = application_of(advisory.get("repo", ""), applications or {})
    severity = (advisory.get("severity") or "unknown").lower()
    badge_class = severity if severity in SEVERITY_CLASSES else "unknown"

    meta = [_format_date(advisory)]
    if advisory.get("cve_id"):
        meta.append(escape(advisory["cve_id"]))
    cvss = cvss_summary(advisory)
    if cvss:
        meta.append(escape(cvss))

    meta_spans = "".join(f"<span>{part}</span>" for part in meta)

    return (
        f'    <li class="advisory" data-application="{escape(application)}"'
        f' data-severity="{badge_class}">\n'
        '      <div class="advisory-head">\n'
        f'        <span class="badge {badge_class}">{escape(severity.upper())}</span>\n'
        f'        <span class="origin">{escape(advisory.get("repo", ""))}</span>\n'
        "      </div>\n"
        f'      <a class="summary" href="{escape(advisory.get("html_url", ""))}">'
        f"{escape(advisory.get('summary', 'Untitled advisory'))}</a>\n"
        f'      <div class="advisory-meta">{meta_spans}</div>\n'
        "    </li>"
    )


def _render_advisories(advisories: list[dict] | None, applications: dict[str, re.Pattern]) -> str:
    if advisories is None:
        return (
            '  <p class="empty">The feed has not been generated yet. '
            "It is rebuilt several times a day by GitHub Actions.</p>"
        )
    if not advisories:
        return '  <p class="empty">No advisories are currently published.</p>'

    items = "\n".join(render_advisory(advisory, applications) for advisory in advisories)
    return f'  <ul class="advisories">\n{items}\n  </ul>'


def _render_application_options(
    advisories: list[dict] | None, applications: dict[str, re.Pattern]
) -> str:
    """Every application in the config, and any other that has an advisory.

    Ones without an advisory are there so that a bookmarked filter does not start showing
    everything when the last one drops out of the feed.
    """
    found = {
        application_of(advisory.get("repo", ""), applications) for advisory in advisories or []
    }
    # An empty value is what stands for all of them.
    names = sorted((found | set(applications)) - {""}, key=str.casefold)
    return "\n".join(f"        <option>{escape(name)}</option>" for name in names)


def _render_severity_options() -> str:
    return "\n".join(
        f'      <label><input type="checkbox" name="severity" value="{severity}">'
        f' <span class="badge {severity}">{severity.capitalize()}</span></label>'
        for severity in (*SEVERITY_CLASSES, "unknown")
    )


def _render_targets(config: dict) -> str:
    """List what each configured source watches, whichever sources are in use."""
    groups = []
    for feed in feed_entries(config):
        source = feed.get("source")
        if source == "github":
            targets = [str(repo) for repo in entries(feed, "repos")]
            heading = "Repository security advisories"
        elif source == "ghsa":
            packages = entries(feed, "packages")
            targets = [ghsa.package_label(package) for package in packages]
            heading = "Advisory database, by package"
        elif source == "osv":
            targets = [osv.repository_name(repo) for repo in entries(feed, "repos")]
            packages = entries(feed, "packages")
            targets += [osv.package_name(package) for package in packages]
            heading = "CVEs from OSV.dev, by repository or package"
        elif source == "cve":
            targets = [str(product) for product in entries(feed, "products")]
            heading = "The CVE list, by product"
        elif source == "kev":
            targets = [kev.product_name(product) for product in entries(feed, "products")]
            heading = "Known exploited vulnerabilities, by product"
        elif source == "rss":
            labels = [rss.feed_label(item) for item in entries(feed, "feeds")]
            targets = [label.removeprefix(rss.LABEL_PREFIX) for label in labels]
            heading = "Projects' own advisory feeds"
        else:
            continue

        if not targets:
            continue

        listed = "\n".join(f"    <li>{escape(target)}</li>" for target in targets)
        groups.append(f'  <p>{escape(heading)}</p>\n  <ul class="targets">\n{listed}\n  </ul>')

    return "\n".join(groups) if groups else "  <p>Nothing is configured.</p>"


def generate_index(
    config: dict, advisories: list[dict] | None = None, updated: datetime | None = None
) -> str:
    """Render the published landing page.

    `updated` is when the advisories were fetched, which is not always now. It is left
    out of the page if unknown, because a wrong time could hide that updates stopped.

    `advisories` is None when the page is rebuilt without fetching (--index-only),
    which renders a placeholder rather than claiming there are no advisories.
    """
    applications = load_applications(config)
    site = config.get("site", {})
    site_url = site.get("url", "")
    feed_url = f"{site_url}/feed.xml" if site_url else "feed.xml"

    if advisories is None:
        status_line = "Rebuilt several times a day by GitHub Actions."
        heading = "Latest advisories"
    else:
        status_line = f"{len(advisories)} advisories"
        if updated:
            when = updated.astimezone(UTC).strftime("%-d %b %Y at %H:%M UTC")
            status_line += f", last updated {when}"
        status_line += "."
        heading = f"Latest advisories ({len(advisories)})"

    return _load_template("index.html").substitute(
        feed_href=escape(feed_url),
        feed_url=escape(feed_url),
        github_url=escape(site.get("github", "")),
        status_line=escape(status_line),
        advisories_heading=escape(heading),
        application_options=_render_application_options(advisories, applications),
        severity_options=_render_severity_options(),
        advisory_items=_render_advisories(advisories, applications),
        target_items=_render_targets(config),
    )
