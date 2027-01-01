"""Which application an advisory is about, for the filter on the landing page.

An advisory's label says where it came from, and one application has several of those:
GitLab's are `osv:gitlab.com/gitlab-org/gitlab`, `rss:GitLab` and `kev:gitlab`. The names
under `applications:` in the config bring them together.
"""

import re

from vulnfeed.config import entries
from vulnfeed.sources.kev import product_name

# The site that hosts a repository, which says nothing about what is in it. Without this,
# everything on gitlab.com would count as GitLab.
HOST = re.compile(r"^[\w-]+(?:\.[\w-]+)+/(?=[^/]+/)")


def load_applications(config: dict) -> dict[str, re.Pattern]:
    """Each application's name, and what to look for in a label to recognise it.

    Words match in order, whatever separates them. A number may follow, as in
    `postgresql-16` and `php8.3`, but no letters: PHP is not phpMyAdmin.
    """
    applications = {}
    for entry in entries(config, "applications"):
        name = product_name(entry).strip()
        also = entries(entry, "also") if isinstance(entry, dict) else []
        spellings = [re.findall(r"[^\W_]+", str(text or "")) for text in (name, *also)]
        # One without any words would match every label.
        alternatives = "|".join(r"[\W_]*".join(words) for words in spellings if words)
        if name and alternatives:
            applications[name] = re.compile(
                rf"(?<![^\W_])(?:{alternatives})(?![^\W\d_])", re.IGNORECASE
            )
    return applications


def application_of(label: str, applications: dict[str, re.Pattern]) -> str:
    """The first application that a label matches, or else what the label itself names."""
    # The source goes first. `composer:vendor/widget` is not about Composer.
    target = label.partition(":")[2] or label
    searched = HOST.sub("", target)
    return next((name for name, words in applications.items() if words.search(searched)), target)
