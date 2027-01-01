"""Vulnerabilities being exploited, from CISA's Known Exploited Vulnerabilities list.

An advisory's severity says how bad a vulnerability could be. This says that it
is being used. The two often disagree, and exploitation can start long after the
advisory was read, so each entry is an item of its own, dated when CISA added it.

An entry says nothing about versions. Those come from the advisory for the same CVE, if
another source has it. For a product that is only watched here, such as the Linux kernel,
`ubuntu: linux` adds which releases of Ubuntu have a fix in the package of that name.
"""

import logging
import re
from typing import Any

from vulnfeed.config import entries
from vulnfeed.sources import SourceResult, osv
from vulnfeed.sources.http import get_with_retries

log = logging.getLogger("vulnfeed")

CATALOGUE_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
ENTRY_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="

# Takes the place of a severity, above critical.
EXPLOITED = "exploited"

# How many of a product's latest entries to look up in Ubuntu's records. The kernel's are
# over half a megabyte each.
LOOKED_UP = 10


def product_name(product: Any) -> str:
    """A config entry as shown to readers. It is a name, or a mapping with one in it."""
    return str((product.get("name") if isinstance(product, dict) else product) or "")


def fetch_catalogue() -> list[dict]:
    return get_with_retries(CATALOGUE_URL, headers={}).json()["vulnerabilities"]


def _product_pattern(product: Any) -> re.Pattern:
    """Match a product's words in order, whatever separates them.

    CISA is not consistent: WordPress itself is listed both as "WordPress, Core"
    and as "WordPress, WordPress Core".
    """
    words = re.findall(r"[^\W_]+", product_name(product))
    if not words:
        raise ValueError(f"product {product!r} has no words to match")
    return re.compile(rf"(?<![^\W_]){r'[\W_]*'.join(words)}(?![^\W_])", re.IGNORECASE)


def normalise(entry: dict, label: str) -> dict:
    """Bring a catalogue entry into the shared advisory shape."""
    cve_id = entry["cveID"]
    # A list of links, some with a title in front, separated by " ; ".
    links = [note for note in (entry.get("notes") or "").split(" ; ") if note.startswith("http")]

    description = [
        entry.get("shortDescription") or "",
        f"CISA added this to its list of known exploited vulnerabilities on {entry['dateAdded']}.",
    ]
    if entry.get("dueDate"):
        description.append(f"US federal agencies were given until {entry['dueDate']} to fix it.")
    if entry.get("knownRansomwareCampaignUse") == "Known":
        description.append("It has been used in ransomware attacks.")
    if links:
        description.append("\n".join(f"- {link}" for link in links))

    return {
        # Not the CVE alone, which is what an OSV record for it would use.
        "ghsa_id": f"KEV-{cve_id}",
        "cve_id": cve_id,
        "html_url": f"{ENTRY_URL}{cve_id}",
        "summary": entry.get("vulnerabilityName") or cve_id,
        "description": "\n\n".join(description),
        "severity": EXPLOITED,
        "published_at": entry["dateAdded"],
        "cwes": [{"cwe_id": cwe_id} for cwe_id in entry.get("cwes") or []],
        "repo": label,
    }


def add_ubuntus_details(advisories: list[dict], package: str) -> None:
    """Add Ubuntu's score and fixes to the latest entries. Raises the first failure."""
    latest = sorted(advisories, key=lambda advisory: advisory["published_at"], reverse=True)
    for advisory in latest[:LOOKED_UP]:
        advisory |= osv.fetch_ubuntus_details(advisory["cve_id"], package)


def fetch_advisories(feed_config: dict, token: str | None = None) -> SourceResult:
    """Find every product in one `source: kev` config entry. CISA needs no token."""
    result = SourceResult()

    patterns, packages = {}, {}
    for product in entries(feed_config, "products"):
        label = f"kev:{product_name(product)}"
        if isinstance(product, dict) and product.get("ubuntu"):
            packages[label] = str(product["ubuntu"])
        try:
            patterns[label] = _product_pattern(product)
        except ValueError as exc:
            log.error("Skipping kev entry: %s", exc)
            result.failed.append(f"kev {exc}")
    if not patterns:
        return result

    try:
        catalogue = fetch_catalogue()
    except Exception as exc:
        for label in patterns:
            result.record_failure(label, exc)
        return result

    for label, pattern in patterns.items():
        try:
            listed = [
                entry
                for entry in catalogue
                if pattern.search(f"{entry.get('vendorProject')} {entry.get('product')}")
            ]
            advisories = result.normalise_all(label, listed, normalise)
        except Exception as exc:
            result.record_failure(label, exc)
            continue

        if label in packages:
            try:
                add_ubuntus_details(advisories, packages[label])
            except Exception as exc:
                # That it is being exploited matters most, and is known without these.
                result.record_warning(f"Could not read Ubuntu's records for {label}: {exc}")

        # Most products are never listed, so finding nothing is not worth a warning.
        result.record_success(label, advisories)

    return result
