"""Reading config.yaml, where a list or a whole section may have been left blank."""

import yaml

# Retention defaults, applied when config.yaml has no `feed:` section so
# existing forks keep working untouched.
DEFAULT_MAX_ITEMS = 100
DEFAULT_MAX_AGE_DAYS: int | None = None
DEFAULT_MIN_PER_PROJECT = 0


def load_config(config_path: str = "config.yaml") -> dict:
    with open(config_path) as config_file:
        config = yaml.safe_load(config_file)
    if not isinstance(config, dict):
        raise ValueError(f"{config_path} has no settings in it")
    # A section left blank is read as None. That means the same as leaving it out.
    return {section: value for section, value in config.items() if value is not None}


def entries(section: dict, key: str) -> list:
    """A list from the config, which is empty if the key is missing or left blank.

    A single value counts as a list of one. Ignoring it would leave a gap in what is
    watched without saying so.
    """
    value = section.get(key)
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def feed_entries(config: dict) -> list[dict]:
    """The entries under `feeds:`, without any that are not a mapping."""
    return [feed for feed in entries(config, "feeds") if isinstance(feed, dict)]


def feed_limits(config: dict) -> tuple[int | None, int | None, int]:
    """Read retention limits from the optional `feed:` config section."""
    feed_config = config.get("feed") or {}
    return (
        feed_config.get("max_items", DEFAULT_MAX_ITEMS),
        feed_config.get("max_age_days", DEFAULT_MAX_AGE_DAYS),
        feed_config.get("min_per_project") or DEFAULT_MIN_PER_PROJECT,
    )
