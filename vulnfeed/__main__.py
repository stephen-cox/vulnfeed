"""The command line: python -m vulnfeed"""

import argparse
import os
import sys

from vulnfeed.notifications import WEBHOOK_URL_VARIABLE
from vulnfeed.run import main


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m vulnfeed", description="Generate the aggregated security advisory feed."
    )
    parser.add_argument("--config", default="config.yaml", help="path to the config file")
    parser.add_argument("--output", default="public/feed.xml", help="path to write the RSS feed to")
    parser.add_argument(
        "--index-only", action="store_true", help="regenerate index.html without fetching"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="fetch and report counts without writing any file"
    )
    parser.add_argument(
        "--test-alert", action="store_true", help="send a test message to the webhook, and stop"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    sys.exit(
        main(
            config_path=args.config,
            output_path=args.output,
            token=os.getenv("GITHUB_TOKEN"),
            index_only=args.index_only,
            dry_run=args.dry_run,
            verbose=args.verbose,
            summary_path=os.getenv("GITHUB_STEP_SUMMARY"),
            webhook_url=os.getenv(WEBHOOK_URL_VARIABLE),
            test_alert=args.test_alert,
        )
    )
