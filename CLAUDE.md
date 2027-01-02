
# VulnFeed

Aggregated security advisory RSS feed for chosen open source projects. Scheduled every hour via GitHub Actions, and published to GitHub Pages.

## Tech Stack

- Python 3.12
- feedgen, requests, PyYAML, markdown-it-py, cvss
- pytest for testing
- ruff for linting and formatting

## Project Structure

```
vulnfeed/
├── config.yaml              # List of GitHub repos to monitor (edit this to customize)
├── vulnfeed/
│   ├── __main__.py          # Command line
│   ├── run.py               # One run: fetch, publish, send alerts
│   ├── config.py            # Reads config.yaml
│   ├── advisory.py          # Helpers for reading a single advisory
│   ├── aggregate.py         # Merges copies, applies limits
│   ├── feed.py              # Writes the RSS feed, and reads it back
│   ├── page.py              # Landing page
│   ├── applications.py      # Which application an advisory is about, for the page's filter
│   ├── notifications.py     # Webhook alerts for new advisories
│   ├── sources/             # Pluggable advisory sources
│   │   ├── __init__.py      # SourceResult, source registry
│   │   ├── http.py          # Shared retry/timeout/pagination plumbing
│   │   ├── github.py        # Repository security advisories
│   │   ├── ghsa.py          # GitHub Advisory Database, by package
│   │   ├── cve.py           # The CVE Program's own list, by product
│   │   ├── osv.py           # CVEs from OSV.dev, by repository or package
│   │   ├── rss.py           # Projects' own RSS, Atom and JSON feeds, such as Drupal's
│   │   └── kev.py           # CISA known exploited vulnerabilities, by product
│   └── templates/index.html # Landing page template (string.Template)
├── tests/test_vulnfeed.py   # Unit tests
├── tests/test_cli.py        # Command line tests
├── tests/test_ghsa.py       # Advisory database source tests
├── tests/test_cve.py        # CVE list source tests
├── tests/test_osv.py        # OSV.dev source and merging tests
├── tests/test_rss.py        # RSS source tests
├── tests/test_kev.py        # Known exploited vulnerabilities tests
├── tests/test_description.py # Item description HTML tests
├── tests/test_index.py      # Landing page tests
├── tests/test_applications.py # Application names tests
├── tests/test_shared_cve.py # One CVE in several projects
├── tests/test_integration.py # Local-HTTP end-to-end tests
├── tests/test_notifications.py # Webhook alert tests
├── tests/test_resilience.py # Bad data, config and target failures
├── tests/test_workflow.py   # Workflow concurrency tests
├── tests/test_commit_and_push.py # CI commit script tests
├── worker/                  # Cloudflare Worker that starts the workflow every hour
│   ├── index.mjs            # The Worker
│   ├── index.test.mjs       # Its tests
│   └── wrangler.toml        # Its schedule and settings
├── requirements.txt         # Python dependencies
├── pyproject.toml            # ruff and pytest config
├── .github/
│   ├── commit-and-push.sh   # Commits generated files, retrying if main moved
│   ├── dependabot.yml       # Weekly pip and github-actions updates
│   └── workflows/
│       ├── update-feed.yml  # Checks, scheduled feed build, Pages deploy
│       └── codeql.yml       # CodeQL analysis
└── public/
    ├── feed.xml             # Generated RSS feed (committed by CI, served by GitHub Pages)
    └── index.html           # Generated landing page (committed by CI)
```

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Commands

- `python -m vulnfeed` — run the feed generator (set GITHUB_TOKEN env var for API access)
- `python -m vulnfeed --dry-run` — fetch and report counts without writing anything
- `python -m vulnfeed --index-only` — rebuild the landing page from the published feed
- `python -m vulnfeed --test-alert` — send a test message to the webhook (set VULNFEED_WEBHOOK_URL)
- `python -m pytest tests/ -v` — run tests
- `node --test worker/index.test.mjs` — run the Cloudflare Worker's tests
- `ruff check .` — lint
- `ruff format --check .` — check formatting
- `ruff format .` — auto-format
- `mypy` — type check (everything in vulnfeed/)

---

<!-- BACKLOG.MD MCP GUIDELINES START -->

<CRITICAL_INSTRUCTION>

## BACKLOG WORKFLOW INSTRUCTIONS

This project uses Backlog.md MCP for all task and project management activities.

**CRITICAL GUIDANCE**

- If your client supports MCP resources, read `backlog://workflow/overview` to understand when and how to use Backlog for this project.
- If your client only supports tools or the above request fails, call `backlog.get_backlog_instructions()` to load the tool-oriented overview. Use the `instruction` selector when you need `task-creation`, `task-execution`, or `task-finalization`.

- **First time working here?** Read the overview resource IMMEDIATELY to learn the workflow
- **Already familiar?** You should have the overview cached ("## Backlog.md Overview (MCP)")
- **When to read it**: BEFORE creating tasks, or when you're unsure whether to track work

These guides cover:
- Decision framework for when to create tasks
- Search-first workflow to avoid duplicates
- Links to detailed guides for task creation, execution, and finalization
- MCP tools reference

You MUST read the overview resource to understand the complete workflow. The information is NOT summarized here.

</CRITICAL_INSTRUCTION>

<!-- BACKLOG.MD MCP GUIDELINES END -->
