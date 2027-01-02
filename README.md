# VulnFeed

Aggregated security advisory RSS feed for the open source projects you choose.

## How it works

1. `python -m vulnfeed` reads `config.yaml` to get the list of projects to monitor.
2. It fetches their advisories from GitHub or their own feeds, CVEs reported by others
   from the CVE list and OSV.dev, and any vulnerability CISA lists as being exploited.
3. It deduplicates/sorts advisories and generates an RSS feed at `public/feed.xml`,
   with each advisory's Markdown converted to HTML. Any HTML in an advisory is shown as text.

## Configuration

`config.yaml` controls which repositories are monitored and how much history the feed keeps.

```yaml
site:
  url: https://<username>.github.io/vulnfeed
  github: https://github.com/<username>/vulnfeed

feed:
  max_items: 100        # most recent advisories to publish
  # min_per_project: 5  # optional: also include at least this many per repo or package
  # max_age_days: 365   # optional: also drop anything older than this

# applications:         # optional: names for the filter on the page
#   - Project name
#   - name: Other project
#     also: [other-name]

feeds:
  - source: github
    repos:
      - owner/repo

  - source: ghsa
    packages:
      - ecosystem: composer
        name: vendor/package

  - source: cve
    products:
      - Product Name

  - source: osv
    repos:
      - owner/repo
    packages:             # optional
      - ecosystem: Packagist
        name: vendor/package
        # without: other  # optional: leave out CVEs that are in this package as well

  - source: rss
    feeds:
      - name: Project name
        url: https://example.org/security/rss.xml
        # category: security  # optional: only items in this category
        # match: Example      # optional: only items with this in their title or link
        # contains: CVE-      # optional: only items with this in their text
        # follow_links: true  # optional: if the feed has only titles, read each page
        # pages: 2            # optional: read more pages, as ?page=1 and so on
        # link: https://example.org/security  # optional: if the feed's own links are broken

  - source: kev
    products:
      - product name
      # - name: linux kernel  # optional: add which releases of Ubuntu have the fix
      #   ubuntu: linux       #           in this package
```

### Sources

`source: github` fetches advisories from each repository's own security tab. This only
returns advisories the project itself authored there.

`source: ghsa` searches the global GitHub Advisory Database for advisories affecting a
published package. Use it to catch advisories filed by third-party reporters, ecosystem
maintainers, or CVE assigners, which never appear in the repository's security tab.

Most projects want both. `ecosystem` accepts the values GitHub's advisory API uses —
`npm`, `pip`, `composer`, `rubygems`, `go`, `maven`, `nuget`, `rust`, and others — and
`name` is the package name as published in that ecosystem.

A package name that does not exist returns no results rather than an error, so the run
logs `No advisories found for <package>; check the package name` to make a typo visible.

`source: cve` reads the [CVE Program's own list](https://github.com/CVEProject/cvelistV5), which
every other database copies. It is updated every hour, and each CVE says which versions are
affected. Use it for anything that is assigned CVEs, as the copies come later: about a day for
Ubuntu's, and up to several weeks for OSV's. Items appear as `cve:` and the product.

`products` are full names as they are in the list, ignoring capitals, spaces and punctuation, so
`argo-cd` is the same as `Argo CD`. Put the maker's name in front if the product's says too
little by itself, as in `nodejs node`. A name ending in `/*` is a maker, and matches all of its
products: `Kubernetes/*`. To find a name, look up an earlier CVE of the product on
[cve.org](https://www.cve.org), under **Product Status**. A misspelled one cannot be detected, as
most products have no new CVE in a given week. Only the last five days are read, so a product
that you add starts with its CVEs from those.

`source: osv` searches [OSV.dev](https://osv.dev) by repository. Use it for the history of a
project, as it has every CVE that was ever linked to it. They appear as `osv:owner/repo`. As with
packages, a repository with no results is reported in case the name is wrong. For a repository
that is not on GitHub, give its full URL, such as `https://gitlab.com/gitlab-org/gitlab`.

It can also search by package. Use this for projects whose security team gives OSV its own
advisories, as Drupal does for core (`drupal/core`) and modules (`drupal/webform`): those
arrive on the day, while a CVE can take weeks. `ecosystem` must be spelled as
[OSV spells it](https://ossf.github.io/osv-schema/#defined-ecosystems), so `Packagist`
rather than `composer`.

For software that you install from Ubuntu or Debian, add their package of it too, such as
`openssh` with the ecosystem `Ubuntu`. Each CVE then says which of their releases have a fix, and
in which version of the package. They appear as `osv:Ubuntu:openssh`. Their own notices (`USN-…`
and `DSA-…`) are left out if they only repeat CVEs, because each of those is already an item.
What is left is mostly about updates that broke something.

An item is kept up to date when a fix is released, but that does not send an alert.

Some packages are named after their version, such as `postgresql-16`, so add the one in each
release that you use. Ubuntu looks into some CVEs for two packages that share code, as it does for
MySQL and MariaDB. `without: mysql-8.0` leaves those out of MariaDB's.

A name ending in `*` matches every package that starts the same way, so `drupal/*` is every
Drupal module. `min_per_project` does not apply to these. This downloads
OSV's file for the whole ecosystem on each run: 12 MB for `Packagist`, but over 200 MB for
`npm`.

`source: rss` reads a project's own feed of security advisories, in RSS, Atom or JSON Feed. Use
it for projects that publish on their own site, such as Drupal and Grafana, as the copies in
OSV can be weeks late. Items appear as `rss:` and the `name` you give. A feed only lists its
latest items, so ones already published stay when they scroll off it.

The severity comes from the title, where it has to stand between dashes, as in
`Key auth - Moderately critical - Access bypass - SA-CONTRIB-2026-0419`. Drupal's five
levels become `CRITICAL` (highly critical and critical), `MEDIUM` (moderately critical) and
`LOW` (less critical and not critical). Otherwise it is the worst CVSS score or rating in the
text. An item about several CVEs is left unrated if some of them have none, unless one is
critical already. A title such as "Upcoming critical security release" is enough if there is
nothing else to go by.

Some projects use a feed to give notice of a critical release before it comes out, as Drupal,
PHP and Node.js do. Such a notice is always sent as an alert, either because its title says
critical or because it has no rating. If the feed
has other news in it too, set `category` to keep only the items the project has put in that
category. One that matches nothing is reported, in case it is misspelled. `match` keeps only
the items with some text in their title or link, ignoring capitals. It can be a list, and then
an item needs all of them. `contains` does the same with the text in the feed: GitLab's releases
that only fix bugs do not have `CVE-` in it. Finding none is not reported, as there may just be
nothing new.

Some feeds have nothing but titles. With `follow_links: true` the text comes from the pages that
the latest ten items link to, if they are on the same site as the feed. This is also how to follow
a project that only sends e-mails: [mail-archive.com](https://www.mail-archive.com) has a feed of
many mailing lists, at `https://www.mail-archive.com/<address of the list>/maillist.xml`.

`source: kev` watches CISA's
[Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
list, which records vulnerabilities that attackers are using. Each match is an item of its
own, marked `EXPLOITED` and dated when CISA added it, even if the advisory is already in the
feed. `products` are matched as whole words against CISA's vendor and product names, ignoring
capitals and punctuation. A misspelled product cannot be detected, because most products are
never listed.

CISA does not say which versions are affected. If another source has an advisory for the same
CVE, its score and versions are added. A product that is only watched here, such as the Linux
kernel, can be given the name of its package in Ubuntu, to add which releases have the fix.

The same advisory arriving from several sources is published once, matched by GHSA ID and
then by CVE ID. It keeps the repository's name, link and date, and takes everything else from
whichever record has more detail. The CVE list and then OSV come last, and only fill in what is
missing, such as the CVE number, severity, CVSS score or affected versions. Only advisories that
a project did not publish itself appear under a package, `cve:` or `osv:` name.

Projects that share a library can each publish an advisory for the same CVE. Those are all
kept, as are OSV's records for repositories with different owners. A package's name does not
say which project it belongs to, so it is merged if only one project has that CVE, and shown
separately if several do.

The `feed:` section is optional. Omit it and the defaults apply: `max_items: 100`, no
minimum per project and no age limit. Limits are applied after advisories are sorted
newest-first, so it is always the most recent ones that are kept.

`min_per_project` stops busy projects crowding out quiet ones. Any repository or package
with fewer than that many advisories in the feed has its next most recent ones added, on
top of `max_items`. Advisories older than `max_age_days` are never added.

Advisories that GitHub has withdrawn are excluded automatically.

### Filters on the page

The page can be filtered by application and by severity. What you choose is kept in the address,
so you can bookmark it: `?application=GitLab&severity=critical&severity=high`. Filters do not
change the RSS feed.

One application often has several sources, each with its own label, such as `php/php-src`,
`rss:PHP news` and `osv:Ubuntu:php8.3`. List its name under `applications:` to bring them
together:

```yaml
applications:
  - PHP
  - name: Docker
    also: moby          # one name, or a list
```

A name is matched as whole words, ignoring capitals and punctuation, and a number may follow.
`also` is for labels without the name in them, such as `moby/buildkit`. If several match, the
first in the list is used. Anything that matches none is in the filter under its own name, such
as `owner/repo`.

### Notifications

VulnFeed can post each new advisory to a webhook, such as a Rocket.Chat, Slack or Discord
channel. This is off unless `config.yaml` has a `notifications:` section:

```yaml
notifications:
  min_severity: critical  # low, medium, high, critical or exploited (default: critical)
  format: rocketchat      # rocketchat, slack, discord or json (default: json)
```

To set it up:

1. Create an incoming webhook in Rocket.Chat, Slack or Discord and copy its URL.
2. In your repository, go to **Settings → Secrets and variables → Actions** and add a
   repository secret named `VULNFEED_WEBHOOK_URL` with that URL. Do not put the URL in
   `config.yaml`: anyone who has it can post to your channel.
3. Add the section above to `config.yaml`.
4. Check that it works: go to **Actions → Update security feed → Run workflow**, tick **Send
   a test alert instead of updating the feed**, and run it. A message labelled as a test
   should appear in the channel. If it cannot be delivered, the run fails and says why.

In Rocket.Chat, an administrator does step 1 under **Administration → Workspace →
Integrations → New → Incoming**: turn on **Enabled**, fill in **Post to channel**, and set
**Post as** to `rocket.cat` or another account with the `bot` role. Leave **Script enabled**
off. GitHub's servers have to be able to reach your Rocket.Chat server, and the URL should
start with `https://`. One that redirects is reported as a failure. `HTTP 500` can mean that
the URL is wrong or incomplete, and `ConnectionError` or `ConnectTimeout` that the server
cannot be reached.

An alert has the title, CVSS score, date, affected versions and first few lines of the advisory,
and which releases of Ubuntu or Debian have a fix. A fix often comes later, so there is also a link
to Ubuntu's page for the CVE.

`format: json` is for use with your own endpoint. It sends `title`, `url`, `severity`,
`previous_severity`, `project`, `ghsa_id`, `cve_id`, `published_at`, `cvss_score` and `excerpt`,
and the lists `affected` and `distribution_fixes`. `previous_severity` is empty for a new advisory.

An advisory with no severity is announced too, because it might be critical. The exception
is a package matched by a name ending in `*`. It is announced once another source gives it a
severity, or straight away if you list the package by name as well.

Vulnerabilities on CISA's list are announced whatever `min_severity` is, even if you were
already told about the advisory. Use `min_severity: exploited` to hear about nothing else.

An advisory whose severity is raised to `min_severity` or above is announced at that point,
whatever its age, and the message says what it was before. If you were already told about it,
you are not told again. A rating that differs between sources can cause a second alert after
one of them has been down.

An advisory is new if it was not in the feed that was last published, so turning
notifications on does not announce what is already there. Neither does changing
`min_severity`. An advisory more than 30 days old is not announced when it first appears. If a
run fails, the next one announces what it missed. If the feed cannot be pushed after alerts
were sent, the next run sends them again.

If an alert cannot be delivered after several attempts, or the webhook asks for a wait of
more than a minute, the feed is still published and the run's summary names the advisory.
That alert is not sent again.

### When something fails

A repository or package that cannot be fetched does not stop the others. Its advisories
that are already in the feed stay there until it can be fetched again, and the run still
succeeds. Failed targets, invalid config entries and package names that match nothing are
listed in the run's summary on the **Actions** tab.

The run fails, leaving the published feed unchanged, if nothing at all could be fetched. That
includes a `config.yaml` with no valid entries. It also fails if you use the GitHub sources
and neither worked, even if OSV or CISA did.

A server that asks for a wait of more than a minute counts as a failure, and is tried again
on the next run. If building the feed hangs, it is stopped after 30 minutes.

An advisory that cannot be rendered is logged and left out. So is a record that cannot be
read, and the summary says how many. If that is all of them, the target counts as failed.

## Subscribe

After GitHub Pages is enabled for your fork, your feed URL will follow this pattern:

`https://<username>.github.io/vulnfeed/feed.xml`

## Fork and customize

1. Fork this repository.
2. Edit `config.yaml` and list the repositories you want to monitor.
3. In your fork, go to **Settings → Pages** and set **Source** to **GitHub Actions**.
4. The workflow is scheduled four times an hour, at 7, 22, 37, and 52 minutes past. You can also run it manually from
   the **Actions** tab. A run that finds nothing new updates the time on the site, but does not
   add a commit. A push to `main` does not fetch anything, so until the next run the site shows
   when the feed in the repository was built.

### Running on time

GitHub starts scheduled runs late and skips many of them, so several hours can pass without one.
To be told sooner, have something else start the workflow every hour: a Cloudflare Worker, which
needs only a free account, or a server of your own.

Either one needs a
[fine-grained personal access token](https://github.com/settings/personal-access-tokens/new)
with access to only this repository, and the permission **Actions: Read and write**. When the
token expires the hourly runs stop, so make a note to replace it before then.

GitHub's own schedule stays as a fallback. Nobody is alerted twice if both start a run, because
they wait for each other.

#### With a Cloudflare Worker

The Worker is in `worker/`. You need [Node.js](https://nodejs.org/) to deploy it.

1. In a fork, set `GITHUB_REPO` in `worker/wrangler.toml` to your own repository.
2. Log in to Cloudflare, and save the token. Answer yes when asked whether to create the Worker:

   ```bash
   cd worker
   npx wrangler@4 login
   npx wrangler@4 secret put GITHUB_TOKEN
   ```

3. Deploy it:

   ```bash
   npx wrangler@4 deploy
   ```

It starts the workflow at 47 minutes past each hour. Cloudflare can take 15 minutes to pick up a
new schedule, so the first run may be an hour later. Each one appears in the **Actions** tab as
manually run by you. If none does, the Worker's logs in the Cloudflare dashboard show what GitHub
answered: a 401 means that the token is wrong or has expired.

To replace the token, repeat the `secret put` command. To stop the Worker, run
`npx wrangler@4 delete`.

#### With your own server

1. Save the token in a file that only root can read:

   ```bash
   sudo install -m 600 /dev/null /etc/vulnfeed-auth
   sudo nano /etc/vulnfeed-auth   # one line: Authorization: Bearer <your token>
   ```

2. Add this line to root's crontab, with `sudo crontab -e`:

   ```
   47 * * * * curl -fsS -X POST -H @/etc/vulnfeed-auth -d '{"ref":"main"}' https://api.github.com/repos/<username>/vulnfeed/actions/workflows/update-feed.yml/dispatches
   ```

## Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m vulnfeed
```

### Command-line options

```
--config CONFIG   path to the config file (default: config.yaml)
--output OUTPUT   path to write the RSS feed to (default: public/feed.xml)
--index-only      regenerate index.html without fetching
--dry-run         fetch and report counts without writing any file
--test-alert      send a test message to the webhook, and stop
-v, --verbose     enable debug logging
```

### GitHub API authentication

For higher API limits and authenticated advisory access, set `GITHUB_TOKEN` before running:

```bash
export GITHUB_TOKEN="<your_github_token>"
python -m vulnfeed
```

Only published advisories are requested, so drafts and private reports that your token can
read stay out of the feed.

## Running tests

```bash
python -m pytest tests/ -v
node --test worker/index.test.mjs   # the Cloudflare Worker
```

## Lint, format and type checks

```bash
ruff check .
ruff format --check .
mypy
```

These run in CI on every push and pull request, alongside the test suite.
