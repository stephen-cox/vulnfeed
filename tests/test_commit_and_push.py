"""Runs the workflow's commit script against real repositories."""

import os
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vulnfeed.feed import generate_feed
from vulnfeed.page import generate_index

SCRIPT = Path(__file__).parent.parent / ".github" / "commit-and-push.sh"

# Keep the developer's own git config (signing, hooks, default branch) out of it.
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=ENV, check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


@pytest.fixture
def repos(tmp_path):
    """An origin, the job's shallow checkout, and someone else's clone."""
    origin = tmp_path / "origin.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    other = tmp_path / "other"
    git(tmp_path, "clone", "-q", str(origin), str(other))
    git(other, "config", "user.name", "Someone")
    git(other, "config", "user.email", "someone@example.test")
    git(other, "checkout", "-q", "-B", "main")
    (other / "feed.xml").write_text("old feed\n")
    git(other, "add", ".")
    git(other, "commit", "-q", "-m", "initial")
    git(other, "push", "-q", "-u", "origin", "main")

    job = tmp_path / "job"
    git(tmp_path, "clone", "-q", "--depth", "1", origin.as_uri(), str(job))
    return origin, job, other


def merge_during_each_push(job: Path, other: Path, times: int, path: str = "merged.txt") -> None:
    """Have `other` push to main as the job's push starts, for its first `times` tries."""
    hook = job / ".git" / "hooks" / "pre-push"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(
        f"""#!/usr/bin/env bash
set -e
count=$(cat "{job}.pushes" 2>/dev/null || echo 0)
echo $((count + 1)) > "{job}.pushes"
[ "$count" -lt {times} ] || exit 0
unset GIT_DIR
cd "{other}"
echo "merge $count" >> "{path}"
git add . && git commit -q -m "merge $count" && git push -q
"""
    )
    hook.chmod(0o755)


def run_script(job: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(SCRIPT), "chore: update", "feed.xml"],
        cwd=job,
        env=ENV,
        capture_output=True,
        text=True,
    )


def test_pushes_only_the_named_files(repos) -> None:
    origin, job, _ = repos
    (job / "feed.xml").write_text("new feed\n")
    (job / "stray.txt").write_text("not generated output\n")

    result = run_script(job)

    assert result.returncode == 0, result.stderr
    assert git(origin, "show", "main:feed.xml") == "new feed"
    assert git(origin, "show", "--name-only", "--format=%s|%an", "main").split("\n") == [
        "chore: update|github-actions[bot]",
        "",
        "feed.xml",
    ]


def test_does_not_commit_when_nothing_changed(repos) -> None:
    origin, job, _ = repos
    before = git(origin, "rev-parse", "main")

    result = run_script(job)

    assert result.returncode == 0, result.stderr
    assert git(origin, "rev-parse", "main") == before


def test_rebases_when_main_moved_before_the_push(repos) -> None:
    """Merging a pull request mid-run used to fail the job and lose its output."""
    origin, job, other = repos
    (other / "merged.txt").write_text("merged\n")
    git(other, "add", ".")
    git(other, "commit", "-q", "-m", "merge")
    git(other, "push", "-q")
    (job / "feed.xml").write_text("new feed\n")

    result = run_script(job)

    assert result.returncode == 0, result.stderr
    assert "[rejected]" in result.stderr
    assert git(origin, "log", "--format=%s", "main").splitlines() == [
        "chore: update",
        "merge",
        "initial",
    ]
    assert git(origin, "show", "main:feed.xml") == "new feed"


@pytest.mark.parametrize("merges", [1, 3])
def test_retries_when_main_keeps_moving(repos, merges) -> None:
    origin, job, other = repos
    merge_during_each_push(job, other, times=merges)
    (job / "feed.xml").write_text("new feed\n")

    result = run_script(job)

    assert result.returncode == 0, result.stderr
    assert git(origin, "show", "main:feed.xml") == "new feed"
    assert len(git(origin, "show", "main:merged.txt").splitlines()) == merges
    # Rebased, so the history stays linear with one generated commit on top.
    subjects = git(origin, "log", "--format=%s", "main").splitlines()
    assert subjects[0] == "chore: update"
    assert subjects.count("chore: update") == 1


def test_gives_up_when_main_never_stops_moving(repos) -> None:
    origin, job, other = repos
    merge_during_each_push(job, other, times=1000)
    (job / "feed.xml").write_text("new feed\n")

    result = run_script(job)

    assert result.returncode != 0
    assert "::error::" in result.stdout
    assert git(origin, "show", "main:feed.xml") == "old feed"


def test_a_conflict_fails_without_changing_main(repos) -> None:
    origin, job, other = repos
    merge_during_each_push(job, other, times=1, path="feed.xml")
    (job / "feed.xml").write_text("new feed\n")

    result = run_script(job)

    assert result.returncode != 0
    assert git(origin, "log", "-1", "--format=%s", "main") == "merge 0"


FEED = "<channel>\n<lastBuildDate>{time}</lastBuildDate>\n<item>{item}</item>\n</channel>\n"


def publish(job: Path, **values) -> str:
    """Run the script on a new version of the feed, and return the latest commit."""
    (job / "feed.xml").write_text(FEED.format(**values))
    result = run_script(job)
    assert result.returncode == 0, result.stderr
    return git(job, "rev-parse", "HEAD")


def test_a_new_build_time_alone_is_not_committed(repos) -> None:
    origin, job, _ = repos
    first = publish(job, time="08:17", item="one")

    assert publish(job, time="10:17", item="one") == first
    assert git(origin, "rev-parse", "main") == first
    # The site is deployed from this file, so it has to keep the new time.
    assert "10:17" in (job / "feed.xml").read_text()

    assert publish(job, time="12:17", item="two") != first
    assert "12:17" in git(origin, "show", "main:feed.xml")


def test_the_ignored_lines_are_the_ones_holding_the_build_time() -> None:
    """Otherwise rewording the page would bring back a commit from every run."""
    ignored = re.findall(r"-I'([^']+)'", SCRIPT.read_text())
    page = generate_index({}, [], datetime.now(UTC))
    outputs = (generate_feed([], feed_url="https://x").decode(), page)

    matches = [[line for line in out.splitlines() for i in ignored if i in line] for out in outputs]

    assert [len(lines) for lines in matches] == [1, 1]
