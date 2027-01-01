"""Tests for how the feed workflow's runs queue."""

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

WORKFLOW = Path(__file__).parent.parent / ".github" / "workflows" / "update-feed.yml"


def concurrency_group(event_name: str, ref: str) -> str:
    """Resolve the group as GitHub would: its && and || return operands, as Python's do."""
    group = yaml.safe_load(WORKFLOW.read_text())["concurrency"]["group"]
    prefix, _, rest = group.partition("${{")
    expression, _, suffix = rest.partition("}}")
    python = expression.replace("&&", " and ").replace("||", " or ").strip() or "''"
    github = SimpleNamespace(event_name=event_name, ref=ref)
    return f"{prefix}{eval(python, {'github': github})}{suffix}"


def test_each_pull_request_has_its_own_group() -> None:
    """Sharing one group cancelled the checks of PRs opened close together."""
    groups = {
        concurrency_group("pull_request", "refs/pull/2/merge"),
        concurrency_group("pull_request", "refs/pull/3/merge"),
        concurrency_group("schedule", "refs/heads/main"),
    }

    assert len(groups) == 3


def test_runs_that_push_to_main_share_a_group() -> None:
    """Overlapping runs would race each other to push."""
    events = ("schedule", "workflow_dispatch", "push")

    assert len({concurrency_group(event, "refs/heads/main") for event in events}) == 1


def test_queued_runs_are_not_cancelled() -> None:
    concurrency = yaml.safe_load(WORKFLOW.read_text())["concurrency"]

    assert concurrency["queue"] == "max"
    assert concurrency["cancel-in-progress"] is False


def test_a_job_that_hangs_ends_before_the_next_scheduled_run() -> None:
    """GitHub's own limit is six hours, and runs wait for the one ahead of them."""
    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]

    unlimited = [name for name, job in jobs.items() if "timeout-minutes" not in job]
    assert unlimited == []
    # The jobs of a scheduled run, one after the other. It runs every hour.
    assert sum(jobs[name]["timeout-minutes"] for name in ("checks", "update-feed", "deploy")) < 60


def test_scheduled_runs_come_after_the_cve_lists_hourly_update() -> None:
    """Its file for an hour appears 20 to 45 minutes into it. YAML reads `on` as true."""
    ((schedule,),) = [yaml.safe_load(WORKFLOW.read_text())[True]["schedule"]]
    minute, *others = schedule["cron"].split()

    assert int(minute) > 45
    assert others == ["*"] * 4


def test_jobs_that_push_check_out_the_branch_tip() -> None:
    """The default is the commit that triggered the run. After queueing behind a
    run that pushed, that commit is out of date and the push is rejected."""
    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    pushing = {
        name: job["steps"]
        for name, job in jobs.items()
        if any("commit-and-push.sh" in step.get("run", "") for step in job["steps"])
    }

    assert set(pushing) == {"build-index", "update-feed"}
    assert "git push" not in WORKFLOW.read_text()
    for steps in pushing.values():
        checkout = next(s for s in steps if s.get("uses", "").startswith("actions/checkout@"))
        assert checkout["with"]["ref"] == "${{ github.ref }}"


@pytest.mark.parametrize(
    ("event_name", "test_alert", "expected"),
    [
        ("schedule", None, {"update-feed"}),
        ("workflow_dispatch", False, {"update-feed"}),
        ("workflow_dispatch", True, {"test-alert"}),
        ("push", None, {"build-index"}),
        ("pull_request", None, set()),
    ],
)
def test_each_event_runs_one_job_besides_the_checks(event_name, test_alert, expected) -> None:
    """A test alert must not also publish, and a pull request must not reach the webhook."""
    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    context = {
        "github": SimpleNamespace(event_name=event_name),
        "inputs": SimpleNamespace(test_alert=test_alert),
    }

    def runs(job: str) -> bool:
        condition = jobs[job]["if"].replace("&&", " and ").replace("||", " or ")
        return bool(eval(condition.replace("!", " not "), context))

    assert {job for job in ("update-feed", "test-alert", "build-index") if runs(job)} == expected
