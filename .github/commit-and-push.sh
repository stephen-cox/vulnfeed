#!/usr/bin/env bash
# Commit generated files, if they changed, and push them to the current branch.
# A new build time is not a change. Most runs find no new advisories, and the site
# is deployed from the job's own files either way.
#
# Usage: commit-and-push.sh <message> <file>...
#
# A pull request merged while the job was running moves the branch, and the push
# is rejected. Rebasing and retrying keeps the job's output; the merge's own run
# is queued behind this one and rebuilds anything it affects. A conflict means
# the merge changed the generated files too, so that fails the job.
set -euo pipefail

max_attempts=5

message=$1
shift

git add -- "$@"
if git diff --cached --quiet -I'<lastBuildDate>' -I'advisories, last updated'; then
  echo "Nothing new in $*"
  exit 0
fi

git config user.name "github-actions[bot]"
git config user.email "github-actions[bot]@users.noreply.github.com"
git commit -m "$message"

for ((attempt = 1; attempt <= max_attempts; attempt++)); do
  if git push; then
    exit 0
  fi
  echo "Push attempt $attempt of $max_attempts failed; rebasing onto the latest commit"
  git pull --rebase
done

echo "::error::Could not push after $max_attempts attempts"
exit 1
