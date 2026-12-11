#!/usr/bin/env bash
# deploy.sh — publish local changes to sgit.com in one command.
#
# Prerequisites (one-time, see README):
#   * SSH key on this machine authorized in cPanel -> SSH Access
#   * A read-only deploy key on the SERVER registered on github.com/daedon/notseen
#   * Server path to the app (edit REMOTE_DIR below if different)
#
# Usage:  ./deploy.sh [commit message]
set -euo pipefail

SSH_TARGET="esteemfo@sgit.com"
SSH_KEY="${SSH_KEY:-}"               # optional: path to a specific SSH key
REMOTE_DIR="~/public_html/sgit.com/notseen"   # where the app lives on sgit.com
GIT_REMOTE="git@github.com:daedon/notseen.git"
BRANCH="main"

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO_DIR"

# 1) Commit + push local work ------------------------------------------------
if [ -n "$(git status --porcelain)" ]; then
  MSG="${1:-deploy: $(date +%F_%H:%M)}"
  git add -A
  git commit -m "$MSG"
fi
git push origin "$BRANCH"

# 2) Pull on the server -------------------------------------------------------
#    First run clones in place; data/ is untracked by git, so live notes are
#    never touched. Later runs are a plain fast-forward pull.
ssh ${SSH_KEY:+-i "$SSH_KEY"} ${SSH_KEY:+-o IdentitiesOnly=yes} "$SSH_TARGET" bash -s -- "$REMOTE_DIR" "$GIT_REMOTE" "$BRANCH" <<'REMOTE'
set -euo pipefail
DIR="$1"; REMOTE="$2"; BRANCH="$3"
mkdir -p "$DIR" && cd "$DIR"
if [ ! -d .git ]; then
  git init -q
  git remote add origin "$REMOTE"
  git fetch -q origin "$BRANCH"
  git checkout -q -B "$BRANCH" "origin/$BRANCH"
else
  git fetch -q origin "$BRANCH"
  git checkout -q "$BRANCH" 2>/dev/null || git checkout -q -B "$BRANCH" "origin/$BRANCH"
  git reset -q --hard "origin/$BRANCH"
fi
echo "server now at: $(git log --oneline -1)"
REMOTE

echo "Deployed to $SSH_TARGET:$REMOTE_DIR"