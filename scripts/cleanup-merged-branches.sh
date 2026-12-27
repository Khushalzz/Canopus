#!/usr/bin/env bash
# Retire only the exact heads reviewed during the v2 consolidation.
# Default is a dry run. Requires GitHub CLI authentication to check open PRs.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
case "${1:-}" in
  "") apply=0 ;;
  --apply) apply=1 ;;
  *) echo "Usage: bash scripts/cleanup-merged-branches.sh [--apply]" >&2; exit 2 ;;
esac
case "$(git remote get-url origin)" in
  https://github.com/Khushalzz/Chimera|https://github.com/Khushalzz/Chimera.git|git@github.com:Khushalzz/Chimera.git|ssh://git@github.com/Khushalzz/Chimera.git) ;;
  *) echo "Refusing: origin is not Khushalzz/Chimera" >&2; exit 1 ;;
esac
# Fetch all branch histories; never modify a checked-out branch.
git fetch --prune origin
git rev-parse --verify origin/develop/v2 >/dev/null
git merge-base --is-ancestor ac61351ad7a84d004fd2201eec728eaa18acc550 origin/develop/v2 || { echo "Consolidation commit missing; stop." >&2; exit 1; }
# Do not retire branches that now participate in an open PR.
if (( apply )); then
  command -v gh >/dev/null || { echo "Install/authenticate gh first (gh auth login)." >&2; exit 1; }
  prs="$(gh pr list --repo Khushalzz/Chimera --state open --limit 1000 --json headRefName,baseRefName --jq '.[] | .headRefName, .baseRefName')"
else
  prs=""
fi
count=0
while IFS=$'\t' read -r expected branch; do
  [[ -n "$branch" ]] || continue
  case "$branch" in main|develop/v2) continue;; esac
  ref="refs/remotes/origin/$branch"
  actual="$(git rev-parse --verify "$ref" 2>/dev/null)" || { echo "SKIP absent $branch"; continue; }
  if [[ "$actual" != "$expected" ]]; then echo "SKIP changed $branch"; continue; fi
  if ! git merge-base --is-ancestor "$actual" origin/develop/v2; then echo "SKIP not contained $branch"; continue; fi
  if grep -Fxq "$branch" <<< "$prs"; then echo "SKIP open PR $branch"; continue; fi
  if (( apply )); then
    # Exact lease prevents deleting a branch that advanced after fetch.
    git push --force-with-lease="refs/heads/$branch:$expected" origin ":refs/heads/$branch"
  else
    echo "WOULD RETIRE $branch ($expected)"
  fi
  count=$((count + 1))
done < docs/roadmap/merged-branches.tsv
echo "Branches selected: $count (apply=$apply)."
