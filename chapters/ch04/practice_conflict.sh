#!/usr/bin/env bash
# Build a throwaway repository with a merge conflict to practice on.
# Usage: ./practice_conflict.sh [directory]   (default: ./conflict-lab)
set -euo pipefail
dir="${1:-conflict-lab}"
if [[ -e "$dir" ]]; then
  echo "refusing to overwrite existing path: $dir" >&2
  exit 1
fi
git init -q -b main "$dir"
cd "$dir"
git config user.name  "Practice User"
git config user.email "practice@example.com"

cat > access-review.md <<'MD'
# AC-2 Access Review Procedure
Review frequency: quarterly
Reviewer: system owner
MD
git add access-review.md
git commit -q -m "Add access review procedure"

git switch -q -c feature/monthly-review
sed -i.bak 's/quarterly/monthly/' access-review.md && rm -f access-review.md.bak
git commit -q -am "Change review frequency to monthly"

git switch -q main
sed -i.bak 's/quarterly/every 90 days/' access-review.md && rm -f access-review.md.bak
git commit -q -am "State review frequency in days"

if git merge feature/monthly-review >/dev/null 2>&1; then
  echo "unexpected: merge succeeded" >&2
  exit 1
fi
echo "Conflict ready in $dir. Run: cd $dir && git status"
