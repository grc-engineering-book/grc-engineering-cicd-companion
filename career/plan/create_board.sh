#!/usr/bin/env bash
# Create a GitHub Project for the 90-day plan and load the CSV.
# Needs gh 2.x authenticated with the `project` scope:
#   gh auth refresh -s project
# Usage: ./create_board.sh OWNER [CSV]
set -euo pipefail
owner="$1"
csv="${2:-90-day-plan.csv}"

number=$(gh project create --owner "$owner" \
  --title "GRC Engineering 90-Day Plan" --format json --jq .number)
echo "Created project #$number"

gh project field-create "$number" --owner "$owner" --name Week \
  --data-type NUMBER >/dev/null
gh project field-create "$number" --owner "$owner" --name Phase \
  --data-type SINGLE_SELECT \
  --single-select-options "Foundations,Build,Integrate,Show" >/dev/null
gh project field-create "$number" --owner "$owner" --name "Skill area" \
  --data-type TEXT >/dev/null
gh project field-create "$number" --owner "$owner" --name Deliverable \
  --data-type TEXT >/dev/null

# Draft items carry the title and a body; set fields in the project
# UI, or extend this loop with `gh project item-edit`.
tail -n +2 "$csv" | while IFS=, read -r week phase title area deliverable
do
  gh project item-create "$number" --owner "$owner" \
    --title "W${week}: ${title}" \
    --body "Phase: ${phase}
Skill area: ${area}
Deliverable: ${deliverable}" >/dev/null
  echo "added W${week}: ${title}"
done
