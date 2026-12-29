#!/bin/sh
# Is the reviewer of the skill indicator feed in place (ADR-0086)? The feed is
# signed in the GitHub environment `skill-feed`, and GitHub makes an environment
# that a workflow names and nobody set up, without any protection. So the
# workflow runs this first, and anybody can run it by hand:
#   sh hack/skill-feed-protection.sh [--job] [OWNER/REPO]
# It only reads. It needs `jq` and a `gh` that is signed in; read access to the
# repository is enough, administrator rights are not needed. With --job it also
# checks that the GitHub Actions job it runs in is in that environment.
#   0  a reviewer is required, and administrators cannot bypass it
#   1  not so
#   2  it cannot tell
set -eu
environment=skill-feed
steps="the steps are in docs/threat-intel.md, Publishing the project's feed"

# say CODE TEXT: ends with the text, as an annotation when a workflow runs this.
say() {
  if [ "${GITHUB_ACTIONS:-}" = true ]; then printf '::error title=skill-feed::%s\n' "$2"; else printf '%s\n' "$2" >&2; fi
  exit "$1"
}

job=
if [ "${1:-}" = --job ]; then job=1; shift; fi
repo=${1:-Ayege/Cigua}
case $repo in
  *[!A-Za-z0-9._/-]* | */*/* | -* | /* | */ | ../* | */..) repo= ;;
  */*) ;;
  *) repo= ;;
esac
[ -n "$repo" ] && [ $# -le 1 ] || say 2 "usage: sh hack/skill-feed-protection.sh [--job] [OWNER/REPO]"

# The job's own OIDC token names its environment, and a job that is in none has
# no such claim. The token is for this check's audience and is never printed.
if [ -n "$job" ]; then
  [ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] && [ -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ] ||
    say 2 "cannot tell which environment this job runs in: it needs the permission id-token: write"
  in=$(printf 'Authorization: bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" |
    curl -fsS --max-time 30 -H @- "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=cigua-skill-feed-protection" |
    jq -er '.value | split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("===="[:(4 - length % 4) % 4]) | @base64d | fromjson | "in:" + (.environment // "")') ||
    say 2 "cannot tell which environment this job runs in: GitHub gave no token that can be read"
  case $in in
    "in:$environment") ;;
    in:) say 1 "refused: this job runs in no environment. The feed is signed only in the environment $environment, after its reviewer approved the run" ;;
    *) say 1 "refused: this job runs in the environment ${in#in:}. The feed is signed only in $environment, after its reviewer approved the run" ;;
  esac
fi

if ! answer=$(gh api "repos/$repo/environments/$environment" 2>&1); then
  case $answer in
    *"HTTP 404"*)
      if gh api "repos/$repo" >/dev/null 2>&1; then
        say 1 "not protected: there is no environment $environment in $repo; $steps"
      fi ;;
  esac
  say 2 "cannot tell: the environment $environment of $repo cannot be read (needs read access; in a workflow the permission actions: read)"
fi
facts=$(printf '%s' "$answer" | jq -er --arg name "$environment" '
  if type == "object" and .name == $name and (.protection_rules | type) == "array" then
    ([.protection_rules[] | select(.type == "required_reviewers") | .reviewers[]? | .reviewer | (.login // .slug)] | join(", ")) as $who
    | (if $who == "" then "nobody" elif .can_admins_bypass != false then "bypass" elif .deployment_branch_policy == null then "anybranch" else "on" end) + " " + $who
  else empty end' 2>/dev/null) || say 2 "cannot tell: GitHub's answer on the environment $environment of $repo cannot be read"
case $facts in
  nobody*) say 1 "not protected: the environment $environment of $repo has no required reviewer; $steps" ;;
  bypass*) say 1 "not protected: administrators can bypass the reviewer of the environment $environment of $repo; $steps" ;;
  anybranch*) echo "note: the environment $environment takes runs from any branch; limit it to main ($steps)" ;;
esac
echo "protected: every run in the environment $environment of $repo waits for ${facts#* }"
