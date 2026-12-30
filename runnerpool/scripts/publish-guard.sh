#!/usr/bin/env bash
#
# publish-guard.sh ENVIRONMENT VERSION GHCR_NS — the publish job's refusals,
# all of them before anything reaches GHCR.
#
#   1. ENVIRONMENT must exist with a required-reviewers rule. GitHub creates
#      an environment a job names, with no rules, if it does not exist, so
#      "the job ran under the environment" proves nothing; the rule is
#      checked here.
#   2. The tag's commit (GITHUB_SHA) must be an ancestor of origin/main, so
#      only reviewed, merged code is published. The checkout must hold main's
#      history (fetch-depth: 0).
#   3. Neither GHCR_NS/rasputin-runner-pool-{runner,coordinator}:VERSION nor
#      the release runner-pool-vVERSION may exist. A publish never moves a
#      published tag: a re-run of a tag is refused, not repeated.
#
# Each lookup fails closed: only a definite "not found" reads as absent; any
# other error refuses the publish.
#
# Environment: GITHUB_REPOSITORY, GITHUB_SHA, GH_TOKEN (actions: read for the
# environment, contents: read for the release). Docker must already be logged
# in to the GHCR registry.
set -euo pipefail

if [ "$#" -ne 3 ]; then
	echo "::error::usage: publish-guard.sh ENVIRONMENT VERSION GHCR_NS" >&2
	exit 2
fi
env_name="$1" version="$2" ns="$3"
repo="${GITHUB_REPOSITORY:?}"
sha="${GITHUB_SHA:?}"

refuse() {
	echo "::error::publish refused: $1" >&2
	exit 1
}

[[ "$version" =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]+$ ]] ||
	refuse "'$version' is not a CalVer version (YYYY.MM.N); tag runner-pool-vYYYY.MM.N."

if ! rules="$(gh api "repos/$repo/environments/$env_name" --jq '[.protection_rules[]?.type] | join(" ")' 2>&1)"; then
	refuse "environment '$env_name' cannot be read or does not exist ($rules)."
fi
case " $rules " in
	*" required_reviewers "*) echo "environment $env_name has a required-reviewers rule" ;;
	*) refuse "environment '$env_name' has no required-reviewers rule (rules: '${rules:-none}')." ;;
esac

git merge-base --is-ancestor "$sha" origin/main ||
	refuse "commit $sha is not on main; only merged commits are published."

for image in runner coordinator; do
	ref="$ns/rasputin-runner-pool-$image:$version"
	if out="$(docker buildx imagetools inspect "$ref" 2>&1)"; then
		refuse "$ref already exists; a published tag is never moved."
	elif ! grep -qi 'not found' <<<"$out"; then
		refuse "could not tell whether $ref exists: $out"
	fi
done

if out="$(gh release view "runner-pool-v$version" --repo "$repo" 2>&1)"; then
	refuse "release runner-pool-v$version already exists."
elif ! grep -qi 'not found' <<<"$out"; then
	refuse "could not tell whether release runner-pool-v$version exists: $out"
fi
echo "publish preflight passed for $version at $sha"
