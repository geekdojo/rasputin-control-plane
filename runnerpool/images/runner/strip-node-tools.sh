#!/usr/bin/env bash
#
# strip-node-tools.sh RUNNER_DIR — remove npm, npx and corepack from the Node
# the runner bundles, and fail unless what is left is node alone.
#
# The runner runs JavaScript actions with externals/node24/bin/node and never
# calls npm, npx or corepack (v2.339.1's src/**/*.cs and src/Misc/externals.sh
# name none of them). Jobs that need npm get it from actions/setup-node. The
# bundled npm carried fixed High advisories (in its own tar dependency), so it
# is removed rather than shipped (TOOLS.md, "Removed from the runner").
#
# The Dockerfile runs this in the fetch stage, in the RUN that unpacks the
# tarball, so no layer of the runner image ever holds them. It fails, naming
# the path, when:
#   * a target below is missing: the runner's Node layout changed (a bump to a
#     new Node directory, say), and the strip must be reviewed, not skipped;
#   * after the strip, anything named npm, npx or corepack, or any
#     node_modules directory, is left under externals/ (a second Node, say);
#   * externals/node24/bin/node is not an executable file.
set -euo pipefail

runner="${1:?usage: strip-node-tools.sh RUNNER_DIR}"
node_dir="externals/node24"
targets=(bin/npm bin/npx bin/corepack lib/node_modules/npm lib/node_modules/corepack)
n="$runner/$node_dir"

for t in "${targets[@]}"; do
	if [ ! -e "$n/$t" ] && [ ! -L "$n/$t" ]; then
		echo "::error::strip-node-tools: $node_dir/$t is not in the runner; its Node layout changed, so review the npm/npx/corepack strip" >&2
		exit 1
	fi
done
for t in "${targets[@]}"; do
	rm -rf -- "${n:?}/$t"
done
# lib/ held only the two trees; anything else there is new and unreviewed.
if ! rmdir -- "$n/lib/node_modules" "$n/lib"; then
	echo "::error::strip-node-tools: $node_dir/lib holds more than npm and corepack; review the strip" >&2
	exit 1
fi

left="$(find "$runner/externals" \( -iname npm -o -iname 'npm.*' -o -iname npx -o -iname 'npx.*' \
	-o -iname corepack -o -iname 'corepack.*' -o -name node_modules \) -print)"
if [ -n "$left" ]; then
	echo "::error::strip-node-tools: npm, npx or corepack is still under externals/ after the strip:" >&2
	printf '%s\n' "$left" >&2
	exit 1
fi
if [ ! -f "$n/bin/node" ] || [ -L "$n/bin/node" ] || [ ! -x "$n/bin/node" ]; then
	echo "::error::strip-node-tools: $node_dir/bin/node is not an executable file; the runner needs it for JavaScript actions" >&2
	exit 1
fi
echo "strip-node-tools: removed npm, npx and corepack from $node_dir; node kept"
