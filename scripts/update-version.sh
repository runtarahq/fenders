#!/usr/bin/env bash
# Sets the version the workspace's crates say: the VERSION file and every
# workspace crate's package version; refresh Cargo.lock after it. A release
# is not made here: a build of main is promoted unchanged (release.yml), and
# reports its build (FENDERS_BUILD_ID).
#
# Usage: scripts/update-version.sh <version>
# Example: scripts/update-version.sh 0.2.0
set -euo pipefail

version=${1:-}
if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
    echo "Usage: $0 <version>   (semver, e.g. 0.2.0 or 0.2.0-rc.1)" >&2
    exit 1
fi

cd "$(dirname "$0")/.."

replace_first() {
    local file=$1 pattern=$2 replacement=$3 tmp
    tmp=$(mktemp "${file}.XXXXXX")
    awk -v pat="$pattern" -v rep="$replacement" '
        !done && $0 ~ pat { sub(pat, rep); done = 1 }
        { print }
    ' "$file" > "$tmp"
    mv "$tmp" "$file"
}

echo "$version" > VERSION
# The workspace members: the first `version = ` line is the [package] one.
for toml in crates/*/Cargo.toml; do
    replace_first "$toml" '^version = "[^"]*"' "version = \"$version\""
done
# The API contract states the version of the control plane that serves it
# (customer_api::tests::the_contract_is_this_versions): info.version, the
# first "version" in the file.
openapi=crates/fenders-control-plane/static/api/openapi.json
replace_first "$openapi" '"version": "[^"]*"' "\"version\": \"$version\""

echo "Version set to $version:"
echo "  VERSION: $(cat VERSION)"
grep -H -m1 '^version = ' crates/*/Cargo.toml | sed 's/^/  /'
grep -H -m1 '"version": ' "$openapi" | sed 's/^/  /'
