#!/usr/bin/env bash
# Release: bump the version, update VERSION, the crates' Cargo.toml files and
# Cargo.lock, commit, tag, and push. The tag push runs the release workflow,
# which builds the worker bundle and publishes it on the tag's GitHub release.
#
# The tag's release is a pre-release until it is published. Runtara Cloud
# releases fenders with runtara, its console and the compiler, at one version
# (its scripts/release-upstream.sh, which runs this with the version and --yes).
#
# Usage: scripts/release.sh <patch|minor|major|X.Y.Z> [--yes]
# Example: scripts/release.sh patch   # 0.1.0 -> 0.1.1
#          scripts/release.sh 14.1.0 --yes
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$script_dir/.."

bump=${1:-}
yes=${2:-}
if [[ ! $bump =~ ^(patch|minor|major|[0-9]+\.[0-9]+\.[0-9]+)$ ]] || [[ -n $yes && $yes != --yes ]]; then
    echo "Usage: $0 <patch|minor|major|X.Y.Z> [--yes]" >&2
    echo "Example: $0 patch" >&2
    exit 1
fi

if [[ -n $(git status --porcelain) ]]; then
    echo "Error: Working tree is not clean (including untracked files). Commit, stash, or remove untracked files first." >&2
    exit 1
fi

# Everything needed is found before anything is changed. rustup installs
# cargo in ~/.cargo/bin, which a login shell does not always put on PATH.
cargo=$(command -v cargo || true)
[[ -n $cargo ]] || [[ ! -x ${CARGO_HOME:-$HOME/.cargo}/bin/cargo ]] || cargo=${CARGO_HOME:-$HOME/.cargo}/bin/cargo
if [[ -z $cargo ]]; then
    echo "Error: cargo not found on PATH or in ${CARGO_HOME:-$HOME/.cargo}/bin." >&2
    exit 1
fi

# The current version is the latest v*.*.* tag; before the first one, VERSION.
latest_tag=$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -1)
if [[ -n $latest_tag ]]; then
    current=${latest_tag#v}
else
    current=$(tr -d '[:space:]' < VERSION)
    echo "No version tags yet; starting from VERSION ($current)."
fi
current=${current%%-*}
IFS=. read -r major minor patch <<< "$current"

echo "Current version: $current"
case $bump in
    major) major=$((major + 1)); minor=0; patch=0 ;;
    minor) minor=$((minor + 1)); patch=0 ;;
    patch) patch=$((patch + 1)) ;;
    *) IFS=. read -r major minor patch <<< "$bump" ;;
esac
version="$major.$minor.$patch"
if [[ $version == "$current" || $(printf '%s\n%s\n' "$current" "$version" | sort -V | tail -1) != "$version" ]]; then
    echo "Error: $version is not after $current." >&2
    exit 1
fi
tag="v$version"
echo "New version:     $version"
echo "Tag:             $tag"
echo

if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    echo "Error: Tag $tag already exists." >&2
    exit 1
fi

# A failure before the commit puts the tree back as it was.
trap 'git checkout -q -- . && echo "Failed; version changes reverted." >&2' ERR

"$script_dir/update-version.sh" "$version"

echo "Updating Cargo.lock workspace package versions..."
"$cargo" update --workspace
echo "Verifying Cargo.lock is current..."
"$cargo" metadata --locked --format-version 1 >/dev/null

# Projects outside the workspace (runtime/guest) lock the workspace crates they
# use by path, at their versions: refresh those entries too, nothing else.
for lock in $(git ls-files '*/Cargo.lock'); do
    manifest=$(dirname "$lock")/Cargo.toml
    grep -q 'path *= *"[./]*crates/' "$manifest" || continue
    echo "Updating $lock..."
    "$cargo" update --workspace --manifest-path "$manifest"
    "$cargo" metadata --locked --format-version 1 --manifest-path "$manifest" >/dev/null
done

staged=(VERSION Cargo.lock crates/fenders-control-plane/static/api/openapi.json crates/*/Cargo.toml)
for lock in $(git ls-files '*/Cargo.lock'); do
    manifest=$(dirname "$lock")/Cargo.toml
    grep -q 'path *= *"[./]*crates/' "$manifest" || continue
    staged+=("$lock")
done
git add -- "${staged[@]}"
git commit -m "Release $version"
trap - ERR
git tag "$tag"

echo
echo "Created commit and tag $tag."
echo
confirm=y
[[ $yes == --yes ]] || read -rp "Push commit and tag to origin? [y/N] " confirm
if [[ $confirm =~ ^[Yy]$ ]]; then
    git push origin HEAD "$tag"
    echo "Pushed. The release workflow will publish fenders-worker-$version.tar.gz on $tag."
else
    echo "Skipped push. Run manually:"
    echo "  git push origin HEAD $tag"
fi
