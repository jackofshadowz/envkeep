#!/usr/bin/env bash
# Tag a release, push the tag, and fill in the Homebrew formula's checksum.
#
#   scripts/release.sh 1.2.0
#
# Run it on main with a clean tree. It pushes a tag, so it is yours to run.
set -euo pipefail
cd "$(dirname "$0")/.."

version="${1:?usage: scripts/release.sh VERSION}"
tag="v$version"
repo="jackofshadowz/envkeep"

[ -z "$(git status --porcelain)" ] || { echo "release: commit or stash your changes first" >&2; exit 1; }
[ "$(./envkeep --version)" = "envkeep $version" ] || {
  echo "release: ./envkeep says '$(./envkeep --version)', not $version — bump __version__ in src/00_header.py and rebuild" >&2; exit 1; }
python3 scripts/build.py --check
grep -q "^## $version" CHANGELOG.md || { echo "release: CHANGELOG.md has no '## $version' section" >&2; exit 1; }

git tag -a "$tag" -m "Envkeep $version"
git push origin "$tag"

url="https://github.com/$repo/archive/refs/tags/$tag.tar.gz"
sum="$(curl -fsSL "$url" | shasum -a 256 | cut -d' ' -f1)"
sed -i '' -E "s|^  url \".*\"|  url \"$url\"|; s|^  sha256 \".*\"|  sha256 \"$sum\"|" Formula/envkeep.rb
echo "release: tagged and pushed $tag"
echo "release: Formula/envkeep.rb now points at it — commit that, then:"
echo "         brew install --formula ./Formula/envkeep.rb"
