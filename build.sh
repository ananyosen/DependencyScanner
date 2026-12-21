#!/usr/bin/env bash
# Build the docker-deps Unraid package and point docker-deps.plg at it.
#
#   ./build.sh VERSION [NOTES_FILE]
#
# VERSION is YYYY.MM.DD, with an optional letter for a second release on the same day
# (2026.12.21a). Unraid compares plugin versions as plain strings, so keep the zero padding.
# NOTES_FILE, if given, holds changelog lines; they become this version's <CHANGES> entry.
#
# Output: dist/docker-deps-VERSION-noarch-1.txz. docker-deps.plg gets the new version and
# SHA-256. The archive is reproducible: the same sources and version give the same bytes,
# so anyone can rebuild it and compare the SHA-256 with the one in the .plg.
# Needs GNU tar, xz, sha256sum and awk (a Linux box or the GitHub runner).
set -euo pipefail

NAME=docker-deps
VERSION="${1:-}"
NOTES="${2:-}"
die() { echo "build.sh: $*" >&2; exit 1; }

[[ $VERSION =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]{2}[a-z]?$ ]] || die "version must look like 2026.12.21 or 2026.12.21a"
[[ -z $NOTES || -r $NOTES ]] || die "cannot read notes file $NOTES"
ROOT="$(cd "$(dirname "$0")" && pwd)"
PLG="$ROOT/$NAME.plg"
PKG="$NAME-$VERSION-noarch-1"
CLI="usr/local/emhttp/plugins/$NAME/docker-deps.php"
if [[ -n $NOTES ]] && grep -q "^###$VERSION\$" "$PLG"; then die "$NAME.plg already has a changelog entry for $VERSION"; fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp -R "$ROOT/src/." "$STAGE/"

# Stamp the version into the CLI (the web page reads it from there too).
sed -i "s/^const VERSION = 'dev';/const VERSION = '$VERSION';/" "$STAGE/$CLI"
grep -q "^const VERSION = '$VERSION';" "$STAGE/$CLI" || die "could not stamp the version into $CLI"
if grep -rlI $'\r' "$STAGE" >/dev/null; then die "CRLF line endings in src/ (check .gitattributes)"; fi

# Root-owned, standard permissions; only the two entry points are executable.
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/usr/local/bin/$NAME" "$STAGE/$CLI"

# Fixed timestamp (the version's date) so the archive is byte-for-byte reproducible.
EPOCH="$(date -u -d "${VERSION:0:4}-${VERSION:5:2}-${VERSION:8:2}" +%s)"
mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/$PKG.txz"
# Only install/ and usr/ go in: no "./" entry, so installing never touches the permissions of /.
(cd "$STAGE" && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" --format=gnu -cf - install usr) \
  | xz -9 --threads=1 -c > "$OUT"
SHA="$(sha256sum "$OUT" | cut -d' ' -f1)"

# Point the .plg at the new package.
sed -i -E "s|^(<!ENTITY version +\")[^\"]*\"|\1$VERSION\"|; s|^(<!ENTITY sha256 +\")[^\"]*\"|\1$SHA\"|" "$PLG"
grep -q "^<!ENTITY version *\"$VERSION\">" "$PLG" || die "could not update the version in $NAME.plg"
grep -q "^<!ENTITY sha256 *\"$SHA\">" "$PLG" || die "could not update the SHA-256 in $NAME.plg"

# Changelog: newest first, right under the "##&name;" heading.
if [[ -n $NOTES ]]; then
  ENTRY="$(mktemp)"
  {
    echo "###$VERSION"
    sed -e 's/\r$//' -e '/^[[:space:]]*$/d' -e 's/^[[:space:]]*-*[[:space:]]*/- /' \
        -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' "$NOTES"
  } > "$ENTRY"
  [[ $(wc -l < "$ENTRY") -gt 1 ]] || die "the notes file has no text"
  awk -v entry="$ENTRY" '{ print } /^##&name;$/ { while ((getline line < entry) > 0) print line }' "$PLG" > "$PLG.tmp"
  mv "$PLG.tmp" "$PLG"
  rm -f "$ENTRY"
fi

echo "built $OUT"
echo "sha256 $SHA"
