#!/usr/bin/env bash
# bash build.sh VERSION [NOTES_FILE]
# Builds dist/dependency.scanner-VERSION-noarch-1.txz (reproducibly) and writes its version, SHA-256 and,
# with NOTES_FILE (one change per line), a changelog entry into dependency.scanner.plg.
# VERSION is YYYY.MM.DD[a-z]: Unraid compares versions as plain strings. Needs GNU tar, xz, sha256sum.
set -euo pipefail

NAME=dependency.scanner
VERSION="${1:-}"
NOTES="${2:-}"
die() { echo "build.sh: $*" >&2; exit 1; }

[[ $VERSION =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]{2}[a-z]?$ ]] || die "version must look like 2026.12.21 or 2026.12.21a"
[[ -z $NOTES || -r $NOTES ]] || die "cannot read notes file $NOTES"
ROOT="$(cd "$(dirname "$0")" && pwd)"
PLG="$ROOT/$NAME.plg"
PKG="$NAME-$VERSION-noarch-1"
CLI="usr/local/emhttp/plugins/$NAME/dependency-scanner.php"
if [[ -n $NOTES ]] && grep -q "^###$VERSION\$" "$PLG"; then die "$NAME.plg already has a changelog entry for $VERSION"; fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp -R "$ROOT/src/." "$STAGE/"
sed -i "s/^const VERSION = 'dev';/const VERSION = '$VERSION';/" "$STAGE/$CLI"
grep -q "^const VERSION = '$VERSION';" "$STAGE/$CLI" || die "could not stamp the version into $CLI"
if grep -rlI $'\r' "$STAGE" >/dev/null; then die "CRLF line endings in src/ (check .gitattributes)"; fi
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/usr/local/bin/dependency-scanner" "$STAGE/$CLI"

# Fixed mtime, sorted, root-owned, no "./" entry (installing must not touch the permissions of /).
EPOCH="$(date -u -d "${VERSION:0:4}-${VERSION:5:2}-${VERSION:8:2}" +%s)"
mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/$PKG.txz"
(cd "$STAGE" && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" --format=gnu -cf - install usr) \
  | xz -9 --threads=1 -c > "$OUT"
SHA="$(sha256sum "$OUT" | cut -d' ' -f1)"

sed -i -E "s|^(<!ENTITY version +\")[^\"]*\"|\1$VERSION\"|; s|^(<!ENTITY sha256 +\")[^\"]*\"|\1$SHA\"|" "$PLG"
grep -q "^<!ENTITY version *\"$VERSION\">" "$PLG" || die "could not update the version in $NAME.plg"
grep -q "^<!ENTITY sha256 *\"$SHA\">" "$PLG" || die "could not update the SHA-256 in $NAME.plg"

# Changelog entry, newest first. Strip one leading bullet only, so "--flag" survives.
if [[ -n $NOTES ]]; then
  ENTRY="$(mktemp)"
  {
    echo "###$VERSION"
    sed -E -e 's/\r$//' -e '/^[[:space:]]*$/d' -e 's/^[[:space:]]*(-[[:space:]]+)?/- /' \
        -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' "$NOTES"
  } > "$ENTRY"
  [[ $(wc -l < "$ENTRY") -gt 1 ]] || die "the notes file has no text"
  awk -v entry="$ENTRY" '{ print } /^##&name;$/ { while ((getline line < entry) > 0) print line }' "$PLG" > "$PLG.tmp"
  mv "$PLG.tmp" "$PLG"
  rm -f "$ENTRY"
fi

echo "built $OUT"
echo "sha256 $SHA"
