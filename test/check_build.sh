#!/usr/bin/env bash
# bash test/check_build.sh: builds a throwaway version, checks the package and the .plg, then restores the .plg.
set -euo pipefail
cd "$(dirname "$0")/.."

V=2000.01.01
PKG="dist/dependency.scanner-$V-noarch-1.txz"
TMP="$(mktemp -d)"
cp dependency.scanner.plg "$TMP/plg.orig"
trap 'cp "$TMP/plg.orig" dependency.scanner.plg; rm -rf "$TMP" dist/dependency.scanner-$V-noarch-1.txz' EXIT
fail() { echo "check_build: $*" >&2; exit 1; }

bash build.sh "$V"
SHA1="$(sha256sum "$PKG" | cut -d' ' -f1)"
bash build.sh "$V"
[[ "$(sha256sum "$PKG" | cut -d' ' -f1)" == "$SHA1" ]] || fail "two builds of the same version differ: the archive is not reproducible"
php test/check_plg.php "$V" "$PKG"

LIST="$(tar --numeric-owner -tvJf "$PKG")"
echo "$LIST"
if awk '$2 != "0/0"' <<<"$LIST" | grep -q .; then fail "entries not owned by 0/0"; fi
if grep -qE ' \./?$' <<<"$LIST"; then fail "the archive has a ./ entry (would change the permissions of /)"; fi
for f in install/slack-desc usr/local/bin/dependency-scanner \
         usr/local/emhttp/plugins/dependency.scanner/{dependency-scanner.php,dependency-scanner.js,dependency-scanner.css,README.md,DependencyScanner.page,DependencyScannerTab.page,include/page.php,include/scan.php}; do
  grep -qE " $f\$" <<<"$LIST" || fail "missing $f"
done
for f in usr/local/bin/dependency-scanner usr/local/emhttp/plugins/dependency.scanner/dependency-scanner.php; do
  grep -qE "^-rwxr-xr-x .* $f\$" <<<"$LIST" || fail "$f is not 0755"
done
if grep -E '^-' <<<"$LIST" | grep -vE '^-(rw-r--r--|rwxr-xr-x) ' | grep -q .; then fail "files with modes other than 0644/0755"; fi
if grep -E '^d' <<<"$LIST" | grep -vE '^drwxr-xr-x ' | grep -q .; then fail "folders with modes other than 0755"; fi

# The packaged CLI carries the version and still runs.
mkdir "$TMP/x"
tar -xJf "$PKG" -C "$TMP/x"
[[ "$(php "$TMP/x/usr/local/emhttp/plugins/dependency.scanner/dependency-scanner.php" --version)" == "dependency-scanner $V" ]] || fail "packaged CLI does not report version $V"
head -1 "$TMP/x/usr/local/bin/dependency-scanner" | grep -qx '#!/bin/sh' || fail "the dependency-scanner wrapper has a broken shebang"

# A changelog entry with characters that need escaping in XML.
printf 'First line & <test>\n- second line\n--flag kept\n\n' > "$TMP/notes"
bash build.sh "$V" "$TMP/notes"
php test/check_plg.php "$V" "$PKG" --changes
grep -q '^- First line &amp; &lt;test&gt;$' dependency.scanner.plg || fail "changelog line not escaped"
grep -q '^- second line$' dependency.scanner.plg || fail "changelog bullet not normalized"
grep -q '^- --flag kept$' dependency.scanner.plg || fail "a changelog line starting with -- lost its dashes"
if bash build.sh "$V" "$TMP/notes" 2>/dev/null; then fail "a second entry for the same version was accepted"; fi
if bash build.sh 2000.1.1 2>/dev/null; then fail "an unpadded version was accepted"; fi

echo "check_build: ok"
