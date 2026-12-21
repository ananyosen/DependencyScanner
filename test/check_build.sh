#!/usr/bin/env bash
# Builds a throwaway version and checks the package and the .plg. Leaves docker-deps.plg as it was.
#   test/check_build.sh
set -euo pipefail
cd "$(dirname "$0")/.."

V=2000.01.01
PKG="dist/docker-deps-$V-noarch-1.txz"
TMP="$(mktemp -d)"
cp docker-deps.plg "$TMP/plg.orig"
trap 'cp "$TMP/plg.orig" docker-deps.plg; rm -rf "$TMP" dist/docker-deps-$V-noarch-1.txz' EXIT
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
for f in install/slack-desc usr/local/bin/docker-deps \
         usr/local/emhttp/plugins/docker-deps/{docker-deps.php,docker-deps.js,docker-deps.css,README.md,DockerDeps.page,DockerDepsTab.page,include/page.php,include/scan.php}; do
  grep -qE " $f\$" <<<"$LIST" || fail "missing $f"
done
for f in usr/local/bin/docker-deps usr/local/emhttp/plugins/docker-deps/docker-deps.php; do
  grep -qE "^-rwxr-xr-x .* $f\$" <<<"$LIST" || fail "$f is not 0755"
done
if grep -E '^-' <<<"$LIST" | grep -vE '^-(rw-r--r--|rwxr-xr-x) ' | grep -q .; then fail "files with modes other than 0644/0755"; fi
if grep -E '^d' <<<"$LIST" | grep -vE '^drwxr-xr-x ' | grep -q .; then fail "folders with modes other than 0755"; fi

# The packaged CLI carries the version and still runs.
mkdir "$TMP/x"
tar -xJf "$PKG" -C "$TMP/x"
[[ "$(php "$TMP/x/usr/local/emhttp/plugins/docker-deps/docker-deps.php" --version)" == "docker-deps $V" ]] || fail "packaged CLI does not report version $V"
head -1 "$TMP/x/usr/local/bin/docker-deps" | grep -qx '#!/bin/sh' || fail "the docker-deps wrapper has a broken shebang"

# A changelog entry with characters that need escaping in XML.
printf 'First line & <test>\n- second line\n\n' > "$TMP/notes"
bash build.sh "$V" "$TMP/notes"
php test/check_plg.php "$V" "$PKG" --changes
grep -q '^- First line &amp; &lt;test&gt;$' docker-deps.plg || fail "changelog line not escaped"
grep -q '^- second line$' docker-deps.plg || fail "changelog dash not normalized"
if bash build.sh "$V" "$TMP/notes" 2>/dev/null; then fail "a second entry for the same version was accepted"; fi
if bash build.sh 2000.1.1 2>/dev/null; then fail "an unpadded version was accepted"; fi

echo "check_build: ok"
