# AGENTS.md: Dependency Scanner (Unraid plugin)

Finds which Docker containers on an Unraid server depend on which, so you know what breaks before you
stop or change one. Many dependencies exist only as a string (Immich's `DB_HOSTNAME=immich_postgres`),
so besides what Docker records it matches container names and IPs in env vars, commands,
healthchecks, labels and appdata config files. It also reads open connections and Unix sockets from
`/proc`.

- Plugin name `dependency.scanner`, repo `ananyosen/DependencyScanner`. There is no terminal command:
  the web page is the only interface.
- Install URL (also the `pluginURL` that update checks read): `https://github.com/ananyosen/DependencyScanner/releases/latest/download/dependency.scanner.plg`
  (Unraid 6.12+).
- Web page: **Settings > User Utilities > Dependency Scanner**. Deliberately not a Docker tab: it is an
  occasional tool, not an everyday view.

## Layout

```
dependency.scanner.plg         Unraid plugin file, a template: build.sh fills in version, SHA-256, changelog
build.sh                       builds dist/dependency.scanner-VERSION-noarch-1.txz, updates the .plg
src/                           package contents, installed under / on the server
  usr/local/emhttp/plugins/dependency.scanner/
    DependencyScanner.page     the web page (Settings > User Utilities)
    dependency-scanner.js/.css page rendering and styles
    include/scan.php           POST endpoint: runs scanner.php in a child process, streams its JSON back
    include/scanner.php        all detection logic: one file, PHP 8.2, no dependencies, JSON out
    include/config.json        version (stamped by build.sh), live-check interval, duration limit;
                               read by the page, scan.php and scanner.php
plugins/dependency.scanner.xml Community Applications template; PluginURL, PluginAuthor, Support, MinVer match the .plg
ca_profile.xml, icon.svg       Community Applications profile and the icon CA shows (served from main)
test/                          fixtures, run_tests.php, check_plg.php, check_build.sh
.github/workflows/             ci.yml (every push), release.yml (manual), security.yml (every push + weekly);
                               .gitea/workflows mirrors ci.yml and release.yml
.github/dependabot.yml         keeps the SHA-pinned actions current
```

## Rules

1. **Read-only.** The scanner never writes, deletes or chmods anything, never changes containers and never
   opens network connections. It runs exactly three commands: `docker ps -aq --no-trunc`,
   `docker inspect <ids>` (escaped) and `ip -4 -o addr show`. Prefer reading `/proc` or files over
   adding commands. `run_tests.php` enforces this by scanning the PHP tokens, and `scan.php` runs the
   scanner with `allow_url_fopen=0`.
2. **Single-file scanner, PHP 8.2+, no dependencies.** It is not a user command: it takes only the
   options `scan.php` and the tests pass, refuses anything else, and does nothing when requested by
   URL. The page only renders its JSON; if you change the JSON shape, update `dependency-scanner.js`.
   Confidence levels and their order live in `CONFIDENCE` and reach the page as `confidence_levels`.
3. **Mask secrets** in everything the scanner outputs. There is no way to turn it off.
4. **Avoid false positives.** Bare-word matches stay at the `possible` level; add a note rather than
   guess.
5. **Mind array disks.** The config-file scan (`--deep`) keeps its caps (512 KB per file, depth 6, 3000 files per container).
   Known: every scan lists the top level of each shared folder for sockets, which can spin up array
   disks (documented in the README).
6. **Web code:** `scan.php` accepts POST only (so Unraid checks the CSRF token) and runs the scanner
   through a `proc_open` argument array, with no shell; a separate process is what lets Stop end it. While it runs, `scan.php` sends a space every
   2 s, which keeps nginx from timing out and detects a closed browser: **Stop** aborts the request, and
   `scan.php` then terminates the scanner. So errors after the first space come back as `{"error": ...}`
   with status 200. The JS escapes every value it shows, because they come from container images.
   Nothing runs on page load, and the page writes nothing on the server.
7. **Packaging:** never hand-edit `version`/`sha256` in the `.plg`. Versions are `YYYY.MM.DD[a-z]`,
   compared as plain strings by Unraid. The package must stay reproducible.
8. **Every new detector or fix gets a fixture case.** The scanner's test options must keep working:
   `--input` (saved inspect JSON), `--proc-root` (fake `/proc`), `--server-ip`, `--server-name` and
   `--interval`. Derive expected counts from the fixtures, don't hand-count them.

## Test and release

- CI (PHP 8.2, 8.3 and 8.4): `php -l`, `node --check`, `php test/run_tests.php` (fixture expectations and the
  read-only audit) and `bash test/check_build.sh`. The dev machine is Windows without PHP, so CI is
  where the PHP gets tested.
- Security (GitHub only): ClamAV on the built package, Semgrep (`--error`, `test/` excluded) and CodeQL.
  Pin every action to a full commit SHA with a `# vX.Y.Z` comment, in `.gitea` too. A Semgrep finding
  that is not a real problem gets a `nosemgrep: <rule id>` comment with the reason, never a blanket skip.
- Release: run *Actions > Release* on `main`. In *notes*, separate changes with `;`. The workflow
  tests, builds, tags and publishes the GitHub release with the `.txz` and the filled-in `.plg`;
  nothing is committed back to `main`. Tick *Pre-release* to test on a server first: install it from
  `releases/download/VERSION/dependency.scanner.plg`, since `releases/latest` skips it, then publish it to
  everyone with `gh release edit VERSION --prerelease=false --latest`.
  Anyone can verify a release with `bash build.sh VERSION` on its tag.
- It runs on a real Unraid server, but CI can't test what only a server shows: detection on real
  containers, styling in each theme, the 2 s spaces keeping long scans alive behind nginx, and Stop
  ending the scanner. Check those on a server after changing the page, `scan.php` or the scanner.

## Known blind spots

Settings stored in app databases (e.g. Sonarr's download clients), traffic through a reverse-proxy
domain, connections that open and close between live checks, extensionless or SQLite config files.
Unix socket clients are inferred from mounts, not observed.
