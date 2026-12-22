# AGENTS.md: Dependency Scanner (Unraid plugin)

Finds which Docker containers on an Unraid server depend on which, so you know what breaks before you
stop or change one. Many dependencies exist only as a string (Immich's `DB_HOSTNAME=immich_postgres`),
so besides what Docker records it matches container names and IPs in env vars, commands,
healthchecks, labels and appdata config files. It also reads open connections and Unix sockets from
`/proc`.

- Plugin name `dependency.scanner`, terminal command `dependency-scanner`, repo
  `ananyosen/DependencyScanner`.
- Install URL (also the `pluginURL` that update checks read): `https://github.com/ananyosen/DependencyScanner/releases/latest/download/dependency.scanner.plg`
  (Unraid 6.12+).
- Web page: **Settings > User Utilities > Dependency Scanner**. Deliberately not a Docker tab: it is an
  occasional tool, not an everyday view.

## Layout

```
dependency.scanner.plg         Unraid plugin file, a template: build.sh fills in version, SHA-256, changelog
build.sh                       builds dist/dependency.scanner-VERSION-noarch-1.txz, updates the .plg
src/                           package contents, installed under / on the server
  usr/local/bin/dependency-scanner     wrapper for the CLI
  usr/local/emhttp/plugins/dependency.scanner/
    dependency-scanner.php     the CLI: all detection logic (single file, PHP 8, no dependencies)
    DependencyScanner.page     the web page (Settings > User Utilities)
    include/scan.php           POST endpoint: runs the CLI with --json
    dependency-scanner.js/.css page rendering and styles
test/                          fixtures, run_tests.php, check_plg.php, check_build.sh
.github/workflows/             ci.yml (every push), release.yml (manual); .gitea/workflows mirrors them
```

## Rules

1. **Read-only.** The CLI never writes, deletes or chmods anything, never changes containers and never
   opens network connections. It runs exactly three commands: `docker ps -aq --no-trunc`,
   `docker inspect <ids>` (escaped) and `ip -4 -o addr show`. Prefer reading `/proc` or files over
   adding commands. `run_tests.php` enforces this by scanning the PHP tokens.
2. **Single-file CLI, PHP 8.2+, no dependencies.** The web page only runs the CLI and renders its JSON.
   If you change the `--json` shape, update `dependency-scanner.js` to match.
3. **Mask secrets** in everything displayed. `--show-secrets` is the only way to turn it off, and the
   web page never offers it.
4. **Avoid false positives.** Bare-word matches stay at the `possible` level; add a note rather than
   guess.
5. **Mind array disks.** `--deep` keeps its caps (512 KB per file, depth 6, 3000 files per container).
   Known: every scan lists the top level of each shared folder for sockets, which can spin up array
   disks (documented in the README).
6. **Web code:** `scan.php` accepts POST only (so Unraid checks the CSRF token) and runs the CLI
   through a `proc_open` argument array, with no shell. While it runs, `scan.php` sends a space every
   2 s, which keeps nginx from timing out and detects a closed browser: **Stop** aborts the request, and
   `scan.php` then terminates the CLI. So errors after the first space come back as `{"error": ...}`
   with status 200. The JS escapes every value it shows, because they come from container images.
   Nothing runs on page load, and the page writes nothing on the server.
7. **Packaging:** never hand-edit `version`/`sha256` in the `.plg`. Versions are `YYYY.MM.DD[a-z]`,
   compared as plain strings by Unraid. The package must stay reproducible.
8. **Every new detector or fix gets a fixture case.** `--input` (saved inspect JSON) and `--proc-root`
   (fake `/proc`) must keep working.

## Test and release

- CI (PHP 8.2 and 8.3): `php -l`, `node --check`, `php test/run_tests.php` (fixture expectations and the
  read-only audit) and `bash test/check_build.sh`. The dev machine is Windows without PHP, so CI is
  where the PHP gets tested.
- Release: run *Actions > Release* on `main`. In *notes*, separate changes with `;`. The workflow
  tests, builds, tags and publishes the GitHub release with the `.txz` and the filled-in `.plg`;
  nothing is committed back to `main`. Anyone can verify a release with `bash build.sh VERSION` on its tag.
- The tool has not yet been run on a real Unraid server. Still to check there: detection on real
  containers, the icon, the plugin-list README, the `launch` link, styling in each
  theme, whether the 2 s spaces keep long scans alive behind nginx, and whether Stop kills the CLI.

## Known blind spots

Settings stored in app databases (e.g. Sonarr's download clients), traffic through a reverse-proxy
domain, connections that open and close between live checks, extensionless or SQLite config files.
Unix socket clients are inferred from mounts, not observed.
