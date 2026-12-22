# Dependency Scanner: Docker container dependencies for Unraid

[![CI](https://github.com/ananyosen/DependencyScanner/actions/workflows/ci.yml/badge.svg)](https://github.com/ananyosen/DependencyScanner/actions/workflows/ci.yml)
[![Security](https://github.com/ananyosen/DependencyScanner/actions/workflows/security.yml/badge.svg)](https://github.com/ananyosen/DependencyScanner/actions/workflows/security.yml)

An Unraid plugin that answers: *if I stop or change this container, what else breaks?*

Unraid has no dependency view, and many dependencies exist only as a string. Immich's
`DB_HOSTNAME=immich_postgres` is one example. Dependency Scanner finds dependencies from:

- **Docker itself:** `container:X` network mode, `--link`, `--volumes-from`, Compose `depends_on`
  and `docker.sock` mounts.
- **Hostnames, IPs and server address + port:** found in env vars, command lines, healthchecks,
  labels and, if you want, the config files in each container's appdata folder.
- **Open connections between containers:** read from `/proc` while the scan runs.
- **Unix sockets reachable through shared folders, and the shared folders themselves.**

Each dependency is rated **explicit**, **observed**, **likely** or **possible**, and shows the
evidence behind it. Passwords and tokens are masked.

**It is read-only.** It never changes containers or files and never connects to anything. It runs
three commands: `docker ps`, `docker inspect` and `ip addr show`.

## Why it exists

Upgrading Immich to v4 meant upgrading its Postgres container too. Before doing that, I wanted to know
whether any other container also used that Postgres. Unraid had no way to show this.

This plugin is inspired by [ImpactGuard](https://github.com/alexphillips-dev/ImpactGuard). It's a
separate project with no fancy UI, tailor-made for my own use case. It looks for every sign that one
container depends on another: what Docker records, hostnames and IPs in env vars and config files,
open connections, Unix sockets and shared folders.

## Install

In Unraid, go to **Plugins > Install Plugin** and paste:

```
https://github.com/ananyosen/DependencyScanner/releases/latest/download/dependency.scanner.plg
```

Requires Unraid 6.12 or newer.

## Use

Open **Settings > User Utilities > Dependency Scanner** and click **Scan**. Then filter by container
or confidence, or click a container name to see what it uses and what uses it. **Download JSON** saves
the full result.

For a thorough check before changing a container, tick **Scan appdata config files** and watch live
connections for a few minutes: apps that connect only now and then show up only while connected.
**Stop** ends a scan early.

**Array disks.** Every scan, even the default one, lists the top level of each folder that two or more
containers mount (for example a `/mnt/user/data/media` share used by Plex and Sonarr), looking for
Unix sockets. If that folder is on the array, this can spin up its disks. **Scan appdata config files**
reads many more files and can wake array disks too, if your appdata lives on the array.

## Limitations

It finds what is written down as text or seen during the scan. It does not support specific apps or
file formats one by one, so it misses:

- **Settings kept in databases or binary files.** Only text config files are read; SQLite and other
  binary files are skipped. Sonarr, Radarr, Lidarr and Prowlarr keep their download clients, indexers
  and linked apps in SQLite, so those links show up only if a connection happens to be open during a
  live check.
- **Text config files it doesn't recognise:** files without a known extension (`.conf`, `.yml`,
  `.json`, `.xml`, `.ini`, `.env`, ...), files over 512 KB, and anything more than 6 folders deep.
- **Traffic through a reverse-proxy domain**, such as `https://photos.example.com`.
- **Connections that open and close between live checks.**

So treat an empty result as "nothing found", not "nothing depends on it".

## Security

Like every Unraid plugin, it runs as root, so here is exactly what it does:

- **Commands:** the scanner runs only `docker ps -aq --no-trunc`, `docker inspect <ids>` (each ID
  escaped) and `ip -4 -o addr show`. Everything else comes from reading `/proc` and, if you tick
  **Scan appdata config files**, text config files. It writes nothing and opens no network connections.
- **One process start, and why:** the web endpoint (`include/scan.php`) starts the scanner with
  `proc_open`. A separate process is what makes **Stop** work: while the scan runs, the endpoint sends
  a space to the browser every 2 s, notices when the browser has gone, and ends the scanner. It passes
  an argument array, so no shell is involved, and the only input it takes from the browser, the
  duration, must be a whole number of seconds. Semgrep flags this call as possible command injection,
  so the line carries a `nosemgrep` comment giving this reason. It is the only exception.
- **Web requests:** the endpoint accepts POST only, so Unraid checks its CSRF token. Nothing runs when
  the page loads, and every value shown on the page is escaped, since it comes from container images.
- **Secrets:** passwords, tokens and keys are masked in everything the scanner outputs. There is no
  option to turn masking off.
- **Checked on every push:** `test/run_tests.php` reads the PHP tokens to confirm the scanner runs only
  those three commands and `scan.php` makes only that one `proc_open` call, with no other file write,
  command or network call. The **Security** workflow also runs weekly. It scans the package built
  from HEAD with ClamAV, and runs static analysis with Semgrep (PHP, JS, workflows, leaked secrets) and
  CodeQL (JS, workflows). An antivirus scan of script code proves little on its own; the static
  analysis is the part that looks at what the code does.

Found a security problem? Please open a [GitHub issue](https://github.com/ananyosen/DependencyScanner/issues).



Packages are built reproducibly by GitHub Actions. To check one, check out the release tag and run
`bash build.sh VERSION`. The SHA-256 must match the one in `dependency.scanner.plg` and in the release
notes.

## Development

See [AGENTS.md](AGENTS.md) for the layout, the rules (read-only, single-file scanner,
secrets masked), the tests and the release process. In short:

- `php test/run_tests.php` runs the fixture tests and the read-only audit.
- `bash test/check_build.sh` checks the package build.
- CI runs both on every push. To release, run the **Release** workflow on `main`.
- The **Security** workflow runs on every push and weekly; see [Security](#security).

## AI disclaimer

This project was developed with [Claude](https://claude.ai), Anthropic's AI assistant, which wrote most
of the code under my direction. It's tested in CI and on my own Unraid server. As with any plugin that
runs as root, review the code before you install it.

## License

MIT, see [LICENSE](LICENSE).
