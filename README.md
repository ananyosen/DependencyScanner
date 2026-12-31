# Dependency Scanner: Docker container dependencies for Unraid

[![CI](https://github.com/ananyosen/DependencyScanner/actions/workflows/ci.yml/badge.svg)](https://github.com/ananyosen/DependencyScanner/actions/workflows/ci.yml)
[![Security](https://github.com/ananyosen/DependencyScanner/actions/workflows/security.yml/badge.svg)](https://github.com/ananyosen/DependencyScanner/actions/workflows/security.yml)

An Unraid plugin that answers: *if I stop or change this container, what else breaks?*

Unraid has no dependency view, and many dependencies exist only as a string. Immich's
`DB_HOSTNAME=immich_postgres` is one example. Dependency Scanner finds dependencies from:

- **Docker itself:** `container:X` network mode, `--link`, `--volumes-from`, Compose `depends_on`
  (the label recent Docker Compose v2 versions set) and `docker.sock` mounts.
- **Hostnames, IPs and server address + port:** found in env vars, command lines, healthchecks,
  labels and, if you want, the config files in each container's appdata folder.
- **Open connections between containers:** read from `/proc` while the scan runs.
- **Unix sockets reachable through shared folders, and the shared folders themselves.**

Each dependency is rated **explicit**, **observed**, **likely** or **possible**, and shows the
evidence behind it. Passwords, tokens and keys it recognises are masked.

**It is read-only.** It never changes containers or files and opens no network connections. It runs
three commands, `docker ps`, `docker inspect` and `ip addr show`, and otherwise only reads.

![Dependency Scanner showing what uses an InfluxDB container: open connections from Grafana, SpeedFlux and Telegraf, and SpeedFlux's INFLUX_DB_ADDRESS setting](docs/screenshot.png)

## Why it exists

Upgrading Immich to [v4](https://immich.app/blog/v4-migration) meant upgrading its Postgres container too. Before doing that, I wanted to know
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

Requires Unraid 6.12 or newer. It has been tested successfully on my own Unraid server.

## Use

Open **Settings > User Utilities > Dependency Scanner** and click **Scan**. Then filter by container
or confidence, or click a container name to see what it uses and what uses it. **Download JSON** saves
the full result.

For a thorough check before changing a container, tick **Scan appdata config files** and watch live
connections for a few minutes: apps that connect only now and then show up only while connected.
**Stop** cancels a running scan and discards what it found so far.

**Array disks.** Every scan, even the default one, lists the top level of each folder that two or more
containers mount (for example a `/mnt/user/data/media` share used by Plex and Sonarr), looking for
Unix sockets. If that folder is on the array, this can spin up its disks. **Scan appdata config files**
reads many more files and can wake array disks too, if your appdata lives on the array.

## Limitations

It finds what is written down as text or seen during the scan. It does not support specific apps or
file formats one by one, so it misses or guesses:

- **Settings kept in databases or binary files.** Only text config files are read; SQLite and other
  binary files are skipped. Sonarr, Radarr, Lidarr and Prowlarr keep their download clients, indexers
  and linked apps in SQLite, so those links show up only if a connection happens to be open during a
  live check.
- **Config files outside appdata.** Only mounts whose host path contains `/appdata/` are scanned.
  Config kept elsewhere (for example `/mnt/user/docker/...`) or in named Docker volumes is not read.
- **Text config files it skips:** files without a known extension (`.conf`, `.yml`, `.json`, `.xml`,
  `.ini`, `.env`, ...), files over 512 KB, lines over 2000 characters (minified files), anything more
  than 6 folders deep, and symlinks. It also skips folders named like logs, caches, temp files, media,
  libraries, metadata, thumbnails, transcodes, backups, uploads and profiles (Plex's `Library` folder
  included), and stops after 3000 files per container (the result says so when it does).
- **Traffic through a reverse-proxy domain**, such as `https://photos.example.com`.
- **Connections that open and close between live checks.**
- **UDP.** The live check reads TCP connections only, so UDP traffic such as DNS queries to Pi-hole or
  AdGuard Home, or syslog, isn't seen.
- **IPv6 container addresses.** Containers are matched by their IPv4 address. A connection to a
  container's IPv6 address, or an IPv6 address written in a config, isn't linked to the container.
- **Compose `depends_on` from older Compose versions**, which don't record it in a label.
- **Who really uses a Unix socket.** A container that mounts the folder holding another container's
  socket is listed as a likely user, whether or not it actually connects.

So treat an empty result as "nothing found", not "nothing depends on it".

## Support

Questions and help: the [support thread](https://forums.unraid.net/topic/201750-plugin-dependency-scanner-which-docker-containers-depend-on-which/)
on the Unraid forums. Bugs and missed dependencies: [GitHub issues](https://github.com/ananyosen/DependencyScanner/issues).

## Security

Like every Unraid plugin, it runs as root, so here is exactly what it does:

- **Commands:** the scanner runs only `docker ps -aq --no-trunc`, `docker inspect <ids>` (each ID
  escaped) and `ip -4 -o addr show`. Everything else comes from reading `/proc`, the top level of shared
  folders (see **Array disks** above) and, if you tick **Scan appdata config files**, text config files.
  It writes nothing and opens no network connections.
- **One process start, and why:** the web endpoint (`include/scan.php`) starts the scanner with
  `proc_open`. A separate process is what makes **Stop** work: while the scan runs, the endpoint sends
  a space to the browser every 2 s, notices when the browser has gone, and ends the scanner. It passes
  an argument array, so no shell is involved. It takes two inputs from the browser: the duration, which
  must be a whole number of seconds from 0 to 3600, and the config-file option, which only counts if it
  is exactly `1`. Semgrep flags this call as possible command injection,
  so the line carries a `nosemgrep` comment giving this reason. It is the only exception.
- **Web requests:** the endpoint accepts POST only, so Unraid checks its CSRF token. Nothing runs when
  the page loads, and every value shown on the page is escaped, since it comes from container images.
- **Secrets:** the scanner masks the passwords, tokens and keys it recognises: values of secret-looking
  names (`DB_PASSWORD`, `API_KEY`, ...), credentials in URLs, flags such as `-p` or `--requirepass`, and
  Bearer/Token and Cookie headers. There is no option to turn masking off.

  Not every secret is masked: one in a format it doesn't recognise is shown as is, though only to a
  logged-in admin. Check the output before you share it, for example the Download JSON file or a
  screenshot. I add formats as they're found; if you see an unmasked secret, please
  [open an issue](https://github.com/ananyosen/DependencyScanner/issues) with the format, not the secret.
- **Checked on every push:** `test/run_tests.php` reads the PHP tokens to confirm that the scanner's
  only command calls are those three, that `scan.php`'s only one is that `proc_open`, and that neither
  calls any function on a list of file-write, command and network functions. `scan.php` also starts
  the scanner with PHP's URL file access turned off (`allow_url_fopen=0`), so it cannot read from the
  network even by mistake. The **Security** workflow runs on every push and weekly. It scans the package built
  from HEAD with ClamAV, and runs static analysis with Semgrep (PHP, JS, workflows, leaked secrets) and
  CodeQL (JS, workflows). An antivirus scan of script code proves little on its own; the static
  analysis is the part that looks at what the code does.

Found a security problem? Please open a [GitHub issue](https://github.com/ananyosen/DependencyScanner/issues).

## Verify a release

Packages are built by GitHub Actions, reproducibly: building the same tag always gives the same file.
To check a release yourself you need GNU tar, xz and coreutils (Linux, or Git Bash on Windows; macOS's
BSD tools won't do):

```bash
git clone https://github.com/ananyosen/DependencyScanner && cd DependencyScanner
git checkout VERSION
bash build.sh VERSION
```

`build.sh` prints the package's SHA-256. It must match the one in the release notes and in the
`dependency.scanner.plg` attached to the release. Don't compare it with your local
`dependency.scanner.plg`: `build.sh` has just written that hash into it (the copy in the repo is a
template with an all-zero hash). A different xz version could, rarely, compress to different bytes.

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
