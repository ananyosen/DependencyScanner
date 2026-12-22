# Dependency Scanner: Docker container dependencies for Unraid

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

- **Web page:** **Settings > User Utilities > Dependency Scanner**.
  Click **Scan**, then filter by container or confidence. Click a container name to see what it
  uses and what uses it.
- **Terminal:** `dependency-scanner --help`. Some examples:

  ```bash
  dependency-scanner --target immich_postgres                        # what uses it, and what it uses
  dependency-scanner --deep --duration 120 --target immich_postgres  # thorough: config files + 2 min of live checks
  dependency-scanner --min high                                      # hide "possible" matches
  dependency-scanner --json                                          # machine-readable
  ```

**Array disks.** Every scan, even the default one, lists the top level of each folder that two or more
containers mount (for example a `/mnt/user/data/media` share used by Plex and Sonarr), looking for
Unix sockets. If that folder is on the array, this can spin up its disks. Scanning appdata config files
("Scan appdata config files", `--deep`) reads many more files and can wake array disks too, if
your appdata lives on the array.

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

## Verify a release

Packages are built reproducibly by GitHub Actions. To check one, check out the release tag and run
`bash build.sh VERSION`. The SHA-256 must match the one in `dependency.scanner.plg` and in the release
notes.

## Development

See [AGENTS.md](AGENTS.md) for the layout, the rules (read-only, single-file CLI, secrets
masked), the tests and the release process. In short:

- `php test/run_tests.php` runs the fixture tests and the read-only audit.
- `bash test/check_build.sh` checks the package build.
- CI runs both on every push. To release, run the **Release** workflow on `main`.

## AI disclaimer

This project was developed with [Claude](https://claude.ai), Anthropic's AI assistant, which wrote most
of the code under my direction. It's tested in CI and on my own Unraid server. As with any plugin that
runs as root, review the code before you install it.

## License

MIT, see [LICENSE](LICENSE).
