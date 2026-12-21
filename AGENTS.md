# AGENTS.md: docker-deps (Docker container dependency finder for Unraid)

This file hands a project over to coding agents (Claude Code, etc.). It has the background, the
decisions made, how the tool works and is tested, the rules to keep, and open ideas. The project
started as a single CLI script written in a Claude chat. It is now an installable **Unraid plugin**
(web page + CLI) in this repo, GitHub `ananyosen/DependencyScanner`.

## 1. Goal

The user runs **Unraid** with many Docker containers. They want to answer: *"If I stop or change
container X (e.g. a database), which other containers depend on it?"*

Unraid has no dependency view. Its Docker tab only offers start order and wait times between
containers, and `depends_on` is a Docker Compose feature, not a plain `docker` flag.

**The key requirement:** many dependencies exist only as a **string**. One example is Immich's
`DB_HOSTNAME=immich_postgres`, which resolves through Docker's DNS on a user-defined network. Tools
that only look at mounts, networks and ports miss these. So the tool falls back to **string matching**,
plus a few other signals.

## 2. History and decisions

1. **ImpactGuard was evaluated first.** It's a community Unraid plugin by alexphillips-dev
   (https://github.com/alexphillips-dev/ImpactGuard) that maps dependencies between containers,
   storage and pools. In practice it **did not detect Immich → Postgres through `DB_HOSTNAME`**.
   Its model uses mounts, networks and ports, not env-var hostnames.
2. **ImpactGuard was audited for malicious code** (version 2026.12.18.02, commit `bdde62e`). The
   verdict was **no malicious code found**:
   - The `.plg` installs one package from the author's GitHub and checks its SHA-256. Every
     PHP, shell and web file in the package matches the source byte for byte.
   - The Go binary (`impactguard`, SHA-256 starts `e0a6f59c`) was **rebuilt from source with Go
     1.26.12 and came out byte-for-byte identical**.
   - It has no outside network access, only local Unix sockets. Its Docker calls are read-only
     (`inspect`, `network ls`, `events`), and it doesn't read container env vars. `virsh` runs
     with `--readonly`. Its use of the Unraid API is opt-in, with three read-only queries. The
     web worker drops to `nobody` with no-new-privs.
   - There's **no self-update path**. Updates only come through Unraid's plugin manager. The
     `install-verified` helper is manual and opt-in, and uses `plugin install`.
   - A sandboxed run (unprivileged, no network, strace) made no network calls, started no other
     programs and only wrote to its history folder.
   - Caveats: releases are unsigned, so trust rests on the author's GitHub account. The project
     was very new (84 commits in about 2 weeks). Each update is new, unaudited code.
3. **ImpactGuard reads hand-declared dependencies** from
   `/boot/config/plugins/impactguard/dependencies.json`:
   `{"version":1,"dependencies":[{"from":"<container>","to":"<container>","relation":"requires"}]}`.
   Names must be exact installed container names, and the list is capped at 256 entries. That's
   why `docker-deps.php` has an `--impactguard` output mode.
4. **docker-deps.php was written in PHP** because every Unraid server has a PHP 8 CLI, so nothing
   needs installing. It's one self-contained file.
5. **v2 added** live connections, shared mounts and Unix sockets, `docker.sock` detection, the
   server's hostname, `localhost` and `host.docker.internal`, and healthchecks.
6. **Turned into an Unraid plugin** (2026-12-21). Decisions:
   - Plugin name `docker-deps`; repo `ananyosen/DependencyScanner`; the `.plg` is served from the
     `main` branch, the package from GitHub releases.
   - The same page appears as a **Docker tab** ("Dependencies") and under **Settings > User
     Utilities** ("Docker Dependencies"). The scan runs only when the user clicks *Scan*, never on
     page load, because Docker sub-pages stack onto the Docker page when tabs are turned off.
   - The page gets its data by running the unchanged CLI with `--json`, so all detection logic stays
     in the one CLI file.
   - No local PHP on the dev machine (Windows): **tests run in GitHub Actions**. Releases are built
     there too, reproducibly.
   - Community Applications listing is deferred until later.

## 3. Files

```
AGENTS.md                      this file
README.md                      user-facing install / usage / development notes
docker-deps.plg                the Unraid plugin file (version + SHA-256 written by build.sh)
build.sh                       builds dist/docker-deps-VERSION-noarch-1.txz, updates the .plg
src/                           package contents, installed under / on the server
  install/slack-desc             Slackware package description
  usr/local/bin/docker-deps      wrapper: runs the CLI with /usr/bin/php
  usr/local/emhttp/plugins/docker-deps/
    docker-deps.php              the tool (single file, PHP 8, no dependencies)
    DockerDeps.page              Settings > User Utilities entry (Menu="Utilities")
    DockerDepsTab.page           Docker page tab (Menu="Docker:3")
    include/page.php             shared page body (both .page files require it)
    include/scan.php             POST endpoint: runs the CLI with --json, returns the JSON
    docker-deps.js / .css        page rendering and styles
    README.md                    description shown in Unraid's plugin list
test/
  make_fixture.php             builds a mock `docker inspect` dump + appdata files (static checks)
  make_live_fixture.php        builds a fake /proc tree + matching inspect dump (live check)
  run_tests.php                all §7.1/§7.2 expectations as assertions + static read-only audit
  check_plg.php                checks the .plg parses and points at the built package
  check_build.sh               builds a throwaway version, checks the archive, restores the .plg
.github/workflows/ci.yml       lint + tests + build check on every push/PR (PHP 8.2 and 8.3)
.github/workflows/release.yml  manual release: test, build, tag, GitHub release, push .plg to main
```

## 4. Usage (on the Unraid server, as root)

**Install:** Unraid *Plugins > Install Plugin*, paste
`https://raw.githubusercontent.com/ananyosen/DependencyScanner/main/docker-deps.plg`. This needs at
least one release to exist (§7.4). Requires Unraid 6.12+ (`min` in the .plg).

**Web page:** *Docker > Dependencies* or *Settings > User Utilities > Docker Dependencies*. Options
there: "also scan appdata config files" (`--deep`) and the number of live checks (`--samples`, 1–10,
2 s apart). Confidence and container filters, "Download JSON" and the ImpactGuard JSON are done in the
browser on the scan result. Options are remembered in the browser's localStorage, not on the server.

**CLI:** the plugin installs `docker-deps` on the PATH (same options as below). From a checkout,
`php src/usr/local/emhttp/plugins/docker-deps/docker-deps.php` works the same way.

```bash
php docker-deps.php                               # everything, grouped by what is depended on
php docker-deps.php --target immich_postgres      # what uses it, and what it uses
php docker-deps.php --deep --samples 5 --target immich_postgres   # recommended first run
php docker-deps.php --min high                    # hide "possible" matches
php docker-deps.php --json                        # machine-readable
php docker-deps.php --impactguard > /tmp/deps.json   # review, then move to ImpactGuard's folder
php docker-deps.php --help
```

| Option | Meaning |
|---|---|
| `--target NAME` | Case-insensitive exact name. Suggests close names if not found. |
| `--deep` | Also scan config files in appdata bind mounts. |
| `--samples N`, `--interval S` | Live connection checks (default 1 check, 2 s apart). |
| `--no-live` | Skip the live check. |
| `--min explicit\|observed\|high\|possible` | Hide weaker matches. |
| `--json`, `--impactguard` | Output formats. |
| `--show-secrets` | Don't mask passwords and tokens in evidence. |
| `--all` | Also list containers with no dependencies. |
| `--server-ip IP`, `--server-name NAME` | Extra server addresses (repeatable). Detected automatically when run live. |
| `--input FILE` | Use saved `docker inspect` JSON instead of running docker. |
| `--proc-root DIR` | Read a different `/proc` (testing). With `--input`, turns the live check back on. |
| `--version` | Print the version (`dev` in the repo; build.sh stamps the release version). |

## 5. How it works

### 5.1 Collection
- `docker ps -aq --no-trunc`, then `docker inspect <ids>` (IDs passed through `escapeshellarg`).
  Stopped containers are included.
- Server addresses: `ip -4 -o addr show` (all non-loopback IPv4: LAN, `docker0`, `br-*`), plus
  `gethostname()` (full name, short name and `short.local`). `host.docker.internal`,
  `gateway.docker.internal` and `host-gateway` always count as the server.

### 5.2 Identity of each container
These are the tokens another container could use to reach it:
- name
- non-default hostname
- network aliases and `DNSNames`
- IP on each network

It also records:
- **Published host ports.** For host-network containers, their exposed ports count as published.
- **Network-namespace groups.** `container:X` mode: X and all containers using it share one network.

### 5.3 Where references are searched
- Env var values (not keys), the command line (entrypoint + cmd), healthcheck tests, labels (Unraid UI
  and image metadata labels are skipped), and `--add-host` entries.
- With `--deep`: config files under bind mounts whose source contains `/appdata/`. Limits:
  - extensions `conf cfg ini env yml yaml json xml toml properties php js config cnf`
  - files of 512 KB or less, folders at most 6 levels deep, 3000 files per container
  - skips folders like cache, logs, metadata, backups, transcode, thumbs, node_modules, `.git`, library
  - skips files containing NUL bytes and symlinks

### 5.4 Matching rules
- A value is split on whitespace and `, ; ' " = ( ) [ ] { } < > | backtick`. Each token is parsed
  as a URL, `user@host`, `host:port` or a bare host. Matching is **exact and case-insensitive on
  whole tokens**, so `db` never matches `dbname`.
- **A server address plus a port** points to the container publishing that host port. The port
  comes from the token, or from a sibling env var: `X_HOST`/`X_HOSTNAME`/`X_SERVER`/`X_ADDR`/
  `X_ADDRESS`/`X_IP`/`X_URL` pairs with `X_PORT` or `XPORT`.
- **`localhost` / `127.x`:**
  - On a **host-network** container, it means the server, so it's treated like a server address.
  - Inside a **`container:X` group**, it means the other members exposing that port. Members other
    than the owner are preferred, because publishing `-p 8080:8080` on gluetun also adds 8080 to
    gluetun's exposed ports. The owner is the fallback.
  - Otherwise it's ignored (it's the container itself).
- If a name matches several containers, those sharing a custom network with the source are preferred.
  An "ambiguous" note is added if it's still unclear.

### 5.5 Confidence levels (`RANK`)
| Level | Label | Meaning |
|---|---|---|
| explicit (3) | `[explicit]` | Docker records it: `container:X` network mode, `--link`, `--volumes-from`, Compose `depends_on` label (`com.docker.compose.depends_on`, matched within the same `com.docker.compose.project`), a `docker.sock` mount. |
| observed (3) | `[observed]` | An open TCP connection seen during the live check. |
| high (2) | `[likely]` | A name or IP in a host-type key (`HOST|SERVER|ADDR|URL|URI|DSN|ENDPOINT|CONNECT|UPSTREAM|BROKER|BACKEND|REMOTE|NODE(S)|PEER(S)`), in a URL or `host:port`, a match on a container IP, server address + port, `localhost` rules, a Unix socket reachable through a shared mount, a healthcheck. |
| possible (1) | `[possible]` | Bare word match in another key, e.g. `CACHE_TYPE=redis`, `DB_USERNAME=postgres`. |

Each edge keeps every piece of evidence with its own level and note. The strongest is printed first.

**Notes (warnings):**
- *Container IP used:* it can change when the container is recreated unless it's fixed.
- *No shared custom network:* for likely matches, the name won't resolve (default bridge has no DNS).
  For possible matches, it's shown as "probably not a real dependency".
- *Ambiguous:* several containers answer to the name.
- *docker.sock:* full control of Docker; read-only mounts don't limit the API.

### 5.6 Live check (reads `/proc` only, needs root)
For each check (`--samples`):
1. **Processes → containers.** It uses the 64-hex container ID found in `/proc/<pid>/cgroup`, plus
   the process tree under `State.Pid` (from `/proc/<pid>/stat` ppid).
2. **Socket inodes → container.** It reads `readlink /proc/<pid>/fd/*` = `socket:[inode]`. It picks
   one representative process per network namespace (`/proc/<pid>/ns/net`) and always includes the
   host namespace (pid 1).
3. **TCP tables.** It reads each namespace's `net/tcp` + `net/tcp6` once. Hex IPs are little-endian
   per 32-bit word, and v4-mapped IPv6 becomes dotted IPv4. It builds the listening ports per
   namespace (state `0A`) with their owners.
4. **Outgoing connections.** It takes established connections (`01`) owned by a container, skipping
   those whose local port is a listening port (those are incoming). It resolves the remote end:
   - loopback → the container owning the listener in the same namespace; in the host namespace a
     non-container listener (docker-proxy) maps through the published ports
   - container IP → the listener's owner in that container's namespace (handles gluetun tenants),
     otherwise the IP's owner
   - server IP → the container publishing that port, or a host-namespace listener owner
   - anything else (internet, VPN) → ignored
5. **Unix sockets.** It reads `net/unix` and keeps listening sockets (flag `0x10000`) with a path,
   owned by a container. It maps the container path to a host path through that container's bind
   mounts (normalized). Any other container whose bind mount contains that host path gets a
   `[likely]` edge to the owner.

Ownership is decided by socket inode, not by namespace, so containers sharing a namespace (host
mode, `container:X`) are told apart correctly.

### 5.7 Shared folders
- Bind mounts (skipping `/etc/`, `/dev`, `/proc`, `/sys`, `/tmp`, `/usr/`, `/lib/`, `/boot`,
  `/var/lib/docker/`, `/run/udev`, the docker/containerd sockets and `/`) and named volumes
  (`volume:NAME`).
- **Unraid path normalization:** `/mnt/user0/X` and `/mnt/<pool or disk>/X` become `/mnt/user/X`
  (except `user`, `user0`, `disks`, `remotes`, `addons`, `rootshare`). Nested paths count: a parent
  folder mount is shown as "(parent folder)".
- Listed in a separate "Shared folders" section, because shared data isn't necessarily a startup
  dependency. When run live, it also lists socket files directly inside a shared folder.

### 5.8 Secret masking (default on)
- Env keys matching `PASS|PWD|SECRET|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|AUTH|SALT|COOKIE|SESSION_KEY|ENCRYPTION`
  are shown as `KEY=***`.
- URL passwords are masked, including an empty username (`redis://:pw@host` → `redis://:***@host`).
- Config lines mask the values after `password`, `pwd`, `secret`, `token`, `api_key`, `salt` and
  `private_key`.
- Note that matching still runs on the real values; only the display is masked.

### 5.9 Output
- **Text:** grouped by the target being depended on, sorted by number of dependents, with stopped
  and missing markers. Then shared folders, then a live check summary and a config scan summary.
- **`--target`:** "is used by" and "uses" sections, plus the shared folders involving it.
- **`--json`:** `tool_version`, `generated_at`, `server_addresses`, `live_check`, `deep_scan`,
  `containers` (name, running, network_mode), `edges` (from, to, confidence, via, evidence[] with
  confidence, text and note), `shared_folders` and `impactguard` (the same list `--impactguard`
  prints). Invalid UTF-8 from config files is replaced, so the JSON is always valid. The web page
  depends on this shape: keep it backward compatible or update `docker-deps.js` with it.
- **`--impactguard`:** edges of level high or above, to installed containers only. Network-mode
  edges are excluded (ImpactGuard sees those itself), as are host pseudo-targets. Deduplicated,
  max 256.

## 6. Rules for agents working on this

1. **Stay read-only.** The script must never write, delete, rename or chmod anything, never change
   containers, and never open network connections. Its only output is stdout/stderr. It currently
   runs exactly three commands: `docker ps -aq --no-trunc`, `docker inspect <ids>` and
   `ip -4 -o addr show | awk '{print $4}'`. Prefer reading `/proc` or files over adding commands.
   If a command is unavoidable, it must be read-only, take no user-controlled shell input (use
   `escapeshellarg`), and be added to the audit in §7.3.
2. **Single file, PHP 8 CLI, no dependencies.** No Composer, Python or jq. Unraid has PHP.
3. **Mask secrets by default** in everything printed. `--show-secrets` is the only way out.
4. **Keep it testable offline:** `--input` (saved inspect JSON) and `--proc-root` (fake `/proc`) must
   keep working, and new detectors need a fixture case.
5. **Be careful with false positives.** Bare-word matches stay `possible`. Prefer adding a note over
   guessing.
6. **Mind slow disks.** Deep scanning appdata on array disks can spin them up, so keep the caps.
7. **Plugin web code:**
   - `include/scan.php` accepts **POST only**, so Unraid's `local_prepend.php` checks the
     `csrf_token` (jQuery POSTs get it automatically). It validates its inputs (`deep` flag,
     `samples` 1–10) and runs only the CLI, via `proc_open` with an **argument array** (no shell),
     with `display_errors=0` and `log_errors=0`.
   - **Escape everything** the page shows (`esc()` in `docker-deps.js`). Env values, labels and config
     lines come from container images; unescaped they would be script injection into the Unraid UI.
   - Nothing runs on page load. The page itself writes nothing on the server.
   - The page never offers `--show-secrets`.
8. **Plugin packaging:**
   - Never edit the `version`/`sha256` entities in `docker-deps.plg` by hand; build.sh writes them.
   - Versions are `YYYY.MM.DD` (+ letter for same-day releases). Unraid compares them as plain
     strings, so keep the zero padding.
   - The package must stay reproducible (fixed mtime, sorted, root-owned, no `./` entry).
   - Install and remove only touch the package files, `/usr/local/emhttp/plugins/docker-deps` and
     `/boot/config/plugins/docker-deps` (the cached package).

## 7. Testing

All tests use fixtures; there is no Docker daemon in development. **Neither the CLI nor the plugin
has been run on a real Unraid server yet.** Expect some tuning on the first real run, especially of
the web page (menu placement, icons, styling in each theme), which CI cannot check.

**CI** (`.github/workflows/ci.yml`, PHP 8.2 and 8.3) runs on every push and PR:
`php -l` on all PHP and `.page` files, `node --check` on the JS, `php test/run_tests.php` (every
expectation in §7.1 and §7.2 as an assertion, plus the static part of §7.3 for the CLI, the web
endpoint and the page) and `bash test/check_build.sh`. Run the same locally on Linux, or WSL, if
PHP is installed.

### 7.1 Static checks
```bash
rm -rf /tmp/ddtest && mkdir -p /tmp/ddtest && php test/make_fixture.php /tmp/ddtest
php src/usr/local/emhttp/plugins/docker-deps/docker-deps.php --input /tmp/ddtest/inspect.json --server-ip 192.168.1.10 --server-name tower --deep --all
```
Expected: **25 containers, 19 dependencies**, including:
- immich_server → immich_postgres (`DB_HOSTNAME`, and `DB_URL` with the password masked as `***`),
  → immich_redis, → immich_machine_learning (likely)
- grafana → postgres (likely, server IP + `GF_DATABASE_PORT=5432`). The `GF_DATABASE_TYPE=postgres`
  bare match shows as possible, with "probably not a real dependency".
- immich_server → postgres (possible only, from `DB_USERNAME=postgres`)
- nextcloud → mariadb (likely, from `config.php` `dbhost` = server IP:3306); nextcloud → redis
  (likely, with the "no shared custom network" note)
- homepage → redis (possible, `CACHE_TYPE=redis`); homepage → `[host] Docker engine (docker.sock)`
  (explicit); homepage → grafana (likely, from the healthcheck)
- prowlarr → qbittorrent (likely, `localhost:8080` inside gluetun's network, **not** gluetun);
  qbittorrent and prowlarr → gluetun (explicit network mode)
- tautulli → plex (likely, `tower:32400`, plex is host-network)
- homeassistant → mosquitto (likely, `localhost` + `MQTT_PORT` on a host-network container);
  zigbee2mqtt → mosquitto (likely, `host.docker.internal:1883`)
- paperless-webserver-1 → paperless-broker-1 and paperless-db-1 (explicit compose depends_on + likely env)
- adguardhome-sync → pihole (likely, br0 IP, with the "container IP can change" note)
- Shared folders: `/mnt/user/data/downloads` (qbittorrent + sonarr parent),
  `/mnt/user/data/media` (plex via `/mnt/cache/...` normalization + sonarr parent),
  `volume:z2m_data` (zigbee2mqtt rw + z2m-backup ro). `/etc/localtime` is not listed.
- The deep scan reads 3 files. The `log/` and `Backups/` folders are skipped (their bait strings
  must not match).

Other checks:
- `--min high` shows fewer edges
- `--target` works case-insensitively and suggests names
- `--json` parses
- `--impactguard` outputs `version: 1` with `requires` entries
- normal output contains none of `hunter2`, `sup3rs3cret`, `Sup3rSecretDbPw`, `grafpw`; `--show-secrets`
  shows `sup3rs3cret` (the others never appear in evidence because their values match nothing)
- without docker: "no containers found…" and exit code 1

### 7.2 Live check
```bash
rm -rf /tmp/ddlive && mkdir /tmp/ddlive && php test/make_live_fixture.php /tmp/ddlive
php src/usr/local/emhttp/plugins/docker-deps/docker-deps.php --input /tmp/ddlive/inspect.json --proc-root /tmp/ddlive/proc --server-ip 192.168.1.10 --samples 2 --interval 0
```
Expected: **9 containers, 7 dependencies**, and "10 open connections … in 2 checks, 1 container Unix socket":
- app → db `[observed]` via container IP. **No db → app** (the incoming side is ignored).
- db → cache `[observed]`, from a worker process found **only through its cgroup** (not a child of db's pid)
- prowlarr → qbittorrent `[observed]` via localhost inside gluetun's namespace (not gluetun)
- homeassistant → mosquitto `[observed]` via localhost in the host namespace → docker-proxy → published 1883
- zigbee2mqtt → mosquitto `[observed]` via server IP, from a **tcp6 v4-mapped** row
- app → db `[likely]` Unix socket `/mnt/user/appdata/pgsock/.s.PGSQL.5432`
  (db mounts `/mnt/cache/appdata/pgsock`, app mounts `/mnt/user/appdata/pgsock`)
- external connections (1.2.3.4:443, VPN 185.1.1.1) are ignored

**Real-kernel test (done once):** two Python processes standing in for containers, both in the host
network (the hardest case): a server on `0.0.0.0:15432` that also listens on a Unix socket in a
shared folder outside `/tmp`, and a client connected to `127.0.0.1:15432`. An inspect JSON gave them
`NetworkMode: host` and `State.Pid` set to the real pids. With `--proc-root /proc`, it showed
client → server `[observed]` via localhost and `[likely]` via the Unix socket.

### 7.3 Read-only audit (repeat after any change)
- **Static** (automated in `run_tests.php`, by PHP tokens): look for anything that writes or runs commands (`file_put_contents`, `fopen`,
  `unlink`, `rename`, `mkdir`, `chmod`, `chown`, `touch`, `copy`, `symlink`, `tempnam`, `exec`,
  `system`, `passthru`, `proc_open`, `popen`, backticks, `curl_`, `fsockopen`, `stream_socket`,
  `mail`, `eval`, `include`/`require`, `unserialize`). Only `shell_exec` (the three commands) and
  `fwrite(STDERR)` should appear.
- **Dynamic:** put stand-in `docker` and `ip` scripts first in `PATH` that log their arguments and
  print fixture data. Run each mode under:
  `strace -f -qq -e trace=openat,creat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat,rmdir,chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown,truncate,ftruncate,link,linkat,symlink,symlinkat,utimensat,mknod,mknodat,connect,sendto,bind,execve,kill,ptrace,mount`.
  Snapshot the scanned folders (`find -printf '%p %m %s %T@ %C@'`) before and after.
- **Last result (v2):** only the three commands ran (none for `--help`, none with `--input`). The
  php process opened nothing for writing except `/dev/null`. No connects, binds, kills, ptraces or
  mounts. Snapshots identical.
- **Side effects outside the script:** reading files may update access times depending on mount
  options; `--deep` can spin up array disks; PHP may log warnings if `error_log` is configured (the
  web endpoint turns logging off).
- **Plugin:** the dynamic audit above covers the CLI only. `scan.php` should be re-audited the same
  way on a real server (it should exec only `/usr/bin/php docker-deps.php`). It has not been done yet.

### 7.4 Releasing
1. Merge to `main` with CI green.
2. GitHub *Actions > Release > Run workflow* on `main`. In the *notes* field, write one change per line.
3. The workflow then:
   - runs the tests
   - picks the version: today's UTC date, plus `a`, `b`… if that tag exists
   - runs `build.sh VERSION notes`, which builds the package, writes the version, SHA-256 and
     changelog entry into the `.plg`, and checks the result
   - commits the `.plg`, tags it and pushes **the tag first**
   - creates the GitHub release with the `.txz` and `.plg`
   - pushes the commit to `main`

   This order means servers never see a `.plg` whose package isn't downloadable yet.
4. If the final push to `main` fails (main moved during the run), the release exists but servers
   won't see it. Run the workflow again; it makes a new version.

Anyone can verify a release: check out the tag and run `bash build.sh VERSION`. The SHA-256 must
match the one in the `.plg` and the release notes.

## 8. Known blind spots

- Settings stored inside app databases, like Sonarr's and Radarr's download clients and indexers.
  The live check only catches these while a connection is open.
- Traffic through a reverse-proxy domain (`https://immich.example.com`). The script doesn't follow
  domain → proxy → target.
- Connections that come and go between live checks (use `--samples`).
- `--deep` ignores extensionless files (e.g. Home Assistant `.storage/core.config_entries`) and
  SQLite databases.
- Socket files in shared folders are only listed when run live, not with `--input`.
- Unix socket clients are inferred from mounts (listener known, client by mount), not observed.
  Real peers would need sock_diag (`ss -xp`).
- Tunnels managed from a dashboard (e.g. Cloudflare remote config) leave nothing on disk.

## 9. Ideas not built yet

1. **Readable strings from app databases and extensionless files** in appdata (`*.db`, `*.sqlite`,
   HA `.storage/*`, Nginx Proxy Manager `database.sqlite`): extract printable strings and run them
   through the same matcher. Mind the size caps and array-disk spin-up.
2. **Reverse-proxy chains:** Traefik labels (`traefik.http.routers.*.rule=Host(...)`,
   `traefik.http.services.*.loadbalancer.server.port`) and proxy configs give domain → target, then
   app → domain gives app → proxy → target.
3. **Unraid start order and waits** (Unraid's autostart list) shown as "declared by you" hints.
   Verify the file location and format on a real server first.
4. **Grouping by dedicated network:** containers on the same non-default network (like `immich`)
   as a weak signal.
5. **Observed Unix socket peers** through `ss -xp` per namespace. This adds a command, so it falls
   under rule 6.1.
6. Optional output for drawing a graph (DOT or Mermaid). The web page could render it too.
7. **Community Applications listing:** needs a support thread on the Unraid forums and a template
   repo or a CA submission. Deferred by the user.
8. Plugin settings stored on the flash drive (e.g. default options, a scheduled scan that warns when a
   new dependency appears). That would be the first thing the plugin writes, so keep it out of the
   CLI and put it in its own file under `/boot/config/plugins/docker-deps/`.

## 10. Source code

The source lives in this repo (see §3); it used to be embedded here. Notable changes since the
chat version: `--version` and the `VERSION` constant, the extra JSON fields (§5.9), and the removal
of the empty block in `$matchText`.
