**Dependency Scanner**

Shows which Docker containers depend on which, so you know what breaks before you stop or change one: what Docker records (shared networks, links, Compose `depends_on`), container names and IPs used as hosts in env vars, commands and appdata config files (e.g. Immich's `DB_HOSTNAME=immich_postgres`), open connections, Unix sockets and shared folders. Read-only: it never changes containers or files.

Open it from **Settings > User Utilities > Dependency Scanner**.
