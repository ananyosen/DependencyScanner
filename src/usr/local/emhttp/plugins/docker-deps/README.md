**Docker Dependencies**

Shows which Docker containers depend on which, including dependencies that only exist as a hostname in an env var or config file (e.g. Immich's `DB_HOSTNAME=immich_postgres`), open connections between containers, and shared folders. Read-only: it never changes containers or files.

Open it from **Docker > Dependencies** or **Settings > User Utilities > Docker Dependencies**, or run `docker-deps --help` in a terminal.
