<?php
/*
 * Dependency Scanner's scanner. include/scan.php runs it with the PHP CLI binary and passes its JSON to
 * the web page; it is not a command for users.
 *
 * It finds which Docker containers depend on which: what Docker records (network mode, links,
 * --volumes-from, Compose depends_on, docker.sock), container names and IPs used as hosts in env vars,
 * commands, healthchecks, labels and appdata config files, open connections, and Unix sockets and
 * folders shared between containers.
 *
 * Read-only: it runs three programs (docker ps, docker inspect, ip addr show), reads /proc and, with
 * --deep, text config files in appdata folders. It never writes, changes or connects to anything.
 *
 * Options: --deep, --duration SECONDS. For the tests: --interval SECONDS, --input FILE (saved
 * `docker inspect` output), --proc-root DIR (a fake /proc), --server-ip IP, --server-name NAME.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {   // the file can be requested by URL; only scan.php may run it
    http_response_code(404);
    exit;
}

// Confidence levels and their order. explicit: recorded by Docker. observed: an open connection.
// likely: a name or IP used as a host. possible: a bare word that equals a container name.
const CONFIDENCE = ['explicit' => 3, 'observed' => 3, 'likely' => 2, 'possible' => 1];
// Option name => whether it takes a value. MULTI_OPTIONS may be given more than once.
const OPTIONS = ['deep' => false, 'duration' => true, 'interval' => true, 'input' => true, 'proc-root' => true,
    'server-ip' => true, 'server-name' => true];
const MULTI_OPTIONS = ['server-ip', 'server-name'];

// Env keys / config lines that usually hold a host, so a match there is strong evidence.
const HOSTISH = '/(HOST|SERVER|ADDR|URL|URI|DSN|ENDPOINT|CONNECT|UPSTREAM|BROKER|BACKEND|REMOTE|NODES?\b|PEERS?\b)/i';
// Env and label keys whose whole value is a secret.
const SECRETISH = '/(PASS|PWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE|CREDENTIAL|AUTH|SALT|COOKIE|SESSION_KEY|ENCRYPTION)/i';
// Names that mark the value after them as a secret inside a line.
const SECRET_WORDS = 'pass(?:word|wd|phrase)?(?![a-z])|pwd|secret|token|api[_-]?key|salt|private_?key|auth_?key|nonce_?key|logged_in_key|credential';
// A flag whose next command-line argument is the secret, e.g. redis-server --requirepass PW.
const SECRET_FLAG = '/^(?:-a|-u|--user|--auth|--[\w-]*(?:' . SECRET_WORDS . ')[\w-]*)$/i';
// Labels that never describe dependencies (Unraid UI metadata, image metadata).
const LABEL_SKIP = '/^(net\.unraid\.docker\.|org\.opencontainers\.|org\.label-schema\.|maintainer$|build_version$|com\.docker\.compose\.(config-hash|container-number|oneoff|version|image|project\.config_files|project\.working_dir|replace))/';
// Mounts that every container has or that say nothing about other containers.
const MOUNT_SKIP = '#^(/etc/|/dev(/|$)|/proc(/|$)|/sys(/|$)|/tmp(/|$)|/usr/|/lib/|/boot(/|$)|/var/lib/docker/|/run/udev|/var/run/(docker|containerd)\.sock$|/run/(docker|containerd)\.sock$|/$)#';
const DOCKER_SOCK = '#^/(var/)?run/docker\.sock$#';
const HOST_DOCKER = '[host] Docker engine (docker.sock)';
const LOOPBACK = ['localhost', '127.0.0.1', 'ip6-localhost'];
const DOCKER_HOST_ALIASES = ['host.docker.internal', 'gateway.docker.internal', 'host-gateway'];
const DEFAULT_NETWORKS = ['bridge', 'host', 'none'];   // container names don't resolve on these
// Top-level folders of /mnt that are not a pool or array disk holding share data.
const NOT_SHARE_ROOTS = 'user|user0|disks|remotes|addons|rootshare';

// --deep: which files, and limits that spare array disks.
const APPDATA_MOUNT = '#/appdata/#i';
const DEEP_EXT = '/\.(conf|cfg|ini|env|ya?ml|json|xml|toml|properties|php|js|config|cnf)$/i';
const DEEP_SKIP_DIRS = '/^(\.git|node_modules|cache|caches|log|logs|tmp|temp|metadata|media|transcode|transcodes|thumbs|thumbnails|backups?|crash reports|codecs|plug-in support|library|encoded-video|upload|uploads|profile|library-cache)$/i';
const DEEP_MAX_BYTES = 512 * 1024;   // larger files are skipped
const DEEP_MAX_DEPTH = 6;
const DEEP_MAX_FILES = 3000;         // per container
const DEEP_MAX_LINE = 2000;          // longer lines are not matched (minified files)
const DEEP_SHOWN_CHARS = 140;        // evidence lines are cut to this length
const BINARY_SNIFF_BYTES = 1024;     // a NUL byte in these marks a binary file

// /proc/net/tcp connection states, and the /proc/net/unix flag of a listening socket.
const TCP_ESTABLISHED = '01';
const TCP_LISTEN = '0A';
const SO_ACCEPTCON = 0x10000;

// Config files can hold any bytes; never let one bad line turn the whole output into nothing.
const JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

final class ScanError extends RuntimeException {}

/** --name VALUE or --name=VALUE for the names in OPTIONS; anything else is an error. */
function parseOptions(array $args): array {
    $opt = [];
    for ($i = 0; $i < count($args); $i++) {
        if (!preg_match('/^--([a-z-]+)(?:=(.*))?$/s', $args[$i], $m) || !array_key_exists($m[1], OPTIONS)) {
            throw new ScanError("unknown option {$args[$i]}");
        }
        $name = $m[1];
        if (!OPTIONS[$name]) {
            if (isset($m[2])) throw new ScanError("--$name takes no value");
            $opt[$name] = true;
            continue;
        }
        $value = $m[2] ?? $args[++$i] ?? throw new ScanError("--$name needs a value");
        if (in_array($name, MULTI_OPTIONS, true)) $opt[$name][] = $value;
        else $opt[$name] = $value;
    }
    return $opt;
}

/** include/config.json: version (stamped by build.sh), live_interval and max_duration, shared with the page. */
function readConfig(): array {
    $file = __DIR__ . '/config.json';
    $config = is_readable($file) ? json_decode((string) file_get_contents($file), true) : null;
    if (!is_array($config) || !isset($config['version'], $config['live_interval'], $config['max_duration'])) {
        throw new ScanError("$file is missing or invalid");
    }
    return $config;
}

final class Scanner {
    private bool $deep;
    private float $duration;
    private float $interval;
    private ?string $input;
    private string $procRoot;

    private array $c = [];           // container name => model, see model()
    private array $names = [];       // container names as strings (PHP turns a key like "2048" into an int)
    private array $byId = [];        // full and 12-character id => name
    private array $ident = [];       // lowercase token another container could use to reach one => [[name, kind], ...]
    private array $ipOwner = [];     // container IP => name
    private array $hostPorts = [];   // published host port => [name, ...]
    private array $serverIPs = [];
    private array $serverAddrs = []; // IPs, names and Docker aliases that mean "the server itself"
    private array $edges = [];       // "from\0to" => edge

    public function __construct(private array $opt, private array $config) {
        $this->deep = isset($opt['deep']);
        $this->duration = self::seconds('duration', $opt['duration'] ?? '0', (float) $config['max_duration']);
        $this->interval = self::seconds('interval', $opt['interval'] ?? (string) $config['live_interval'], INF);
        $this->input = $opt['input'] ?? null;
        $this->procRoot = rtrim($opt['proc-root'] ?? '/proc', '/');
    }

    private static function seconds(string $name, string $value, float $max): float {
        if (!is_numeric($value) || (float) $value < 0 || (float) $value > $max) {
            throw new ScanError("--$name must be a number of seconds" . ($max < INF ? " from 0 to $max" : ''));
        }
        return (float) $value;
    }

    public function run(): array {
        $this->findServerAddresses();
        $this->model($this->inspect());
        $this->indexIdentities();
        $this->findStaticEdges();
        $shared = $this->sharedFolders();
        $live = $this->liveCheck();
        $deep = $this->deep ? $this->deepScan() : null;

        $edges = array_values($this->edges);
        foreach ($edges as &$e) usort($e['evidence'], fn($a, $b) => CONFIDENCE[$b['confidence']] <=> CONFIDENCE[$a['confidence']]);
        unset($e);
        usort($edges, fn($a, $b) => [$a['to'], CONFIDENCE[$b['confidence']], $a['from']] <=> [$b['to'], CONFIDENCE[$a['confidence']], $b['from']]);
        return [
            'tool_version' => $this->config['version'],
            'generated_at' => gmdate('c'),
            'confidence_levels' => CONFIDENCE,
            'server_addresses' => $this->serverAddrs,
            'live_check' => $live,
            'deep_scan' => $deep,
            'containers' => array_map(fn($n) => ['name' => $n, 'running' => $this->c[$n]['running'], 'network_mode' => $this->c[$n]['mode']], $this->names),
            'edges' => $edges,
            'shared_folders' => $shared,
        ];
    }

    // ---------- collect ----------

    private function inspect(): array {
        if ($this->input !== null) {
            $raw = is_readable($this->input) ? file_get_contents($this->input) : false;
            if ($raw === false) throw new ScanError("cannot read {$this->input}");
        } else {
            $ids = trim((string) shell_exec('docker ps -aq --no-trunc 2>/dev/null'));
            if ($ids === '') throw new ScanError('no containers found (is Docker running, and are you root?)');
            $raw = (string) shell_exec('docker inspect ' . implode(' ', array_map('escapeshellarg', preg_split('/\s+/', $ids))) . ' 2>/dev/null');
        }
        $inspect = json_decode($raw, true);
        if (!is_array($inspect)) throw new ScanError('could not parse docker inspect output');
        return $inspect;
    }

    private function findServerAddresses(): void {
        $ips = $this->opt['server-ip'] ?? [];
        $names = array_map('strtolower', $this->opt['server-name'] ?? []);
        if ($this->input === null) {
            // "inet 10.0.0.1/24 ..." or, on point-to-point links, "inet 10.0.0.1 peer 10.0.0.2/32 ..."
            preg_match_all('#\binet\s+(\d+\.\d+\.\d+\.\d+)[/\s]#', (string) shell_exec('ip -4 -o addr show 2>/dev/null'), $m);
            foreach ($m[1] as $ip) if (!str_starts_with($ip, '127.')) $ips[] = $ip;
            $host = strtolower((string) gethostname());
            if ($host !== '') {
                $short = explode('.', $host)[0];
                array_push($names, $host, $short, "$short.local");
            }
        }
        $this->serverIPs = array_values(array_unique($ips));
        $this->serverAddrs = array_values(array_unique(array_merge($this->serverIPs, array_filter($names), DOCKER_HOST_ALIASES)));
    }

    private function model(array $inspect): void {
        foreach ($inspect as $d) {
            $name = ltrim($d['Name'] ?? '', '/');
            if ($name === '') continue;
            $nets = [];
            foreach ($d['NetworkSettings']['Networks'] ?? [] as $net => $n) {
                $nets[$net] = [
                    'ip' => $n['IPAddress'] ?? '',
                    'aliases' => array_values(array_unique(array_merge((array) ($n['Aliases'] ?? []), (array) ($n['DNSNames'] ?? [])))),
                ];
            }
            $mode = $d['HostConfig']['NetworkMode'] ?? '';
            $exposed = array_map('intval', array_keys($d['Config']['ExposedPorts'] ?? []));
            $published = [];   // host port => container port
            foreach ([$d['HostConfig']['PortBindings'] ?? [], $d['NetworkSettings']['Ports'] ?? []] as $map) {
                foreach ((array) $map as $containerPort => $binds) {
                    foreach ((array) $binds as $b) {
                        if (!empty($b['HostPort'])) $published[(int) $b['HostPort']] = (int) $containerPort;
                    }
                }
            }
            if ($mode === 'host') foreach ($exposed as $p) $published[$p] = $p;   // listens directly on the server
            $labels = is_array($d['Config']['Labels'] ?? null) ? $d['Config']['Labels'] : [];
            $this->c[$name] = [
                'id' => $d['Id'] ?? '',
                'running' => (bool) ($d['State']['Running'] ?? false),
                'pid' => (int) ($d['State']['Pid'] ?? 0),
                'hostname' => $d['Config']['Hostname'] ?? '',
                'mode' => $mode,
                'nets' => $nets,
                'exposed' => $exposed,
                'published' => $published,
                'env' => $d['Config']['Env'] ?? [],
                'cmd' => array_merge((array) ($d['Config']['Entrypoint'] ?? []), (array) ($d['Config']['Cmd'] ?? [])),
                'health' => (array) ($d['Config']['Healthcheck']['Test'] ?? []),
                'labels' => $labels,
                'links' => $d['HostConfig']['Links'] ?? [],
                'volumesFrom' => $d['HostConfig']['VolumesFrom'] ?? [],
                'extraHosts' => $d['HostConfig']['ExtraHosts'] ?? [],
                'mounts' => $d['Mounts'] ?? [],
                'project' => $labels['com.docker.compose.project'] ?? null,
                'service' => $labels['com.docker.compose.service'] ?? null,
            ];
            $this->names[] = $name;
            if (!empty($d['Id'])) {
                $this->byId[$d['Id']] = $name;
                $this->byId[substr($d['Id'], 0, 12)] = $name;
            }
        }
        if (!$this->names) throw new ScanError('no containers in input');
    }

    // Identity tokens (anything another container could use to reach one) and published ports.
    private function indexIdentities(): void {
        foreach ($this->names as $name) {
            $c = $this->c[$name];
            $this->addIdent($name, $name, 'name');
            if ($c['hostname'] !== '' && !str_starts_with($c['id'], $c['hostname'])) $this->addIdent($c['hostname'], $name, 'hostname');
            foreach ($c['nets'] as $net => $n) {
                foreach ($n['aliases'] as $alias) if (!str_starts_with($c['id'], $alias)) $this->addIdent($alias, $name, 'network alias');
                if ($n['ip'] !== '') {
                    $this->addIdent($n['ip'], $name, "IP on $net");
                    $this->ipOwner[$n['ip']] = $name;
                }
            }
            foreach ($c['published'] as $hostPort => $_) $this->hostPorts[$hostPort][] = $name;
        }
    }

    private function addIdent(string $token, string $name, string $kind): void {
        $token = strtolower(trim($token));
        if ($token === '' || in_array([$name, $kind], $this->ident[$token] ?? [], true)) return;
        $this->ident[$token][] = [$name, $kind];
    }

    // ---------- network namespaces ----------

    // Containers sharing one network namespace ("container:X" mode) form a group owned by X.
    private function nsOwner(string $name): string {
        if (preg_match('/^container:(.+)$/', $this->c[$name]['mode'], $m)) {
            $owner = $this->byId[$m[1]] ?? $this->byId[substr($m[1], 0, 12)] ?? $m[1];
            if (isset($this->c[$owner])) return $owner;
        }
        return $name;
    }

    private function nsGroup(string $name): array {
        $owner = $this->nsOwner($name);
        return array_values(array_filter($this->names, fn($n) => $this->nsOwner($n) === $owner));
    }

    private function sharesCustomNet(string $a, string $b): bool {
        $custom = fn($n) => array_diff(array_keys($this->c[$this->nsOwner($n)]['nets']), DEFAULT_NETWORKS);
        return (bool) array_intersect($custom($a), $custom($b));
    }

    /** The first running container that publishes a host port: only a running one can be at the end of a connection. */
    private function runningOn(int $port): ?string {
        foreach ($this->hostPorts[$port] ?? [] as $name) if ($this->c[$name]['running']) return $name;
        return null;
    }

    // ---------- dependencies from configuration ----------

    private function addEdge(string $from, string $to, string $confidence, string $via, string $evidence, ?string $note = null): void {
        if ($from === $to) return;
        $edge = &$this->edges["$from\0$to"];
        $edge ??= ['from' => $from, 'to' => $to, 'confidence' => $confidence, 'via' => $via, 'evidence' => []];
        if (CONFIDENCE[$confidence] > CONFIDENCE[$edge['confidence']]) {
            $edge['confidence'] = $confidence;
            $edge['via'] = $via;
        }
        foreach ($edge['evidence'] as $ev) if ($ev['text'] === $evidence) return;
        $edge['evidence'][] = ['confidence' => $confidence, 'text' => $evidence, 'note' => $note];
    }

    private function findStaticEdges(): void {
        foreach ($this->names as $from) {
            $c = $this->c[$from];
            if ($this->nsOwner($from) !== $from) {
                $to = $this->nsOwner($from);
                $this->addEdge($from, $to, 'explicit', 'network mode', "network mode container:$to (shares its network; stops working if $to is down)");
            } elseif (preg_match('/^container:(.+)$/', $c['mode'], $mode)) {   // the container whose network it uses is gone
                $to = preg_match('/^[0-9a-f]{64}$/', $mode[1]) ? substr($mode[1], 0, 12) : $mode[1];
                $this->addEdge($from, $to, 'explicit', 'network mode', "network mode container:$to (that container no longer exists, so this one has no network)");
            }
            foreach ($c['links'] as $link) {
                $to = ltrim(explode(':', $link)[0], '/');
                $this->addEdge($from, $to, 'explicit', 'link', "legacy --link $to");
            }
            foreach ($c['volumesFrom'] as $source) {
                $id = explode(':', $source)[0];
                $to = $this->byId[$id] ?? $id;
                $this->addEdge($from, $to, 'explicit', 'volumes-from', "--volumes-from $to");
            }
            if ($c['project'] && !empty($c['labels']['com.docker.compose.depends_on'])) {
                foreach (explode(',', $c['labels']['com.docker.compose.depends_on']) as $dep) {
                    $service = explode(':', $dep)[0];
                    foreach ($this->names as $to) {
                        if ($this->c[$to]['project'] === $c['project'] && $this->c[$to]['service'] === $service) {
                            $this->addEdge($from, $to, 'explicit', 'compose depends_on', "compose depends_on: $service");
                        }
                    }
                }
            }
            foreach ($c['mounts'] as $mount) {
                if (preg_match(DOCKER_SOCK, $mount['Source'] ?? '')) {
                    $this->addEdge($from, HOST_DOCKER, 'explicit', 'docker.sock', "mounts {$mount['Source']} at {$mount['Destination']}"
                        . (($mount['RW'] ?? true) ? '' : ' (read-only)'), 'full control of Docker; read-only does not limit what the API allows');
                }
            }
            foreach ($c['extraHosts'] as $entry) {
                [, $ip] = array_pad(preg_split('/[:=]/', $entry, 2), 2, '');
                $this->matchText($from, 'EXTRA_HOST', $ip, 'extra host', "--add-host $entry", true);
            }
            // Soft references: env vars, command line, healthcheck, labels.
            foreach ($c['env'] as $pair) {
                [$key, $value] = array_pad(explode('=', $pair, 2), 2, '');
                if ($value === '') continue;
                $this->matchText($from, $key, $value, 'env', "env $key=" . self::mask($key, $value), (bool) preg_match(HOSTISH, $key));
            }
            $previous = '';
            foreach ($c['cmd'] as $arg) {
                $arg = (string) $arg;
                $shown = preg_match(SECRET_FLAG, $previous) || in_array($previous, ['-p', '-P'], true) ? '***' : self::maskLine($arg);   // --requirepass PW
                $this->matchText($from, '', $arg, 'command', "command arg $shown", (bool) preg_match(HOSTISH, $arg));
                $previous = $arg;
            }
            if ($c['health'] && $c['health'][0] !== 'NONE') {
                $test = implode(' ', array_slice($c['health'], in_array($c['health'][0], ['CMD', 'CMD-SHELL'], true) ? 1 : 0));
                $this->matchText($from, '', $test, 'healthcheck', 'healthcheck ' . self::maskLine($test), true);
            }
            foreach ($c['labels'] as $key => $value) {
                $key = (string) $key;
                if (preg_match(LABEL_SKIP, $key) || !is_string($value) || $value === '') continue;
                $this->matchText($from, $key, $value, 'label', "label $key=" . self::mask($key, $value), (bool) preg_match(HOSTISH, $key));
            }
        }
    }

    // Match one string (an env value, a config line...) of container $from against the identities.
    private function matchText(string $from, string $key, string $value, string $via, string $evidence, bool $hostish): void {
        foreach (self::hostCandidates($value) as $h) {
            $isLoop = in_array($h['host'], LOOPBACK, true) || str_starts_with($h['host'], '127.');
            // The server, or "localhost" from a host-network container: whoever publishes the port.
            if (in_array($h['host'], $this->serverAddrs, true) || ($isLoop && $this->c[$from]['mode'] === 'host')) {
                $port = $this->portFor($from, $key, $h);
                if ($port === null) continue;
                $what = $isLoop ? 'localhost on a host-network container' : "the server ({$h['host']})";
                foreach ($this->hostPorts[$port] ?? [] as $to) {
                    $this->addEdge($from, $to, 'likely', $via, "$evidence  ($what + port $port published by $to)");
                }
                continue;
            }
            // "localhost" inside a shared network namespace (e.g. apps behind gluetun) reaches the others in it.
            if ($isLoop) {
                $port = $this->portFor($from, $key, $h);
                $group = $this->nsGroup($from);
                if ($port === null || count($group) < 2) continue;
                // Publishing a port for an app behind e.g. gluetun also "exposes" it on gluetun,
                // so prefer the other members and fall back to the namespace owner.
                $owner = $this->nsOwner($from);
                $hits = array_values(array_filter($group, fn($n) => $n !== $from && in_array($port, $this->c[$n]['exposed'], true)));
                $tenants = array_values(array_filter($hits, fn($n) => $n !== $owner));
                foreach ($tenants ?: $hits as $to) {
                    $this->addEdge($from, $to, 'likely', $via, "$evidence  (localhost:$port inside the network shared with $owner; $to exposes $port)");
                }
                continue;
            }
            $targets = array_values(array_filter($this->ident[$h['host']] ?? [], fn($t) => $t[0] !== $from));
            if (!$targets) continue;
            $names = array_values(array_unique(array_column($targets, 0)));
            if (count($names) > 1) {   // several containers answer to this name: prefer ones sharing a network
                $near = array_values(array_filter($names, fn($n) => $this->sharesCustomNet($from, $n)));
                if ($near) $names = $near;
            }
            foreach ($names as $to) {
                $kinds = array_values(array_unique(array_column(array_filter($targets, fn($t) => $t[0] === $to), 1)));
                // name:port counts as a host only if the target listens on that port (else it may be an image tag).
                $listens = $h['port'] !== null && (in_array($h['port'], $this->c[$to]['exposed'], true)
                    || in_array($h['port'], $this->c[$to]['published'], true) || isset($this->c[$to]['published'][$h['port']]));
                $confidence = ($hostish || $h['url'] || $listens || str_starts_with($kinds[0], 'IP on ')) ? 'likely' : 'possible';
                $note = null;
                if (preg_match('/^\d+\.\d+\.\d+\.\d+$/', $h['host'])) {
                    $note = "uses a container IP ({$h['host']}); it can change when the container is recreated unless it is fixed";
                } elseif (!$this->sharesCustomNet($from, $to)) {
                    $note = $confidence === 'likely'
                        ? "no shared custom network: '{$h['host']}' only resolves between containers on the same user-defined network"
                        : 'probably not a real dependency: the word matches, but they share no custom network';
                }
                if (count($names) > 1) $note = trim(($note ? "$note; " : '') . "ambiguous: several containers answer to '{$h['host']}'");
                $this->addEdge($from, $to, $confidence, $via, "$evidence  (matches $to's " . implode('/', $kinds) . ')', $note);
            }
        }
    }

    /** Split a value into host candidates: ['host', 'port' (or null), 'url' (has a scheme)]. */
    private static function hostCandidates(string $value): array {
        $out = [];
        foreach (preg_split('/[\s,;\'"=()\[\]{}<>|`]+/', $value) as $token) {
            if ($token === '') continue;
            $host = null;
            $port = null;
            $url = false;
            if (str_contains($token, '://')) {
                $p = parse_url($token);
                if (!$p || empty($p['host'])) continue;
                $host = $p['host'];
                $port = $p['port'] ?? null;
                $url = true;
            } else {
                $token = preg_replace('#^[^@/]*@#', '', $token);   // user@host
                if (preg_match('#^([A-Za-z0-9][A-Za-z0-9._-]*):(\d{1,5})(/.*)?$#', $token, $m)) {
                    $host = $m[1];
                    $port = (int) $m[2];   // not $url: "postgres:16" is just as likely an image tag
                } elseif (preg_match('#^([A-Za-z0-9][A-Za-z0-9._-]*)(/.*)?$#', $token, $m)) {
                    $host = $m[1];
                }
            }
            if ($host !== null) $out[] = ['host' => strtolower(rtrim($host, '.')), 'port' => $port, 'url' => $url];
        }
        return $out;
    }

    // Port for a host reference: from host:port, else a sibling *_PORT env var (DB_HOST + DB_PORT).
    private function portFor(string $from, string $key, array $h): ?int {
        if ($h['port'] !== null) return $h['port'];
        if ($key === '') return null;
        $prefix = preg_replace('/_?(HOST|HOSTNAME|SERVER|ADDR|ADDRESS|IP|URL)$/i', '', $key);
        if ($prefix === $key) return null;
        foreach ($this->c[$from]['env'] as $pair) {
            [$k, $v] = array_pad(explode('=', $pair, 2), 2, '');
            if (preg_match('/^' . preg_quote($prefix, '/') . '_?PORT$/i', $k) && ctype_digit($v)) return (int) $v;
        }
        return null;
    }

    // ---------- secrets (display only: matching always runs on the real values) ----------

    private static function mask(string $key, string $value): string {
        return preg_match(SECRETISH, $key) ? '***' : self::maskLine($value);
    }

    private static function maskLine(string $line): string {
        $key = '(?:' . SECRET_WORDS . ')[\w.-]*';   // a secret-looking name, e.g. DB_PASSWORD, ApiKey, AUTH_SALT
        $quoted = '([\'"])(?:(?!\2).)*\2';           // a quoted value, which may hold spaces, ; , & or @ (always group 2)
        $pair = '[^\s;\'"=]+=(?:\\\\"[^"\\\\]*\\\\"|"[^"]*"|[^\s;\'"]*)';   // one cookie: a=PW, a="PW", a=\"PW\"
        $line = preg_replace([
            '#(://[^:/@\s]*:)\S+?@(?=[^@/\s\'"]+(?:[/?\#\s\'"]|$))#',                          // scheme://user:PW@host (PW may hold @ / ? #)
            '/(' . $key . '[\'"]?\s*(?:=>|=|:|,)\s*)' . $quoted . '/i',                       // password = 'PW', define('AUTH_SALT', 'PW')
            '/(' . $key . '[\'"]?\s*(?:=>|=|:)\s*)(?![>\'"]|\*\*\*)[^\s;,&<\'"]+/i',          // password=PW (not one already masked)
            '/(<[\w.:-]*' . $key . '>)[^<]+/i',                                                // <Password>PW</Password>, <DbPassword>
            '/((?:key|name)\s*=\s*[\'"][\w.:-]*' . $key . '[\'"]\s+value\s*=\s*)' . $quoted . '/i', // key="Password" value="PW"
            '/((?:^|\s)(?:-[A-Za-z]*u|-a|--user|--pass(?:word)?|--auth|--requirepass)(?:\s+|=))(?:' . $quoted . '|[^\s\'"]+)/', // curl -u U:PW, redis-cli -a PW
            '/((?:^|\s)-p)(?:' . $quoted . '|(?!\d+(?:\s|$))[^\s\'"]\S*)/',                   // mysql -pPW, -p'PW' (not ports: -p6379)
            '/\b((?:basic|bearer|token)\s+)[A-Za-z0-9+\/=._~-]{8,}/i',                         // Authorization: Bearer/Token TOKEN
            // Last, so that host:port,password=PW is masked by the rule above and not cut at an '@' inside PW.
            '#((?:^|[\s\'"=,;(\[{>])[^\s:/@\'"=,;()\[\]{}<>]*:)(?!/|sha256:)[^\s\'"]+@(?=[A-Za-z0-9\[(])#', // user:PW@host, user:PW@tcp(host:port): no scheme
        ], ['$1***@', '$1***', '$1***', '$1***', '$1***', '$1***', '$1***', '$1***', '$1***@'], $line);
        // Formats added later run on the result, so they cannot change what the rules above mask.
        return preg_replace([
            '/((?:^|\s)--(?i:[\w-]*(?:' . SECRET_WORDS . ')[\w-]*)\s+(?!-))(?:' . $quoted . '|[^\s\'"]+)/', // --redis-password PW, --token PW (not --no-password -h)
            '/((?:^|\s)-[A-Za-z]*u(?=[\'"]|[^\s\'":=]*:))(?:' . $quoted . '|[^\s\'"]+)/',      // curl -uU:PW (not mysql -uUSER)
            '/((?:^|(?<!mkdir)\s)-[pP]\s+(?!-))(?:' . $quoted . '|(?!\d+[;|&)\]},`\'"]*(?:\s|$))[^\s\'"]\S*)/', // mongosh -p PW, mosquitto_sub -P PW (not ports: -P 3306)
            '#(https?://(?=[^\s:/?\#@\'"]+:?@))\S+?(?=@[^@/\s\'"]+(?:[/?\#\s\'"]|$))#',        // https://TOKEN@host
            '/((?:[?&]|&amp;)(?:key|auth)=)(?!\*\*\*)[^\s;,&<\'"]+/i',                         // ?key=PW, &auth=PW
            '/(\bcookie[\'"]?\s*:\s*[\'"]?)(?:[^\s;\'"=]+\s*;\s*)*' . $pair                    // Cookie: session=PW; flag; other="PW"
                . '(?:(?:\s*;)+\s*(?:' . $pair . '|[^\s;\'"=]+(?=\s*(?:[;\'"]|$))))*/i',
        ], '$1***', $line);
    }

    // ---------- shared folders ----------

    /** Folders used by more than one container (directly or through a parent folder), and the sockets in them. */
    private function sharedFolders(): array {
        $mountsBy = [];   // normalized host path or "volume:NAME" => [[container, rw, destination]]
        foreach ($this->names as $name) {
            foreach ($this->c[$name]['mounts'] as $mount) {
                if (($mount['Type'] ?? '') === 'volume' && !empty($mount['Name'])) $key = "volume:{$mount['Name']}";
                else $key = self::bindPath($mount);
                if ($key !== null) $mountsBy[$key][] = [$name, (bool) ($mount['RW'] ?? true), $mount['Destination'] ?? ''];
            }
        }
        $shared = [];
        $paths = array_keys($mountsBy);
        sort($paths);
        foreach ($paths as $path) {
            $users = $mountsBy[$path];
            $isVolume = str_starts_with($path, 'volume:');
            foreach ($paths as $parent) {   // a container mounting /mnt/user/data sees /mnt/user/data/downloads too
                if ($parent !== $path && !$isVolume && self::within($path, $parent)) {
                    foreach ($mountsBy[$parent] as [$name, $rw, $at]) $users[] = [$name, $rw, "$at (parent folder)"];
                }
            }
            if (count(array_unique(array_column($users, 0))) < 2) continue;
            $sockets = [];
            if (!$isVolume && $this->input === null && is_dir($path)) {
                foreach (self::listDir($path) as $entry) if (self::fileType("$path/$entry") === 'socket') $sockets[] = $entry;
            }
            $shared[] = ['path' => $path, 'users' => array_map(fn($u) => ['container' => $u[0], 'rw' => $u[1], 'at' => $u[2]], $users), 'sockets' => $sockets];
        }
        return $shared;
    }

    /** The normalized host path of a bind mount that can say something about other containers, else null. */
    private static function bindPath(array $mount): ?string {
        $source = $mount['Source'] ?? '';
        return ($mount['Type'] ?? '') === 'bind' && $source !== '' && !preg_match(MOUNT_SKIP, $source) ? self::normPath($source) : null;
    }

    // /mnt/cache/appdata/x, /mnt/disk1/appdata/x and /mnt/user/appdata/x are the same data on Unraid.
    private static function normPath(string $path): string {
        $path = rtrim(preg_replace('#/+#', '/', $path), '/') ?: '/';
        if (preg_match('#^/mnt/user0/(.+)$#', $path, $m)) return "/mnt/user/{$m[1]}";
        if (preg_match('#^/mnt/(?!(?:' . NOT_SHARE_ROOTS . ')/)[^/]+/(.+)$#', $path, $m)) return "/mnt/user/{$m[1]}";
        return $path;
    }

    private static function within(string $path, string $dir): bool {
        return $path === $dir || str_starts_with($path, rtrim($dir, '/') . '/');
    }

    // ---------- live connections (read from /proc) ----------

    private function liveCheck(): array {
        $live = ['status' => 'skipped', 'reason' => '', 'samples' => 0, 'connections' => 0, 'unix_listeners' => 0];
        $proc = $this->procRoot;
        if ($this->input !== null && !isset($this->opt['proc-root'])) {
            $live['reason'] = 'not available with --input';
            return $live;
        }
        if (!is_dir("$proc/1")) {
            $live['reason'] = "$proc is not readable";
            return $live;
        }
        if ($proc === '/proc' && !is_readable('/proc/1/fd') && function_exists('posix_geteuid') && posix_geteuid() !== 0) {
            $live['reason'] = 'needs root';
            return $live;
        }
        $live['status'] = 'done';
        $idToName = [];
        foreach ($this->names as $name) if ($this->c[$name]['id'] !== '') $idToName[$this->c[$name]['id']] = $name;
        $connections = [];   // "from\0to\0detail" => ['from', 'to', 'detail', 'checks']
        $sockets = [];       // host path of a listening Unix socket => owner
        // Checks run on a fixed schedule (start + s * interval), so slow checks don't stretch the scan,
        // and the scan stops at its deadline even if checks take longer than the interval.
        $checks = 1 + ($this->interval > 0 ? (int) floor($this->duration / $this->interval) : 0);
        $start = microtime(true);
        for ($s = 0; $s < $checks; $s++) {
            if ($s > 0) {
                if (microtime(true) > $start + $this->duration) break;
                $wait = $start + $s * $this->interval - microtime(true);
                if ($wait > 0) usleep((int) ($wait * 1e6));
            }
            $live['samples']++;
            $this->liveSample($idToName, $connections, $sockets);
        }

        $live['connections'] = count($connections);   // distinct ones, however many checks saw each
        foreach ($connections as $conn) {
            $seen = $live['samples'] > 1 ? " (seen in {$conn['checks']} of {$live['samples']} checks)" : '';
            $this->addEdge($conn['from'], $conn['to'], 'observed', 'live connection', "open connection to {$conn['detail']}$seen");
        }
        $live['unix_listeners'] = count($sockets);
        foreach ($sockets as $socket => $owner) {
            foreach ($this->names as $client) {
                if ($client === $owner) continue;
                foreach ($this->c[$client]['mounts'] as $mount) {
                    $path = self::bindPath($mount);
                    if ($path !== null && self::within($socket, $path)) {
                        $this->addEdge($client, $owner, 'likely', 'unix socket', "can reach $owner's Unix socket $socket through its mount of {$mount['Source']}");
                    }
                }
            }
        }
        return $live;
    }

    /** One look at /proc: adds the open connections and listening Unix sockets it finds. */
    private function liveSample(array $idToName, array &$connections, array &$sockets): void {
        $proc = $this->procRoot;
        $owner = $this->processOwners($idToName);

        // Socket inodes owned by each container, and one process per network namespace.
        $inodeOwner = [];
        $nsPid = [];     // namespace => a process in it
        $nsOf = [];      // container => its namespace
        foreach ($owner as $pid => $name) {
            foreach (self::listDir("$proc/$pid/fd") as $fd) {
                if (ctype_digit($fd) && preg_match('/^socket:\[(\d+)\]$/', self::readLink("$proc/$pid/fd/$fd"), $m)) $inodeOwner[$m[1]] = $name;
            }
            $ns = self::readLink("$proc/$pid/ns/net");
            if ($ns !== '') {
                $nsPid[$ns] ??= $pid;
                $nsOf[$name] ??= $ns;
            }
        }
        $hostNs = self::readLink("$proc/1/ns/net");
        if ($hostNs !== '') $nsPid[$hostNs] ??= 1;

        // Each namespace's TCP table, and who listens on which port in it ('' if not a container).
        $tables = [];
        $listen = [];
        foreach ($nsPid as $ns => $pid) {
            $tables[$ns] = array_merge(self::readTcp("$proc/$pid/net/tcp"), self::readTcp("$proc/$pid/net/tcp6"));
            foreach ($tables[$ns] as $row) {
                if ($row['state'] === TCP_LISTEN) $listen[$ns][$row['lport']] = $inodeOwner[$row['inode']] ?? ($listen[$ns][$row['lport']] ?? '');
            }
        }
        $ipNs = [];   // container IP => its namespace
        foreach ($this->ipOwner as $ip => $name) if (isset($nsOf[$name])) $ipNs[$ip] = $nsOf[$name];

        // Outgoing established connections: who is on the other end. An app with a connection pool holds several
        // sockets to the same address; they count as one connection, seen once per check.
        $seenNow = [];
        foreach ($tables as $ns => $rows) {
            foreach ($rows as $row) {
                if ($row['state'] !== TCP_ESTABLISHED || !isset($inodeOwner[$row['inode']])) continue;
                if (isset($listen[$ns][$row['lport']])) continue;   // incoming: the other side depends on us
                $from = $inodeOwner[$row['inode']];
                [$to, $how] = $this->connectionTarget($row, $ns, $hostNs, $listen, $ipNs);
                if (!$to || $to === $from) continue;
                $detail = "{$row['rip']}:{$row['rport']} via $how";
                $key = "$from\0$to\0$detail";
                $connections[$key] ??= ['from' => $from, 'to' => $to, 'detail' => $detail, 'checks' => 0];
                $seenNow[$key] = true;
            }
        }
        foreach ($seenNow as $key => $_) $connections[$key]['checks']++;

        // Unix sockets a container listens on, as host paths (reachable by others through a shared folder).
        // /proc/net/unix: "Num RefCount Protocol Flags Type St Inode Path"
        foreach ($nsPid as $pid) {
            foreach (array_slice(self::readLines("$proc/$pid/net/unix"), 1) as $line) {
                $fields = preg_split('/\s+/', trim($line));
                if (count($fields) < 8) continue;
                [, , , $flags, , , $inode, $path] = $fields;
                $name = $inodeOwner[$inode] ?? null;
                if (!$name || !str_starts_with($path, '/') || !(hexdec($flags) & SO_ACCEPTCON)) continue;
                foreach ($this->c[$name]['mounts'] as $mount) {   // container path -> host path
                    $dest = rtrim($mount['Destination'] ?? '', '/');
                    if (($mount['Type'] ?? '') !== 'bind' || $dest === '' || !self::within($path, $dest)) continue;
                    $sockets[self::normPath(($mount['Source'] ?? '') . substr($path, strlen($dest)))] = $name;
                }
            }
        }
    }

    /**
     * pid => container. A process belongs to a container if its cgroup names it, or if it descends from the
     * container's main process. That PID comes from docker inspect at the start, and a container that
     * restarts during a long scan leaves it free for an unrelated process, so when cgroups name containers
     * (as Docker's do), only a main PID whose cgroup names its own container is followed.
     */
    private function processOwners(array $idToName): array {
        $proc = $this->procRoot;
        $owner = [];
        $children = [];
        foreach (self::listDir($proc) as $pid) {
            if (!ctype_digit($pid)) continue;
            $pid = (int) $pid;
            $parent = self::parentPid(self::readText("$proc/$pid/stat"));
            if ($parent !== null) $children[$parent][] = $pid;
            if (preg_match_all('/[0-9a-f]{64}/', self::readText("$proc/$pid/cgroup") ?? '', $m)) {
                foreach ($m[0] as $id) {
                    if (isset($idToName[$id])) {
                        $owner[$pid] = $idToName[$id];
                        break;
                    }
                }
            }
        }
        $cgroupsNameContainers = (bool) $owner;
        foreach ($this->names as $name) {
            $main = $this->c[$name]['pid'];
            if (!$this->c[$name]['running'] || $main <= 0) continue;
            if ($cgroupsNameContainers && ($owner[$main] ?? null) !== $name) continue;
            $stack = [$main];
            while ($stack) {
                $pid = array_pop($stack);
                $owner[$pid] ??= $name;
                foreach ($children[$pid] ?? [] as $child) $stack[] = $child;
            }
        }
        return $owner;
    }

    /** [container at the other end of an outgoing connection (or null), how it was reached]. */
    private function connectionTarget(array $row, string $ns, string $hostNs, array $listen, array $ipNs): array {
        $ip = $row['rip'];
        $port = $row['rport'];
        if (str_starts_with($ip, '127.') || $ip === '::1') {
            $to = $listen[$ns][$port] ?? null;
            if ($to === '' && $ns === $hostNs) $to = $this->runningOn($port);   // docker-proxy for a published port
            return [$to, 'localhost'];
        }
        if (isset($ipNs[$ip])) return [($listen[$ipNs[$ip]][$port] ?? '') ?: $this->ipOwner[$ip], 'container IP'];
        if (isset($this->ipOwner[$ip])) return [$this->ipOwner[$ip], 'container IP'];
        if (in_array($ip, $this->serverIPs, true)) {
            return [$this->runningOn($port) ?? (($listen[$hostNs][$port] ?? '') ?: null), 'server IP + published port'];
        }
        return [null, ''];
    }

    /** /proc/net/tcp{,6}: "sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ..." */
    private static function readTcp(string $file): array {
        $rows = [];
        foreach (array_slice(self::readLines($file), 1) as $line) {
            $fields = preg_split('/\s+/', trim($line));
            if (count($fields) < 10) continue;
            [, $local, $remote, $state] = $fields;
            [, $localPort] = explode(':', $local);
            [$remoteIp, $remotePort] = explode(':', $remote);
            $rows[] = ['lport' => (int) hexdec($localPort), 'rip' => self::hexIp($remoteIp), 'rport' => (int) hexdec($remotePort),
                'state' => $state, 'inode' => $fields[9]];
        }
        return $rows;
    }

    /** An address from /proc/net/tcp{,6}: little-endian hex words; IPv4-mapped IPv6 becomes plain IPv4. */
    private static function hexIp(string $hex): string {
        if (strlen($hex) === 8) return inet_ntop(strrev(hex2bin($hex)));
        $bin = '';
        foreach (str_split($hex, 8) as $word) $bin .= strrev(hex2bin($word));
        $ip = inet_ntop($bin);
        return preg_match('/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i', $ip, $m) ? $m[1] : $ip;
    }

    /** /proc/PID/stat is "PID (COMM) STATE PPID ...", and COMM may itself contain ") ", so cut at the last ")". */
    private static function parentPid(?string $stat): ?int {
        $end = $stat === null ? false : strrpos($stat, ')');
        if ($end === false) return null;
        $fields = preg_split('/\s+/', trim(substr($stat, $end + 1)));
        return isset($fields[1]) && ctype_digit($fields[1]) ? (int) $fields[1] : null;
    }

    // ---------- config files in appdata (--deep) ----------

    private function deepScan(): array {
        $stats = ['files' => 0, 'skipped_large' => 0, 'capped' => [], 'unreadable' => [], 'max_files' => DEEP_MAX_FILES];
        $tokens = array_merge(array_map('strval', array_keys($this->ident)), $this->serverAddrs, LOOPBACK);
        usort($tokens, fn($a, $b) => strlen($b) <=> strlen($a));
        $anyToken = '/(?<![A-Za-z0-9_.-])(' . implode('|', array_map(fn($t) => preg_quote($t, '/'), $tokens)) . ')(?![A-Za-z0-9_-])/i';
        foreach ($this->names as $from) {
            $roots = [];
            foreach ($this->c[$from]['mounts'] as $mount) {
                $source = $mount['Source'] ?? '';
                if (($mount['Type'] ?? '') === 'bind' && preg_match(APPDATA_MOUNT, $source) && is_dir($source)) $roots[] = $source;
            }
            $files = 0;
            foreach (array_unique($roots) as $root) {
                try {
                    if (!$this->scanFolder($from, $root, $anyToken, $files, $stats)) {
                        $stats['capped'][] = $from;
                        break;
                    }
                } catch (UnexpectedValueException) {   // e.g. a stale network mount
                    $stats['unreadable'][] = $root;
                }
            }
        }
        return $stats;
    }

    /** Matches the config files under one appdata folder. False once the container's file limit is reached. */
    private function scanFolder(string $from, string $root, string $anyToken, int &$files, array &$stats): bool {
        $it = new RecursiveIteratorIterator(new RecursiveCallbackFilterIterator(
            new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
            fn($f, $k, $iter) => $iter->hasChildren() ? (!$f->isLink() && !preg_match(DEEP_SKIP_DIRS, $f->getFilename())) : true
        ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD);
        $it->setMaxDepth(DEEP_MAX_DEPTH);
        foreach ($it as $f) {
            if (!$f->isFile() || $f->isLink() || !preg_match(DEEP_EXT, $f->getFilename())) continue;
            $path = $f->getPathname();
            $size = self::fileSize($path);
            if ($size === null) continue;
            if ($size > DEEP_MAX_BYTES) {
                $stats['skipped_large']++;
                continue;
            }
            if (++$files > DEEP_MAX_FILES) return false;
            $text = self::readText($path);
            if ($text === null || str_contains(substr($text, 0, BINARY_SNIFF_BYTES), "\0")) continue;
            $stats['files']++;
            if (!preg_match($anyToken, $text)) continue;
            $relative = substr($path, strlen(rtrim($root, '/')) + 1);
            foreach (preg_split('/\R/', $text) as $i => $line) {
                if (strlen($line) > DEEP_MAX_LINE || !preg_match($anyToken, $line)) continue;
                $shown = trim(self::maskLine(trim($line)));
                if (strlen($shown) > DEEP_SHOWN_CHARS) $shown = substr($shown, 0, DEEP_SHOWN_CHARS - 3) . '...';
                $this->matchText($from, '', $line, 'config file', "$relative:" . ($i + 1) . "  $shown", (bool) preg_match(HOSTISH, $line));
            }
        }
        return true;
    }

    // ---------- reading files that may vanish ----------
    // /proc entries and appdata files can disappear between listing and reading (processes exit, apps
    // rotate files). These helpers turn that into "nothing there" instead of a PHP warning.

    private static function readText(string $path): ?string {
        $s = @file_get_contents($path);
        return $s === false ? null : $s;
    }

    private static function readLines(string $path): array {
        return @file($path, FILE_IGNORE_NEW_LINES) ?: [];
    }

    private static function listDir(string $dir): array {
        return @scandir($dir) ?: [];
    }

    private static function readLink(string $path): string {
        return (string) @readlink($path);
    }

    private static function fileSize(string $path): ?int {
        $size = @filesize($path);
        return $size === false ? null : $size;
    }

    private static function fileType(string $path): ?string {
        $type = @filetype($path);
        return $type === false ? null : $type;
    }
}

try {
    echo json_encode((new Scanner(parseOptions(array_slice($argv, 1)), readConfig()))->run(), JSON_FLAGS), "\n";
} catch (ScanError $e) {
    fwrite(STDERR, 'dependency-scanner: ' . $e->getMessage() . "\n");
    exit(1);
}
