#!/usr/bin/php
<?php
/*
 * dependency-scanner: find which Docker containers depend on which, including
 * "soft" dependencies that only exist as a hostname/IP in an env var or
 * config file (e.g. Immich's DB_HOSTNAME=immich_postgres), connections that
 * are open right now, and Unix sockets reached through shared folders.
 *
 * Read-only: runs `docker ps`, `docker inspect` and `ip addr show`, reads
 * /proc and, with --deep, config files in appdata. It never changes anything.
 * Run as root on the Unraid server for the live connection check.
 *
 * Usage:
 *   php dependency-scanner.php                     everything, grouped by what is depended on
 *   php dependency-scanner.php --target postgres   what uses "postgres", and what it uses
 *   php dependency-scanner.php --deep              also scan config files in appdata mounts
 *   php dependency-scanner.php --duration 60       check live connections for 60 s, every 2 s
 *   php dependency-scanner.php --samples 5         check live connections 5 times (2 s apart)
 *   php dependency-scanner.php --no-live           skip the live connection check
 *   php dependency-scanner.php --min high          hide "possible" matches
 *   php dependency-scanner.php --json              machine-readable output
 *   php dependency-scanner.php --show-secrets      don't mask passwords/tokens in evidence
 *   php dependency-scanner.php --all               also list containers with no dependencies
 *   php dependency-scanner.php --server-ip IP --server-name NAME   add server addresses
 *                                                  (both are detected automatically on Unraid)
 *   php dependency-scanner.php --input inspect.json  use saved `docker inspect` output
 *   php dependency-scanner.php --version           print the version
 */
declare(strict_types=1);

const VERSION = 'dev';   // stamped by build.sh
const RANK = ['explicit' => 3, 'observed' => 3, 'high' => 2, 'possible' => 1];
// Env keys / config lines that usually hold a host, so a match there is strong evidence.
const HOSTISH = '/(HOST|SERVER|ADDR|URL|URI|DSN|ENDPOINT|CONNECT|UPSTREAM|BROKER|BACKEND|REMOTE|NODES?\b|PEERS?\b)/i';
const SECRETISH = '/(PASS|PWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE|CREDENTIAL|AUTH|SALT|COOKIE|SESSION_KEY|ENCRYPTION)/i';
const SECRET_WORDS = 'pass(?:word|wd|phrase)?(?![a-z])|pwd|secret|token|api[_-]?key|salt|private_?key|auth_?key|nonce_?key|logged_in_key|credential';
// A flag whose next command-line argument is the secret, e.g. redis-server --requirepass PW.
const SECRET_FLAG = '/^(?:-a|-u|--user|--auth|--[\w-]*(?:' . SECRET_WORDS . ')[\w-]*)$/i';
// Labels that never describe dependencies (Unraid UI metadata, image metadata).
const LABEL_SKIP = '/^(net\.unraid\.docker\.|org\.opencontainers\.|org\.label-schema\.|maintainer$|build_version$|com\.docker\.compose\.(config-hash|container-number|oneoff|version|image|project\.config_files|project\.working_dir|replace))/';
const DEEP_EXT = '/\.(conf|cfg|ini|env|ya?ml|json|xml|toml|properties|php|js|config|cnf)$/i';
const DEEP_SKIP_DIRS = '/^(\.git|node_modules|cache|caches|log|logs|tmp|temp|metadata|media|transcode|transcodes|thumbs|thumbnails|backups?|crash reports|codecs|plug-in support|library|encoded-video|upload|uploads|profile|library-cache)$/i';
// Mounts that every container has or that say nothing about other containers.
const MOUNT_SKIP = '#^(/etc/|/dev(/|$)|/proc(/|$)|/sys(/|$)|/tmp(/|$)|/usr/|/lib/|/boot(/|$)|/var/lib/docker/|/run/udev|/var/run/(docker|containerd)\.sock$|/run/(docker|containerd)\.sock$|/$)#';
const DOCKER_SOCK = '#^/(var/)?run/docker\.sock$#';
const HOST_DOCKER = '[host] Docker engine (docker.sock)';
const LOOPBACK = ['localhost', '127.0.0.1', 'ip6-localhost'];
// Config files can hold any bytes; never let one bad line turn the whole JSON output into nothing.
const JSON_FLAGS = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

$opt = getopt('', ['target:', 'deep', 'min:', 'json', 'show-secrets', 'server-ip:', 'server-name:',
    'input:', 'all', 'no-live', 'samples:', 'duration:', 'interval:', 'proc-root:', 'help', 'version']);
if (isset($opt['version'])) {
    echo 'dependency-scanner ', VERSION, "\n";
    exit(0);
}
if (isset($opt['help'])) {
    preg_match('#/\*(.*?)\*/#s', file_get_contents(__FILE__), $m);
    echo preg_replace('/^ \* ?/m', '', trim($m[1])), "\n";
    exit(0);
}
$min = $opt['min'] ?? 'possible';
if (!isset(RANK[$min])) fail("--min must be explicit, observed, high or possible");
$showSecrets = isset($opt['show-secrets']);
$interval = max(0.0, (float) ($opt['interval'] ?? 2));
if (isset($opt['duration'], $opt['samples'])) fail('use --duration or --samples, not both');
$samples = isset($opt['duration'])
    ? 1 + ($interval > 0 ? (int) floor(max(0.0, (float) $opt['duration']) / $interval) : 0)
    : max(1, (int) ($opt['samples'] ?? 1));
$procRoot = rtrim($opt['proc-root'] ?? '/proc', '/');

// ---------- collect ----------
if (isset($opt['input'])) {
    $raw = @file_get_contents($opt['input']);
    if ($raw === false) fail("cannot read {$opt['input']}");
} else {
    $ids = trim((string) shell_exec('docker ps -aq --no-trunc 2>/dev/null'));
    if ($ids === '') fail("no containers found (is Docker running, and are you root?)");
    $raw = (string) shell_exec('docker inspect ' . implode(' ', array_map('escapeshellarg', preg_split('/\s+/', $ids))) . ' 2>/dev/null');
}
$inspect = json_decode($raw, true);
if (!is_array($inspect)) fail("could not parse docker inspect output");

// Addresses that mean "the Unraid server itself".
$serverIPs = (array) ($opt['server-ip'] ?? []);
$serverNames = array_map('strtolower', (array) ($opt['server-name'] ?? []));
if (!isset($opt['input'])) {
    preg_match_all('#\binet\s+(\d+\.\d+\.\d+\.\d+)[/\s]#',   // "inet 10.0.0.1/24" or "inet 10.0.0.1 peer ..." (string) shell_exec('ip -4 -o addr show 2>/dev/null'), $mm);
    foreach ($mm[1] as $ip) if (!str_starts_with($ip, '127.')) $serverIPs[] = $ip;
    $hn = strtolower((string) gethostname());
    if ($hn !== '') { $serverNames[] = $hn; $serverNames[] = explode('.', $hn)[0]; $serverNames[] = explode('.', $hn)[0] . '.local'; }
}
$serverIPs = array_values(array_unique($serverIPs));
$serverNames = array_values(array_unique(array_filter($serverNames)));
$serverAddrs = array_merge($serverIPs, $serverNames, ['host.docker.internal', 'gateway.docker.internal', 'host-gateway']);

// ---------- model each container ----------
$C = [];                 // name => info
$byId = [];              // full and short id => name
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
    $published = [];     // host port => container port
    foreach ([$d['HostConfig']['PortBindings'] ?? [], $d['NetworkSettings']['Ports'] ?? []] as $map) {
        foreach ((array) $map as $cport => $binds) {
            foreach ((array) $binds as $b) {
                if (!empty($b['HostPort'])) $published[(int) $b['HostPort']] = (int) $cport;
            }
        }
    }
    if ($mode === 'host') foreach ($exposed as $p) $published[$p] = $p;   // listens directly on the server
    $labels = $d['Config']['Labels'] ?? [];
    $C[$name] = [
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
        'labels' => is_array($labels) ? $labels : [],
        'links' => $d['HostConfig']['Links'] ?? [],
        'volumesFrom' => $d['HostConfig']['VolumesFrom'] ?? [],
        'extraHosts' => $d['HostConfig']['ExtraHosts'] ?? [],
        'mounts' => $d['Mounts'] ?? [],
        'project' => $labels['com.docker.compose.project'] ?? null,
        'service' => $labels['com.docker.compose.service'] ?? null,
    ];
    if (!empty($d['Id'])) { $byId[$d['Id']] = $name; $byId[substr($d['Id'], 0, 12)] = $name; }
}
if (!$C) fail("no containers in input");

// Containers sharing one network namespace ("container:X" mode) form a group.
function nsOwner(string $name): string {
    global $C, $byId;
    if (preg_match('/^container:(.+)$/', $C[$name]['mode'], $m)) {
        $owner = $byId[$m[1]] ?? $byId[substr($m[1], 0, 12)] ?? $m[1];
        if (isset($C[$owner])) return $owner;
    }
    return $name;
}
function nsGroup(string $name): array {
    global $C;
    $owner = nsOwner($name);
    return array_values(array_filter(array_map('strval', array_keys($C)), fn($n) => nsOwner($n) === $owner));
}
function customNets(string $name): array {
    global $C;
    return array_values(array_diff(array_keys($C[nsOwner($name)]['nets']), ['bridge', 'host', 'none']));
}
function sharesCustomNet(string $a, string $b): bool {
    return (bool) array_intersect(customNets($a), customNets($b));
}

// Identity tokens: anything another container could use to reach this one.
$ident = [];   // lowercase token => [[name, kind], ...]
$addIdent = function (string $tok, string $name, string $kind) use (&$ident) {
    $tok = strtolower(trim($tok));
    if ($tok === '' || in_array([$name, $kind], $ident[$tok] ?? [], true)) return;
    $ident[$tok][] = [$name, $kind];
};
$ipOwner = [];  // container IP => container name (the namespace owner)
foreach ($C as $name => $c) {
    $name = (string) $name;   // PHP turns a numeric key like "2048" into an int
    $addIdent($name, $name, 'name');
    if ($c['hostname'] !== '' && !str_starts_with($c['id'], $c['hostname'])) $addIdent($c['hostname'], $name, 'hostname');
    foreach ($c['nets'] as $net => $n) {
        foreach ($n['aliases'] as $a) if (!str_starts_with($c['id'], $a)) $addIdent($a, $name, 'network alias');
        if ($n['ip'] !== '') { $addIdent($n['ip'], $name, "IP on $net"); $ipOwner[$n['ip']] = $name; }
    }
}
$hostToContainer = [];   // published host port => container names
foreach ($C as $name => $c) foreach ($c['published'] as $hp => $_) $hostToContainer[$hp][] = (string) $name;
// A stopped container keeps its port bindings, but only a running one can be the end of a live connection.
$hostToRunning = array_map(fn($names) => array_values(array_filter($names, fn($n) => $C[$n]['running'])), $hostToContainer);

// ---------- find dependencies ----------
$edges = [];   // "from|to" => edge
$addEdge = function (string $from, string $to, string $conf, string $via, string $evidence, ?string $note = null) use (&$edges) {
    if ($from === $to) return;
    $k = "$from|$to";
    $edges[$k] ??= ['from' => $from, 'to' => $to, 'confidence' => $conf, 'via' => $via, 'evidence' => []];
    $e = &$edges[$k];
    if (RANK[$conf] > RANK[$e['confidence']]) { $e['confidence'] = $conf; $e['via'] = $via; }
    foreach ($e['evidence'] as $ev) if ($ev['text'] === $evidence) return;
    $e['evidence'][] = ['confidence' => $conf, 'text' => $evidence, 'note' => $note];
    usort($e['evidence'], fn($a, $b) => RANK[$b['confidence']] <=> RANK[$a['confidence']]);
};

// Split a value into host candidates with an optional port.
function hostCandidates(string $value): array {
    $out = [];
    foreach (preg_split('/[\s,;\'"=()\[\]{}<>|`]+/', $value) as $tok) {
        if ($tok === '') continue;
        $host = null; $port = null; $url = false;
        if (str_contains($tok, '://')) {
            $p = @parse_url($tok);
            if (!$p || empty($p['host'])) continue;
            $host = $p['host']; $port = $p['port'] ?? null; $url = true;
        } else {
            $tok = preg_replace('#^[^@/]*@#', '', $tok);           // user@host
            if (preg_match('#^([A-Za-z0-9][A-Za-z0-9._-]*):(\d{1,5})(/.*)?$#', $tok, $m)) {
                $host = $m[1]; $port = (int) $m[2];   // not $url: "postgres:16" is just as likely an image tag
            } elseif (preg_match('#^([A-Za-z0-9][A-Za-z0-9._-]*)(/.*)?$#', $tok, $m)) {
                $host = $m[1];
            }
        }
        if ($host !== null) $out[] = ['host' => strtolower(rtrim($host, '.')), 'port' => $port, 'url' => $url];
    }
    return $out;
}

// Port for a host reference: from host:port, else a sibling *_PORT env var (DB_HOST + DB_PORT).
function portFor(string $from, string $key, array $h): ?int {
    global $C;
    if ($h['port'] !== null) return $h['port'];
    if ($key === '') return null;
    $prefix = preg_replace('/_?(HOST|HOSTNAME|SERVER|ADDR|ADDRESS|IP|URL)$/i', '', $key);
    if ($prefix === $key) return null;
    foreach ($C[$from]['env'] as $kv) {
        [$k2, $v2] = array_pad(explode('=', $kv, 2), 2, '');
        if (preg_match('/^' . preg_quote($prefix, '/') . '_?PORT$/i', $k2) && ctype_digit($v2)) return (int) $v2;
    }
    return null;
}

function mask(string $key, string $value, bool $show): string {
    return !$show && preg_match(SECRETISH, $key) ? '***' : maskLine($value, $show);
}
// Display only: matching always runs on the real values.
function maskLine(string $line, bool $show): string {
    if ($show) return $line;
    $key = '(?:' . SECRET_WORDS . ')[\w.-]*';   // a secret-looking name, e.g. DB_PASSWORD, ApiKey, AUTH_SALT
    $quoted = '([\'"])(?:(?!\2).)*\2';           // a quoted value, which may hold spaces, ; , & or @ (always group 2)
    return preg_replace([
        '#(://[^:/@\s]*:)\S+?@(?=[^@/\s\'"]+(?:[/?\#\s\'"]|$))#',                          // scheme://user:PW@host (PW may hold @ / ? #)
        '/(' . $key . '[\'"]?\s*(?:=>|=|:|,)\s*)' . $quoted . '/i',                       // password = 'PW', define('AUTH_SALT', 'PW')
        '/(' . $key . '[\'"]?\s*(?:=>|=|:)\s*)(?![>\'"]|\*\*\*)[^\s;,&<\'"]+/i',          // password=PW (not one already masked)
        '/(<[\w.:-]*' . $key . '>)[^<]+/i',                                                // <Password>PW</Password>, <DbPassword>
        '/((?:key|name)\s*=\s*[\'"][\w.:-]*' . $key . '[\'"]\s+value\s*=\s*)' . $quoted . '/i', // key="Password" value="PW"
        '/((?:^|\s)(?:-[A-Za-z]*u|-a|--user|--pass(?:word)?|--auth|--requirepass)(?:\s+|=))(?:' . $quoted . '|[^\s\'"]+)/', // curl -u U:PW, redis-cli -a PW
        '/((?:^|\s)-p)(?:' . $quoted . '|(?!\d+(?:\s|$))[^\s\'"]\S*)/',                   // mysql -pPW, -p'PW' (not ports: -p6379)
        '/\b((?:basic|bearer|token)\s+)[A-Za-z0-9+\/=._~-]{8,}/i',                         // Authorization: Bearer/Token TOKEN
    ], ['$1***@', '$1***', '$1***', '$1***', '$1***', '$1***', '$1***', '$1***'], $line);
}

// Match one string (an env value, a config line...) from container $from.
$matchText = function (string $from, string $key, string $value, string $via, string $evidence, bool $hostish)
    use (&$C, $ident, $serverAddrs, $hostToContainer, $addEdge) {
    $src = $C[$from];
    foreach (hostCandidates($value) as $h) {
        $isLoop = in_array($h['host'], LOOPBACK, true) || str_starts_with($h['host'], '127.');
        // "localhost" means the server for host-network containers.
        if (in_array($h['host'], $serverAddrs, true) || ($isLoop && $src['mode'] === 'host')) {
            $port = portFor($from, $key, $h);
            if ($port !== null) {
                foreach ($hostToContainer[$port] ?? [] as $to) {
                    $what = $isLoop ? "localhost on a host-network container" : "the server ({$h['host']})";
                    $addEdge($from, $to, 'high', $via, "$evidence  ($what + port $port published by $to)");
                }
            }
            continue;
        }
        // "localhost" inside a shared network namespace (e.g. apps behind gluetun) reaches the others in it.
        if ($isLoop) {
            $port = portFor($from, $key, $h);
            $group = nsGroup($from);
            if ($port === null || count($group) < 2) continue;
            // Publishing a port for an app behind e.g. gluetun also "exposes" it on gluetun,
            // so prefer the other members and fall back to the namespace owner.
            $owner = nsOwner($from);
            $hits = array_values(array_filter($group, fn($n) => $n !== $from && in_array($port, $C[$n]['exposed'], true)));
            $tenants = array_values(array_filter($hits, fn($n) => $n !== $owner));
            foreach ($tenants ?: $hits as $to) {
                $addEdge($from, $to, 'high', $via, "$evidence  (localhost:$port inside the network shared with $owner; $to exposes $port)");
            }
            continue;
        }
        $targets = array_values(array_filter($ident[$h['host']] ?? [], fn($t) => $t[0] !== $from));
        if (!$targets) continue;
        $names = array_values(array_unique(array_column($targets, 0)));
        if (count($names) > 1) {   // several containers answer to this name: prefer ones sharing a network
            $near = array_values(array_filter($names, fn($n) => sharesCustomNet($from, $n)));
            if ($near) $names = $near;
        }
        foreach ($names as $to) {
            $kinds = array_values(array_unique(array_column(array_filter($targets, fn($t) => $t[0] === $to), 1)));
            // name:port counts as a host only if the target listens on that port (else it may be an image tag).
            $listens = $h['port'] !== null && isset($C[$to]) && (in_array($h['port'], $C[$to]['exposed'], true)
                || in_array($h['port'], $C[$to]['published'], true) || isset($C[$to]['published'][$h['port']]));
            $conf = ($hostish || $h['url'] || $listens || preg_match('/^IP on /', $kinds[0])) ? 'high' : 'possible';
            $note = null;
            if (preg_match('/^\d+\.\d+\.\d+\.\d+$/', $h['host'])) {
                $note = "uses a container IP ({$h['host']}); it can change when the container is recreated unless it is fixed";
            } elseif (!sharesCustomNet($from, $to)) {
                $note = $conf === 'high'
                    ? "no shared custom network: '{$h['host']}' only resolves between containers on the same user-defined network"
                    : "probably not a real dependency: the word matches, but they share no custom network";
            }
            if (count($names) > 1) $note = trim(($note ? "$note; " : '') . "ambiguous: several containers answer to '{$h['host']}'");
            $addEdge($from, $to, $conf, $via, "$evidence  (matches $to's " . implode('/', $kinds) . ')', $note);
        }
    }
};

foreach ($C as $from => $c) {
    $from = (string) $from;
    if (nsOwner($from) !== $from) {
        $to = nsOwner($from);
        $addEdge($from, $to, 'explicit', 'network mode', "network mode container:$to (shares its network; stops working if $to is down)");
    } elseif (preg_match('/^container:(.+)$/', $c['mode'], $m)) {   // the container whose network it uses is gone
        $to = preg_match('/^[0-9a-f]{64}$/', $m[1]) ? substr($m[1], 0, 12) : $m[1];
        $addEdge($from, $to, 'explicit', 'network mode', "network mode container:$to (that container no longer exists, so this one has no network)");
    }
    foreach ($c['links'] as $l) {
        $to = ltrim(explode(':', $l)[0], '/');
        $addEdge($from, $to, 'explicit', 'link', "legacy --link $to");
    }
    foreach ($c['volumesFrom'] as $v) {
        $to = $byId[explode(':', $v)[0]] ?? explode(':', $v)[0];
        $addEdge($from, $to, 'explicit', 'volumes-from', "--volumes-from $to");
    }
    if ($c['project'] && !empty($c['labels']['com.docker.compose.depends_on'])) {
        foreach (explode(',', $c['labels']['com.docker.compose.depends_on']) as $dep) {
            $svc = explode(':', $dep)[0];
            foreach ($C as $to => $o) {
                if ($o['project'] === $c['project'] && $o['service'] === $svc) {
                    $addEdge($from, (string) $to, 'explicit', 'compose depends_on', "compose depends_on: $svc");
                }
            }
        }
    }
    foreach ($c['mounts'] as $m) {
        if (preg_match(DOCKER_SOCK, $m['Source'] ?? '')) {
            $addEdge($from, HOST_DOCKER, 'explicit', 'docker.sock', "mounts {$m['Source']} at {$m['Destination']}"
                . (($m['RW'] ?? true) ? '' : ' (read-only)'), 'full control of Docker; read-only does not limit what the API allows');
        }
    }
    foreach ($c['extraHosts'] as $eh) {
        [$h, $ip] = array_pad(preg_split('/[:=]/', $eh, 2), 2, '');
        $matchText($from, 'EXTRA_HOST', $ip, 'extra host', "--add-host $eh", true);
    }
    // Soft references: env vars, command line, healthcheck, labels.
    foreach ($c['env'] as $kv) {
        [$k, $v] = array_pad(explode('=', $kv, 2), 2, '');
        if ($v === '') continue;
        $matchText($from, $k, $v, 'env', "env $k=" . mask($k, $v, $showSecrets), (bool) preg_match(HOSTISH, $k));
    }
    $prev = '';
    foreach ($c['cmd'] as $arg) {
        $arg = (string) $arg;
        $shown = !$showSecrets && preg_match(SECRET_FLAG, $prev) ? '***' : maskLine($arg, $showSecrets);   // --requirepass PW
        $matchText($from, '', $arg, 'command', "command arg $shown", (bool) preg_match(HOSTISH, $arg));
        $prev = $arg;
    }
    if ($c['health'] && !in_array($c['health'][0], ['NONE'], true)) {
        $test = implode(' ', array_slice($c['health'], $c['health'][0] === 'CMD-SHELL' || $c['health'][0] === 'CMD' ? 1 : 0));
        $matchText($from, '', $test, 'healthcheck', 'healthcheck ' . maskLine($test, $showSecrets), true);
    }
    foreach ($c['labels'] as $k => $v) {
        if (preg_match(LABEL_SKIP, (string) $k) || !is_string($v) || $v === '') continue;
        $matchText($from, (string) $k, $v, 'label', "label $k=" . mask((string) $k, $v, $showSecrets), (bool) preg_match(HOSTISH, (string) $k));
    }
}

// ---------- shared folders, volumes and Unix sockets ----------
// /mnt/cache/appdata/x and /mnt/user/appdata/x are the same data on Unraid.
function normPath(string $p): string {
    $p = rtrim(preg_replace('#/+#', '/', $p), '/') ?: '/';
    if (preg_match('#^/mnt/user0/(.+)$#', $p, $m)) return "/mnt/user/{$m[1]}";
    if (preg_match('#^/mnt/(?!user/|user0/|disks/|remotes/|addons/|rootshare/)[^/]+/(.+)$#', $p, $m)) return "/mnt/user/{$m[1]}";
    return $p;
}
function within(string $path, string $dir): bool {
    return $path === $dir || str_starts_with($path, rtrim($dir, '/') . '/');
}
$mountsBy = [];   // normalized host path or "volume:NAME" => [[container, rw, destination]]
foreach ($C as $name => $c) {
    foreach ($c['mounts'] as $m) {
        $type = $m['Type'] ?? '';
        if ($type === 'volume' && !empty($m['Name'])) $key = "volume:{$m['Name']}";
        elseif ($type === 'bind' && !empty($m['Source']) && !preg_match(MOUNT_SKIP, $m['Source'])) $key = normPath($m['Source']);
        else continue;
        $mountsBy[$key][] = [(string) $name, (bool) ($m['RW'] ?? true), $m['Destination'] ?? ''];
    }
}
$shared = [];     // folders used by more than one container (directly or nested)
$keys = array_keys($mountsBy);
sort($keys);
foreach ($keys as $k) {
    $users = $mountsBy[$k];
    foreach ($keys as $k2) {   // a container mounting /mnt/user/data sees /mnt/user/data/downloads too
        if ($k2 !== $k && !str_starts_with($k, 'volume:') && within($k, $k2)) {
            foreach ($mountsBy[$k2] as $u) $users[] = [$u[0], $u[1], $u[2] . ' (parent folder)'];
        }
    }
    $names = array_values(array_unique(array_column($users, 0)));
    if (count($names) < 2) continue;
    $sockets = [];
    if (!str_starts_with($k, 'volume:') && is_dir($k) && !isset($opt['input'])) {
        foreach (@scandir($k) ?: [] as $f) if (@filetype("$k/$f") === 'socket') $sockets[] = $f;
    }
    $shared[] = ['path' => $k, 'users' => array_map(fn($u) => ['container' => $u[0], 'rw' => $u[1], 'at' => $u[2]], $users), 'sockets' => $sockets];
}

// ---------- live connections (read from /proc, no commands) ----------
$live = ['status' => 'skipped', 'reason' => '', 'samples' => 0, 'connections' => 0, 'unix_listeners' => 0];
function hexIp(string $hex): string {
    if (strlen($hex) === 8) return inet_ntop(strrev(hex2bin($hex)));
    $bin = '';
    foreach (str_split($hex, 8) as $w) $bin .= strrev(hex2bin($w));
    $ip = inet_ntop($bin);
    return preg_match('/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i', $ip, $m) ? $m[1] : $ip;
}
function readTcp(string $file): array {
    $rows = [];
    foreach (@file($file, FILE_IGNORE_NEW_LINES) ?: [] as $i => $line) {
        if ($i === 0) continue;
        $p = preg_split('/\s+/', trim($line));
        if (count($p) < 10) continue;
        [$lip, $lport] = explode(':', $p[1]);
        [$rip, $rport] = explode(':', $p[2]);
        $rows[] = ['lip' => hexIp($lip), 'lport' => hexdec($lport), 'rip' => hexIp($rip), 'rport' => hexdec($rport), 'st' => $p[3], 'inode' => $p[9]];
    }
    return $rows;
}
$liveObs = [];   // "from|to|detail" => count
$unixSeen = [];
$wantLive = !isset($opt['no-live']) && (!isset($opt['input']) || isset($opt['proc-root']));
if ($wantLive && !is_dir("$procRoot/1")) {
    $live['reason'] = "$procRoot is not readable";
} elseif ($wantLive && !is_readable("$procRoot/1/fd") && $procRoot === '/proc' && function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    $live['reason'] = 'needs root';
} elseif ($wantLive) {
    $live['status'] = 'done';
    // Checks run on a fixed schedule (start + s * interval), so slow checks don't stretch the scan,
    // and a --duration scan stops at its deadline even if checks take longer than the interval.
    $t0 = microtime(true);
    $deadline = isset($opt['duration']) ? $t0 + max(0.0, (float) $opt['duration']) : INF;
    for ($s = 0; $s < $samples; $s++) {
        if ($s > 0) {
            if (microtime(true) > $deadline) break;
            $wait = $t0 + $s * $interval - microtime(true);
            if ($wait > 0) usleep((int) ($wait * 1e6));
        }
        $live['samples']++;
        // 1. Which processes belong to which container (cgroup, plus the container's process tree).
        $idToName = [];
        foreach ($C as $n => $c) if ($c['id']) $idToName[$c['id']] = (string) $n;
        $pidOwner = []; $children = [];
        foreach (@scandir($procRoot) ?: [] as $pid) {
            if (!ctype_digit($pid)) continue;
            $stat = @file_get_contents("$procRoot/$pid/stat");
            if ($stat !== false && preg_match('/\)\s+\S+\s+(\d+)/', $stat, $m)) $children[(int) $m[1]][] = (int) $pid;
            $cg = @file_get_contents("$procRoot/$pid/cgroup");
            if ($cg !== false && preg_match_all('/[0-9a-f]{64}/', $cg, $mm)) {
                foreach ($mm[0] as $id) if (isset($idToName[$id])) { $pidOwner[(int) $pid] = $idToName[$id]; break; }
            }
        }
        // Children of each main process too. The main PID comes from docker inspect at the start, and a
        // container that restarts during a long scan leaves it free for an unrelated process. So when
        // cgroups name containers (as Docker's do), only trust a main PID whose cgroup names its container.
        $cgroupsKnown = (bool) $pidOwner;
        foreach ($C as $n => $c) {
            if (!$c['running'] || $c['pid'] <= 0) continue;
            if ($cgroupsKnown && ($pidOwner[$c['pid']] ?? null) !== (string) $n) continue;
            $stack = [$c['pid']];
            while ($stack) {
                $p = array_pop($stack);
                $pidOwner[$p] ??= (string) $n;
                foreach ($children[$p] ?? [] as $ch) $stack[] = $ch;
            }
        }
        // 2. Socket inodes owned by each container, and one process per network namespace.
        $inodeOwner = []; $nsRep = []; $nsOf = [];
        foreach ($pidOwner as $pid => $n) {
            foreach (@scandir("$procRoot/$pid/fd") ?: [] as $fd) {
                if (ctype_digit($fd) && preg_match('/^socket:\[(\d+)\]$/', (string) @readlink("$procRoot/$pid/fd/$fd"), $m)) $inodeOwner[$m[1]] = $n;
            }
            $ns = (string) @readlink("$procRoot/$pid/ns/net");
            if ($ns !== '') { $nsRep[$ns] ??= $pid; $nsOf[$n] ??= $ns; }
        }
        $hostNs = (string) @readlink("$procRoot/1/ns/net");
        if ($hostNs !== '') $nsRep[$hostNs] ??= 1;
        // 3. Read each namespace's TCP table once.
        $tables = []; $listen = [];  // ns => rows; ns => port => owner (or '' if not a container)
        foreach ($nsRep as $ns => $pid) {
            $tables[$ns] = array_merge(readTcp("$procRoot/$pid/net/tcp"), readTcp("$procRoot/$pid/net/tcp6"));
            foreach ($tables[$ns] as $r) if ($r['st'] === '0A') $listen[$ns][$r['lport']] = $inodeOwner[$r['inode']] ?? ($listen[$ns][$r['lport']] ?? '');
        }
        $ipNs = [];   // container IP => its namespace
        foreach ($ipOwner as $ip => $n) if (isset($nsOf[$n])) $ipNs[$ip] = $nsOf[$n];
        // 4. Outgoing established connections -> who is on the other end.
        foreach ($tables as $ns => $rows) {
            foreach ($rows as $r) {
                if ($r['st'] !== '01' || !isset($inodeOwner[$r['inode']])) continue;
                if (isset($listen[$ns][$r['lport']])) continue;            // incoming: the other side depends on us
                $from = $inodeOwner[$r['inode']];
                $to = null; $how = '';
                $loop = str_starts_with($r['rip'], '127.') || $r['rip'] === '::1';
                if ($loop) {
                    $to = $listen[$ns][$r['rport']] ?? null;
                    if ($to === '' && $ns === $hostNs) $to = $hostToRunning[$r['rport']][0] ?? null;
                    $how = 'localhost';
                } elseif (isset($ipNs[$r['rip']])) {
                    $to = ($listen[$ipNs[$r['rip']]][$r['rport']] ?? '') ?: $ipOwner[$r['rip']];
                    $how = 'container IP';
                } elseif (isset($ipOwner[$r['rip']])) {
                    $to = $ipOwner[$r['rip']];
                    $how = 'container IP';
                } elseif (in_array($r['rip'], $serverIPs, true)) {
                    $to = $hostToRunning[$r['rport']][0] ?? (($listen[$hostNs][$r['rport']] ?? '') ?: null);
                    $how = 'server IP + published port';
                }
                if (!$to || $to === $from) continue;
                $k = "$from|$to|{$r['rip']}:{$r['rport']}|$how";
                $liveObs[$k] = ($liveObs[$k] ?? 0) + 1;
            }
        }
        // 5. Unix sockets a container listens on, reachable by others through a shared folder.
        foreach ($nsRep as $ns => $pid) {
            foreach (@file("$procRoot/$pid/net/unix", FILE_IGNORE_NEW_LINES) ?: [] as $i => $line) {
                $p = preg_split('/\s+/', trim($line));
                if ($i === 0 || count($p) < 8 || !str_starts_with($p[7], '/') || !(hexdec($p[3]) & 0x10000)) continue;
                $owner = $inodeOwner[$p[6]] ?? null;
                if (!$owner) continue;
                foreach ($C[$owner]['mounts'] as $m) {           // container path -> host path
                    $dst = rtrim($m['Destination'] ?? '', '/');
                    if (($m['Type'] ?? '') !== 'bind' || $dst === '' || !within($p[7], $dst)) continue;
                    $hostPath = normPath(($m['Source'] ?? '') . substr($p[7], strlen($dst)));
                    $unixSeen[$hostPath] = $owner;
                }
            }
        }
    }
    $live['connections'] = count($liveObs);   // distinct ones, however many checks saw each
    foreach ($liveObs as $k => $n) {
        [$from, $to, $addr, $how] = explode('|', $k);
        $seen = $live['samples'] > 1 ? " (seen in $n of {$live['samples']} checks)" : '';
        $addEdge($from, $to, 'observed', 'live connection', "open connection to $addr via $how$seen");
    }
    $live['unix_listeners'] = count($unixSeen);
    foreach ($unixSeen as $hostPath => $owner) {
        foreach ($C as $client => $c) {
            $client = (string) $client;
            if ($client === $owner) continue;
            foreach ($c['mounts'] as $m) {
                if (($m['Type'] ?? '') === 'bind' && !empty($m['Source']) && !preg_match(MOUNT_SKIP, $m['Source'])
                    && within($hostPath, normPath($m['Source']))) {
                    $addEdge($client, $owner, 'high', 'unix socket', "can reach $owner's Unix socket $hostPath through its mount of {$m['Source']}");
                }
            }
        }
    }
} else {
    $live['reason'] = isset($opt['no-live']) ? 'turned off with --no-live' : 'not available with --input';
}

// ---------- optional: scan config files in appdata ----------
$deepStats = null;
if (isset($opt['deep'])) {
    $deepStats = ['files' => 0, 'skipped_large' => 0, 'capped' => [], 'unreadable' => []];
    $tokens = array_merge(array_map('strval', array_keys($ident)), $serverAddrs, LOOPBACK);
    usort($tokens, fn($a, $b) => strlen($b) <=> strlen($a));
    $quick = '/(?<![A-Za-z0-9_.-])(' . implode('|', array_map(fn($t) => preg_quote($t, '/'), $tokens)) . ')(?![A-Za-z0-9_-])/i';
    foreach ($C as $from => $c) {
        $from = (string) $from;
        $roots = [];
        foreach ($c['mounts'] as $m) {
            $srcPath = $m['Source'] ?? '';
            if (($m['Type'] ?? '') === 'bind' && preg_match('#/appdata/#i', $srcPath) && is_dir($srcPath)) $roots[] = $srcPath;
        }
        $count = 0;
        foreach (array_unique($roots) as $root) {
            try {
                $it = new RecursiveIteratorIterator(new RecursiveCallbackFilterIterator(
                    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
                    fn($f, $k, $iter) => $iter->hasChildren() ? (!$f->isLink() && !preg_match(DEEP_SKIP_DIRS, $f->getFilename())) : true
                ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD);
                $it->setMaxDepth(6);
                foreach ($it as $f) {
                    if (!$f->isFile() || $f->isLink() || !preg_match(DEEP_EXT, $f->getFilename())) continue;
                    $size = @filesize($f->getPathname());   // false if the file was deleted since it was listed
                    if ($size === false) continue;
                    if ($size > 512 * 1024) { $deepStats['skipped_large']++; continue; }
                    if (++$count > 3000) { $deepStats['capped'][] = $from; break 2; }
                    $text = @file_get_contents($f->getPathname());
                    if ($text === false || str_contains(substr($text, 0, 1024), "\0")) continue;
                    $deepStats['files']++;
                    if (!preg_match($quick, $text)) continue;
                    foreach (preg_split('/\R/', $text) as $i => $line) {
                        if (strlen($line) > 2000 || !preg_match($quick, $line)) continue;
                        $rel = substr($f->getPathname(), strlen(rtrim($root, '/')) + 1);
                        $shown = trim(maskLine(trim($line), $showSecrets));
                        if (strlen($shown) > 140) $shown = substr($shown, 0, 137) . '...';
                        $matchText($from, '', $line, 'config file', "$rel:" . ($i + 1) . "  $shown", (bool) preg_match(HOSTISH, $line));
                    }
                }
            } catch (UnexpectedValueException) {   // e.g. a stale network mount
                $deepStats['unreadable'][] = $root;
            }
        }
    }
}

// ---------- output ----------
$edges = array_values(array_filter($edges, fn($e) => RANK[$e['confidence']] >= RANK[$min]));
usort($edges, fn($a, $b) => [$a['to'], RANK[$b['confidence']], $a['from']] <=> [$b['to'], RANK[$a['confidence']], $b['from']]);

if (isset($opt['json'])) {
    $containers = [];
    foreach ($C as $n => $c) $containers[] = ['name' => (string) $n, 'running' => $c['running'], 'network_mode' => $c['mode']];
    echo json_encode(['tool_version' => VERSION, 'generated_at' => gmdate('c'), 'server_addresses' => $serverAddrs,
        'live_check' => $live, 'deep_scan' => $deepStats, 'containers' => $containers, 'edges' => $edges,
        'shared_folders' => $shared], JSON_FLAGS), "\n";
    exit(0);
}

$tag = ['explicit' => '[explicit]', 'observed' => '[observed]', 'high' => '[likely]', 'possible' => '[possible]'];
$line = function (array $e, string $other, string $arrow) use ($tag, $C) {
    $state = isset($C[$other]) && !$C[$other]['running'] ? ' (stopped)' : '';
    $pad = str_repeat(' ', 35);
    printf("  %s %-30s %-10s %s\n", $arrow, $other . $state, $tag[$e['confidence']], $e['evidence'][0]['text']);
    foreach (array_slice($e['evidence'], 0, 4) as $i => $ev) {
        if ($i > 0) printf("%s %-10s %s\n", $pad, $tag[$ev['confidence']], $ev['text']);
        if ($ev['note']) printf("%s %-10s   ! %s\n", $pad, '', $ev['note']);
    }
    if (count($e['evidence']) > 4) printf("%s %-10s (+%d more)\n", $pad, '', count($e['evidence']) - 4);
};
$printShared = function (array $list) {
    if (!$list) return;
    echo "Shared folders (shared data, not necessarily a startup dependency):\n";
    foreach ($list as $s) {
        echo "  {$s['path']}" . ($s['sockets'] ? '   [contains socket: ' . implode(', ', $s['sockets']) . ']' : '') . "\n";
        foreach ($s['users'] as $u) printf("      %-30s %s  at %s\n", $u['container'], $u['rw'] ? 'rw' : 'ro', $u['at']);
    }
    echo "\n";
};

if (isset($opt['target'])) {
    $want = strtolower($opt['target']);
    $t = null;
    foreach ($C as $n => $_) if (strtolower((string) $n) === $want) $t = (string) $n;
    if ($t === null) {
        $close = array_filter(array_keys($C), fn($n) => str_contains(strtolower((string) $n), $want));
        fail("no container named '{$opt['target']}'" . ($close ? '. Did you mean: ' . implode(', ', $close) : ''));
    }
    $users = array_filter($edges, fn($e) => $e['to'] === $t);
    $uses = array_filter($edges, fn($e) => $e['from'] === $t);
    echo "$t is used by (" . count($users) . "):\n";
    foreach ($users as $e) $line($e, $e['from'], '<-');
    if (!$users) echo "  nothing found\n";
    echo "\n$t uses (" . count($uses) . "):\n";
    foreach ($uses as $e) $line($e, $e['to'], '->');
    if (!$uses) echo "  nothing found\n";
    echo "\n";
    $printShared(array_values(array_filter($shared, fn($s) => in_array($t, array_column($s['users'], 'container'), true))));
} else {
    $groups = [];
    foreach ($edges as $e) $groups[$e['to']][] = $e;
    uksort($groups, fn($a, $b) => [count($groups[$b]), $a] <=> [count($groups[$a]), $b]);
    printf("%d containers, %d dependenc%s found%s.\n\n", count($C), count($edges), count($edges) === 1 ? "y" : "ies", $min === 'possible' ? '' : " (min: $min)");
    foreach ($groups as $to => $es) {
        $to = (string) $to;
        $state = isset($C[$to]) ? ($C[$to]['running'] ? '' : ' (stopped)') : (str_starts_with($to, '[host]') ? '' : ' (not installed!)');
        echo "$to$state  <- used by " . count($es) . ":\n";
        foreach ($es as $e) $line($e, $e['from'], '<-');
        echo "\n";
    }
    $printShared($shared);
    if (isset($opt['all'])) {
        $none = array_diff(array_keys($C), array_column($edges, 'from'), array_column($edges, 'to'));
        if ($none) echo "No dependencies found for: " . implode(', ', $none) . "\n\n";
    }
}
if ($live['status'] === 'done') {
    printf("Live check: %d open connection%s between containers in %d check%s, %d container Unix socket%s.%s\n",
        $live['connections'], $live['connections'] === 1 ? '' : 's', $live['samples'], $live['samples'] === 1 ? '' : 's',
        $live['unix_listeners'], $live['unix_listeners'] === 1 ? '' : 's',
        $live['samples'] === 1 ? ' Use --duration 60 to catch connections that come and go.' : '');
} else {
    echo "Live check skipped: {$live['reason']}.\n";
}
if ($deepStats) {
    printf("Config scan: %d files read%s%s%s.\n", $deepStats['files'],
        $deepStats['skipped_large'] ? ", {$deepStats['skipped_large']} large files skipped" : '',
        $deepStats['capped'] ? ', stopped early (3000 files) for ' . implode(', ', $deepStats['capped']) : '',
        $deepStats['unreadable'] ? ', could not open ' . implode(', ', $deepStats['unreadable']) : '');
} else {
    echo "Tip: add --deep to also scan config files in appdata (finds DB hosts set inside the app, e.g. Nextcloud).\n";
}

function fail(string $msg): never {
    fwrite(STDERR, "dependency-scanner: $msg\n");
    exit(1);
}
