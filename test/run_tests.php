<?php
// php test/run_tests.php: the scanner against the fixtures, plus the static read-only audit.
declare(strict_types=1);

$repo = dirname(__DIR__);
$plugin = "$repo/src/usr/local/emhttp/plugins/dependency.scanner";
$scanner = "$plugin/include/scanner.php";
$passed = $failed = 0;

function check(bool $ok, string $what, string $detail = ''): void {
    global $passed, $failed;
    $ok ? $passed++ : $failed++;
    echo $ok ? "  ok    $what\n" : "  FAIL  $what\n" . ($detail === '' ? '' : preg_replace('/^/m', '        ', rtrim($detail)) . "\n");
}
/** [stdout, stderr, exit code] */
function php(string $script, array $args, ?array $env = null): array {
    $proc = proc_open(array_merge([PHP_BINARY, '-d', 'display_errors=stderr', $script], $args),
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$out, $err, proc_close($proc)];
}
/** Runs the scanner, checks that it succeeded, and returns its decoded JSON (and the raw output). */
function scan(array $args): array {
    global $scanner;
    [$out, $err, $code] = php($scanner, $args);
    $d = json_decode($out, true);
    check(is_array($d) && $code === 0, 'scanner exits 0 with JSON', $err);
    return [is_array($d) ? $d : ['edges' => [], 'containers' => [], 'shared_folders' => [], 'live_check' => [], 'deep_scan' => null], $out];
}
/** Runs the scanner expecting it to refuse: [exit code, stderr]. */
function refuse(array $args, ?array $env = null): array {
    global $scanner;
    [, $err, $code] = php($scanner, $args, $env);
    return [$code, $err];
}
function sameEdges(array $d, array $want, string $what): void {
    $got = [];
    foreach ($d['edges'] as $e) $got[$e['from']][$e['to']] = $e['confidence'];
    $diff = [];
    foreach (array_unique(array_merge(array_keys($want), array_keys($got))) as $from) {
        foreach (($want[$from] ?? []) + ($got[$from] ?? []) as $to => $_) {
            $w = $want[$from][$to] ?? '-';
            $g = $got[$from][$to] ?? '-';
            if ($w !== $g) $diff[] = sprintf('%-60s want %-9s got %s', "$from -> $to", $w, $g);
        }
    }
    check(!$diff, $what, implode("\n", $diff));
}
/** The number of dependencies in an expectation list, optionally only those at one of $levels. */
function countEdges(array $want, ?array $levels = null): int {
    $n = 0;
    foreach ($want as $targets) foreach ($targets as $level) if ($levels === null || in_array($level, $levels, true)) $n++;
    return $n;
}
/** Does an evidence line (or with $inNote, its note) of from -> to contain $needle? */
function evidenceHas(array $d, string $from, string $to, string $needle, bool $inNote = false, ?string $level = null): bool {
    foreach ($d['edges'] as $e) {
        if ($e['from'] !== $from || $e['to'] !== $to) continue;
        foreach ($e['evidence'] as $ev) {
            if (($level === null || $ev['confidence'] === $level) && str_contains((string) ($inNote ? $ev['note'] : $ev['text']), $needle)) return true;
        }
    }
    return false;
}
function rmTree(string $dir): void {
    if (!is_dir($dir) || is_link($dir)) { @unlink($dir); return; }
    @chmod($dir, 0700);
    foreach (scandir($dir) as $f) if ($f !== '.' && $f !== '..') rmTree("$dir/$f");
    rmdir($dir);
}

$tmp = sys_get_temp_dir() . '/dependency-scanner-test-' . getmypid();
rmTree($tmp);
mkdir("$tmp/static", 0777, true);
mkdir("$tmp/live", 0777, true);
$root = function_exists('posix_geteuid') && posix_geteuid() === 0;   // root can open the "locked" folder anyway
$config = json_decode((string) file_get_contents("$plugin/include/config.json"), true);

echo "\nStatic fixture\n";
[, $err, $code] = php("$repo/test/make_fixture.php", ["$tmp/static"]);
check($code === 0, 'fixture builds', $err);
$expected = json_decode((string) file_get_contents("$tmp/static/expected.json"), true);
$orphan = substr(hash('sha256', 'gone-vpn'), 0, 12);
$want = [
    'immich_server' => ['immich_postgres' => 'likely', 'immich_redis' => 'likely', 'immich_machine_learning' => 'likely', 'postgres' => 'possible'],
    'grafana' => ['postgres' => 'likely'],
    'nextcloud' => ['mariadb' => 'likely', 'redis' => 'likely'],
    'homepage' => ['redis' => 'possible', '[host] Docker engine (docker.sock)' => 'explicit', 'grafana' => 'likely', '2048' => 'likely'],
    'prowlarr' => ['qbittorrent' => 'likely', 'gluetun' => 'explicit'],
    'qbittorrent' => ['gluetun' => 'explicit'],
    'tautulli' => ['plex' => 'likely'],
    'homeassistant' => ['mosquitto' => 'likely'],
    'zigbee2mqtt' => ['mosquitto' => 'likely'],
    'paperless-webserver-1' => ['paperless-broker-1' => 'explicit', 'paperless-db-1' => 'explicit'],
    'adguardhome-sync' => ['pihole' => 'likely'],
    'orphan-app' => [$orphan => 'explicit'],
];
[$d, $json] = scan(['--input', "$tmp/static/inspect.json", '--server-ip', '192.168.1.10', '--server-name', 'tower', '--deep']);
sameEdges($d, $want, 'exactly the expected ' . countEdges($want) . ' dependencies, at the expected levels ('
    . countEdges($want, ['possible']) . ' possible)');
check(count($d['containers']) === $expected['containers'], "all {$expected['containers']} containers listed", (string) count($d['containers']));
check(($d['deep_scan']['files'] ?? null) === $expected['config_files_read'],
    "deep scan reads the {$expected['config_files_read']} config files outside skipped folders", json_encode($d['deep_scan']));
check(($d['live_check']['status'] ?? null) === 'skipped' && str_contains($d['live_check']['reason'] ?? '', '--input'), 'live check skipped with --input');
check(($d['tool_version'] ?? null) === $config['version'], 'tool_version comes from config.json');
$levels = $d['confidence_levels'] ?? [];
check($levels === ['explicit' => 3, 'observed' => 3, 'likely' => 2, 'possible' => 1], 'confidence levels and their order are in the JSON');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'env DB_HOSTNAME=immich_postgres'), 'immich_server -> immich_postgres via DB_HOSTNAME');
check(evidenceHas($d, 'homepage', 'redis', 'REDIS_IMAGE=redis:7', false, 'possible'), 'an image tag like redis:7 stays possible');
check(evidenceHas($d, 'zigbee2mqtt', 'mosquitto', 'MQTT_BACKUP=mosquitto:1883', false, 'likely'), 'name:port on a port the target publishes is likely');
check(evidenceHas($d, 'orphan-app', $orphan, 'no longer exists'), 'network mode of a deleted container still shows as a dependency');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'postgresql://immich:***@immich_postgres:5432/immich'), 'DB_URL password masked as ***');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'Port=5432;Password=***'), 'password inside a connection string is masked');
check(evidenceHas($d, 'grafana', 'postgres', 'the server (192.168.1.10) + port 5432', false, 'likely'), 'grafana -> postgres via server IP + GF_DATABASE_PORT');
check(evidenceHas($d, 'grafana', 'postgres', '?user=g&password=***'), 'password in a URL query string is masked');
check(evidenceHas($d, 'grafana', 'postgres', 'probably not a real dependency', true), 'GF_DATABASE_TYPE=postgres flagged as probably not real');
check(evidenceHas($d, 'nextcloud', 'mariadb', 'config.php:4'), 'nextcloud -> mariadb from config.php dbhost');
check(evidenceHas($d, 'nextcloud', 'redis', 'no shared custom network', true), 'nextcloud -> redis has the no-shared-network note');
check(evidenceHas($d, 'nextcloud', 'redis', 'redis-cli -h redis -a *** ping && mysql -h 192.168.1.10 -p*** -e'), 'redis-cli -a and mysql -p passwords in a command are masked');
check(evidenceHas($d, 'prowlarr', 'qbittorrent', 'inside the network shared with gluetun'), 'prowlarr -> qbittorrent via localhost in gluetun\'s network');
check(evidenceHas($d, 'tautulli', 'plex', 'port 32400 published by plex'), 'tautulli -> plex via tower:32400 (host network)');
check(evidenceHas($d, 'homeassistant', 'mosquitto', 'localhost on a host-network container + port 1883'), 'homeassistant -> mosquitto via localhost + MQTT_PORT');
check(evidenceHas($d, 'immich_server', 'immich_redis', 'redis://default:***@immich_redis:6379'), 'a URL password containing @ is masked whole');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'postgres://app:***@immich_postgres:5432/app'), 'a URL password containing / is masked whole');
check(evidenceHas($d, 'immich_server', 'immich_redis', 'CACHE_DSN=default:***@immich_redis:6379'), 'a password in user:PW@host without a scheme is masked');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'MIGRATE_DSN=app:***@tcp(immich_postgres:5432)/immich'), 'a password in user:PW@tcp(host:port) is masked');
// A user:PW@host pattern must not consume the "password=" that masks it: that would show the part after the last '@'.
check(evidenceHas($d, 'immich_server', 'immich_redis', 'ConnectionStrings__Redis=immich_redis:6379,password=***,ssl=False'),
    'a password containing @ after host:port is masked whole');
// Common formats masked today: each has a case, so a change to maskLine can't unmask one unnoticed.
foreach ([
    ['immich_server', 'immich_redis', 'env CACHE_URL=redis://:***@immich_redis:6379/0'],
    ['immich_server', 'immich_redis', 'env HTTP_PROXY=http://vpnuser:***@immich_redis:8888'],
    ['immich_server', 'immich_redis', 'env GIT_REMOTE=https://***@immich_redis:3000/u/repo.git'],
    ['immich_server', 'immich_redis', 'env GIT_MIRROR=https://***@immich_redis:3000/u/repo.git'],
    ['immich_server', 'immich_redis', 'env SSH_REMOTE=ssh://git@immich_redis:2222/u/repo.git'],
    ['immich_server', 'immich_redis', 'env SUBS_API=http://immich_redis:6767/api?key=***&x=1'],
    ['immich_server', 'immich_redis', 'env SUBS_FEED=http://immich_redis:6767/feed?x=1&auth=***'],
    ['immich_server', 'immich_postgres', 'env MONGO_URL=mongodb://root:***@immich_postgres:27017,immich_redis:27017/app?authSource=admin'],
    ['immich_server', 'immich_redis', 'env MONGO_URL=mongodb://root:***@immich_postgres:27017,immich_redis:27017/app?authSource=admin'],
    ['immich_server', 'immich_postgres', 'env SQL_CONNECTION=Server=immich_postgres,1433;User Id=sa;Pwd=***;'],
    ['immich_server', 'immich_postgres', 'env PG_DSN=host=immich_postgres port=5432 user=immich password=*** dbname=immich'],
    ['immich_server', 'immich_postgres', 'env DB_CONFIG={"host":"immich_postgres","user":"immich","password":***}'],
    ['immich_server', 'immich_postgres', 'command arg app --db-password=*** --db-host immich_postgres'],
    ['immich_server', 'immich_redis', 'command arg redis-cli -h immich_redis --pass *** ping'],
    ['immich_server', 'immich_postgres', 'command arg mongosh --host immich_postgres -u *** -p ***'],
    ['immich_server', 'immich_redis', 'command arg mosquitto_sub -h immich_redis -p 1883 -u *** -P *** -t up'],
    ['immich_server', 'immich_redis', 'command arg app --redis-password *** --redis-host immich_redis'],
    ['immich_server', 'immich_machine_learning', 'command arg curl -u*** http://immich_machine_learning:3003'],
    ['immich_server', 'immich_redis', 'command arg redis-cli -h immich_redis --passwd *** ping'],
    ['immich_server', 'immich_redis', 'command arg app --token *** --redis-host immich_redis'],
    ['immich_server', 'immich_postgres', 'command arg mkdir -p /data/up && psql --no-password -h immich_postgres'],
    ['immich_server', 'immich_postgres', 'command arg until pg_isready -h immich_postgres -p 5432; do sleep 1; done'],
    ['immich_server', 'immich_postgres', 'command arg sh -c "pg_isready -h immich_postgres -p 5432"'],
    ['immich_server', 'immich_postgres', 'command arg MYSQL_PWD=*** mysqladmin ping -h immich_postgres'],
    ['immich_server', 'immich_machine_learning', 'command arg wget -q --http-user=u --http-password=*** http://immich_machine_learning:3003'],
    ['immich_server', 'immich_machine_learning', "command arg curl -fs -H 'Cookie: ***' http://immich_machine_learning:3003"],
    ['immich_server', 'immich_machine_learning', 'command arg curl -fs -H Cookie: *** http://immich_machine_learning:3003/up'],
    ['immich_server', 'immich_machine_learning', "command arg curl -fs -H 'Cookie: ***' http://immich_machine_learning:3003/q"],
    ['immich_server', 'immich_machine_learning', 'command arg curl -fs -H "Cookie: ***" http://immich_machine_learning:3003/e'],
    ['immich_server', 'immich_machine_learning', "command arg curl -fs -H 'Cookie: ***' http://immich_machine_learning:3003/f"],
    ['immich_server', 'immich_machine_learning', 'command arg curl -fs -H "Authorization: Basic ***" http://immich_machine_learning:3003'],
    ['immich_server', 'immich_postgres', 'command arg mysql -h immich_postgres -P 3306 -uimmich -p*** -e "select 1"'],
    ['immich_server', 'immich_postgres', 'healthcheck PGPASSWORD=*** pg_isready -h immich_postgres -U immich'],
    ['nextcloud', 'redis', "connections.yml:1  redis: { host: 'redis', password: *** }"],
    ['nextcloud', 'redis', 'connections.yml:2  url: redis://u:***@redis:6379/0'],
    ['nextcloud', 'redis', 'connections.json:1  {"host": "redis", "password": ***}'],
    ['nextcloud', 'redis', 'web.config:1  <add name="Default" connectionString="Server=redis;Password=***;" />'],
    ['nextcloud', 'redis', 'web.config:2  <Server host="redis" password=***/>'],
] as [$from, $to, $text]) check(evidenceHas($d, $from, $to, $text), "masked: $text");
check(evidenceHas($d, 'immich_server', 'immich_redis', 'command arg ***'), 'the argument after --redis-password is masked');
check(evidenceHas($d, 'nextcloud', 'redis', "mysqladmin ping -h 192.168.1.10 -p*** && mysql -h 192.168.1.10 -p*** -e 'select 1' && redis-cli -h redis -p6379 ping"),
    '-p passwords starting with a digit or quoted are masked, -p6379 (a port) is not');
check(evidenceHas($d, 'nextcloud', 'redis', "'port' => 6379, 'password' => ***)"), 'a quoted password with a space and ; is masked whole');
check(evidenceHas($d, 'nextcloud', 'redis', "define( 'AUTH_SALT', *** ); define('NONCE_KEY', ***);"), 'WordPress define() keys and salts are masked');
check(evidenceHas($d, 'nextcloud', 'redis', '<Password>***</Password>') && evidenceHas($d, 'nextcloud', 'redis', 'key="RedisPassword" value=***'),
    'XML element and key/value attribute passwords are masked');
check(evidenceHas($d, 'homepage', 'grafana', "healthcheck curl -fsu *** -H 'Authorization: Bearer ***'"), 'homepage -> grafana from the healthcheck, curl -u and Bearer token masked');
check(evidenceHas($d, 'homepage', 'grafana', "-H 'X-Api-Key: ***' http://grafana:3000"), 'an X-Api-Key header is masked (hyphenated api-key)');
check(evidenceHas($d, 'paperless-webserver-1', 'paperless-db-1', 'Authorization: Token *** http://db:5432'), 'an Authorization: Token header is masked');
check(evidenceHas($d, 'adguardhome-sync', 'pihole', 'container IP', true), 'adguardhome-sync -> pihole has the container-IP note');
$paths = array_column($d['shared_folders'], 'path');
sort($paths);
check($paths === ['/mnt/user/data/downloads', '/mnt/user/data/media', 'volume:z2m_data'], 'shared folders (with /mnt/cache normalization; /etc/localtime not listed)', implode("\n", $paths));
check($root || (count($d['deep_scan']['unreadable'] ?? []) === 1 && str_ends_with($d['deep_scan']['unreadable'][0], '/locked')),
    'an appdata folder that cannot be opened is skipped and reported', json_encode($d['deep_scan']));
check(in_array('2048', array_column($d['containers'], 'name'), true), 'an all-digit container name stays a string in JSON');
check(array_column(array_filter($d['containers'], fn($c) => !$c['running']), 'name') === ['sonarr'], 'JSON marks sonarr as stopped');
$leaks = array_filter(['hunter2', 'sup3rs3cret', 'Sup3rSecretDbPw', 'grafpw', 'connpw1', 'qspw5', 'cmdpw3', 'mypw4', 'hcpw2', 'tok3n12345678',
    'mgpw32', 'mqpw33', 'rpw34', 'cupw35', 'rpw36', 'tk37', 'pw38',
    'w0rd9', 'pw10', '9dbpw8', 'ret11', 'is;pw6', 'sa1t', 'n0nce12', 'xmlpw12', 'attr pw13', 'Ab/cd+Ef', 'apik3y12345', 'pap3rt0ken99', 'tail16',
    'gittk40', 'gittk41', 'qkpw42', 'qapw43',
    'rpw1', 'pxpw2', 'mgpw3', 'mspw5', 'lp pw6', 'jspw12', 'dbpw18', 'rpw19', 'mypw23', 'wgpw24', 'dXNlcjpwYXNzd29yZA', 'mypw15', 'pgpw22',
    'ckpw50', 'ckpw51', 'ckpw52', 'ckpw53', 'ckpw54', 'ckpw55', 'ckpw56', 'ckpw57',
    'cfpw26', 'cfpw27', 'cfpw28', 'cfpw30', 'cfpw31', 'dsnpw14', 'pw@15'],
    fn($s) => str_contains($json, $s));
check(!$leaks, 'no secrets in the output', implode(', ', $leaks));

echo "\nScanner options\n";
[$code, $err] = refuse(['--json']);
check($code === 1 && str_contains($err, 'unknown option --json'), 'unknown options are refused', $err);
[$code, $err] = refuse(['--duration', (string) ($config['max_duration'] + 1)]);
check($code === 1 && str_contains($err, "from 0 to {$config['max_duration']}"), 'a duration over max_duration is refused', $err);
[$code, $err] = refuse(['--duration', 'soon']);
check($code === 1 && str_contains($err, '--duration must be'), 'a duration that is not a number is refused', $err);
[$code, $err] = refuse(['--deep=1']);
check($code === 1 && str_contains($err, 'takes no value'), 'a value for --deep is refused', $err);
[$code, $err] = refuse(['--input']);
check($code === 1 && str_contains($err, 'needs a value'), 'a missing value is refused', $err);
[$code, $err] = refuse([], ['PATH' => "$tmp/no-such-dir"]);
check($code === 1 && str_contains($err, 'no containers found'), 'without docker: "no containers found" and exit 1', $err);

echo "\nLive fixture\n";
[, $err, $code] = php("$repo/test/make_live_fixture.php", ["$tmp/live"]);
check($code === 0, 'live fixture builds', $err);
$liveInput = ['--input', "$tmp/live/inspect.json", '--proc-root', "$tmp/live/proc", '--server-ip', '192.168.1.10'];
$liveContainers = count(json_decode((string) file_get_contents("$tmp/live/inspect.json"), true));
$wantLive = [
    'app' => ['db' => 'observed'],
    'db' => ['cache' => 'observed'],
    'cache' => ['db' => 'observed'],
    'prowlarr' => ['qbittorrent' => 'observed', 'gluetun' => 'explicit'],
    'homeassistant' => ['mosquitto' => 'observed'],
    'zigbee2mqtt' => ['mosquitto' => 'observed'],
    'qbittorrent' => ['gluetun' => 'explicit'],
];
$connections = countEdges($wantLive, ['observed']);   // each observed dependency in the fixture is one connection
[$d] = scan(array_merge($liveInput, ['--duration', '0.5', '--interval', '0.5']));
sameEdges($d, $wantLive, 'exactly the expected ' . countEdges($wantLive) . ' dependencies (none from the incoming side, none to the stopped '
    . 'mosquitto-old, none from the stale PID of restarted)');
check(count($d['containers']) === $liveContainers, "all $liveContainers containers listed");
$lc = $d['live_check'];
check(($lc['status'] ?? null) === 'done' && ($lc['samples'] ?? null) === 2 && ($lc['connections'] ?? null) === $connections && ($lc['unix_listeners'] ?? null) === 1,
    "$connections distinct connections in 2 checks (not twice as many sightings), 1 Unix socket", json_encode($lc));
check(evidenceHas($d, 'app', 'db', 'via container IP', false, 'observed'), 'app -> db observed via container IP');
check(evidenceHas($d, 'app', 'db', '172.20.0.2:5432 via container IP (seen in 2 of 2 checks)'),
    'two pooled sockets to one address count once per check (not "4 of 2")');
check(evidenceHas($d, 'app', 'db', 'Unix socket /mnt/user/appdata/pgsock/.s.PGSQL.5432', false, 'likely'), 'app -> db likely via the Unix socket in a shared folder');
check(evidenceHas($d, 'db', 'cache', 'seen in 2 of 2 checks'), 'db -> cache found through the worker\'s cgroup');
check(evidenceHas($d, 'cache', 'db', 'via container IP'), 'cache -> db found through a child process whose name contains ") "');
check(evidenceHas($d, 'prowlarr', 'qbittorrent', 'via localhost'), 'prowlarr -> qbittorrent via localhost (not gluetun)');
check(evidenceHas($d, 'homeassistant', 'mosquitto', 'via localhost'), 'homeassistant -> mosquitto via localhost and docker-proxy');
check(evidenceHas($d, 'zigbee2mqtt', 'mosquitto', '192.168.1.10:1883 via server IP'), 'zigbee2mqtt -> mosquitto via server IP (tcp6 v4-mapped)');
[$d] = scan(array_merge($liveInput, ['--duration', '1', '--interval', '0.5']));
check(($d['live_check']['samples'] ?? null) === 3, '--duration 1 --interval 0.5 makes 3 checks');
[$d] = scan(array_merge($liveInput, ['--duration', '0']));
check(($d['live_check']['samples'] ?? null) === 1, '--duration 0 makes one check');

echo "\nRead-only audit\n";
/** Function calls in a PHP file, by name, plus include/eval/backtick constructs. */
function calls(string $file): array {
    $toks = array_values(array_filter(token_get_all(file_get_contents($file)),
        fn($t) => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
    $found = [];
    foreach ($toks as $i => $t) {
        $name = null;
        if ($t === '`') $name = '`backtick`';
        elseif (is_array($t) && in_array($t[0], [T_EVAL, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) $name = strtolower($t[1]);
        elseif (is_array($t) && in_array($t[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true) && ($toks[$i + 1] ?? null) === '('
            && !(is_array($toks[$i - 1] ?? null) && in_array($toks[$i - 1][0], [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW], true))) {
            $name = strtolower(ltrim($t[1], '\\'));
            if ($name === 'fwrite' && ($toks[$i + 2][1] ?? '') !== 'STDERR') $name = 'fwrite(not STDERR)';
        }
        if ($name !== null) $found[$name] = ($found[$name] ?? 0) + 1;
    }
    return $found;
}
$dangerous = array_flip(['file_put_contents', 'fopen', 'unlink', 'rename', 'mkdir', 'rmdir', 'chmod', 'chown', 'chgrp', 'lchown', 'touch',
    'copy', 'symlink', 'link', 'tempnam', 'tmpfile', 'exec', 'system', 'passthru', 'proc_open', 'popen', 'pcntl_exec', 'shell_exec',
    'curl_init', 'curl_exec', 'curl_multi_exec', 'fsockopen', 'pfsockopen', 'stream_socket_client', 'stream_socket_server',
    'socket_create', 'socket_connect', 'mail', 'unserialize', 'putenv', 'error_log', 'move_uploaded_file', 'ftp_connect',
    'posix_kill', 'proc_nice', 'dl', 'ini_set', 'set_include_path', 'fwrite(not STDERR)',
    'eval', 'include', 'include_once', 'require', 'require_once', '`backtick`']);
foreach ([[$scanner, 'scanner', 'shell_exec', 3], ["$plugin/include/scan.php", 'web endpoint', 'proc_open', 1], ["$plugin/DependencyScanner.page", 'page', null, 0]] as [$file, $what, $allowed, $times]) {
    $c = calls($file);
    if ($allowed) check(($c[$allowed] ?? 0) === $times, "$what calls $allowed exactly $times time(s)", 'found ' . ($c[$allowed] ?? 0));
    unset($c[$allowed]);
    $bad = array_intersect_key($c, $dangerous);
    check(!$bad, "$what has no other write, exec, network or include calls", json_encode($bad));
}
preg_match_all("/shell_exec\\(\\s*'([^']*)'/", file_get_contents($scanner), $commands);   // the literal command text
check(count($commands[1]) === 3 && !array_filter($commands[1], fn($cmd) => preg_match('/[|;&`]|\$\(/', str_replace('2>/dev/null', '', $cmd))),
    'each scanner command runs one program (no pipes, ;, & or subshells), so it runs exactly three', implode("\n", $commands[1]));
$programs = $commands[1];
sort($programs);
check($programs === ['docker inspect ', 'docker ps -aq --no-trunc 2>/dev/null', 'ip -4 -o addr show 2>/dev/null'],
    'the three commands are docker ps, docker inspect and ip addr show', implode("\n", $programs));
check(str_contains(file_get_contents($scanner), "PHP_SAPI !== 'cli'"), 'the scanner does nothing when requested by URL');
$scan = file_get_contents("$plugin/include/scan.php");
check(str_contains($scan, "!== 'POST'"), 'web endpoint refuses anything but POST (so the CSRF check applies)');
check(str_contains($scan, 'ignore_user_abort(true)') && str_contains($scan, 'connection_aborted()') && str_contains($scan, 'proc_terminate($proc)'),
    'web endpoint stops the scanner when the browser goes away (Stop button)');
check(str_contains($scan, "'max_duration'") && !str_contains($scan, '--interval'), 'web endpoint takes the duration limit and interval from config.json');
check(str_contains($scan, "'allow_url_fopen=0'"), 'web endpoint starts the scanner with URL file access turned off');
$page = file_get_contents("$plugin/DependencyScanner.page");
check(str_starts_with($page, 'Menu="Utilities"') && str_contains($page, "\n---\n"), 'DependencyScanner.page is a Settings > User Utilities page');
preg_match('#<select id="ds-min">(.*?)</select>#s', $page, $minSelect);
preg_match_all('/<option value="([^"]*)"/', $minSelect[1] ?? '', $minLevels);
check($minLevels[1] && !array_diff($minLevels[1], array_keys($levels)),
    'the page\'s "Show" filter uses confidence level names', implode(', ', $minLevels[1]));

rmTree($tmp);
echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
