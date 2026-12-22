<?php
// php test/run_tests.php: the checks from AGENTS.md §7 against the fixtures, plus the static read-only audit.
declare(strict_types=1);

$repo = dirname(__DIR__);
$plugin = "$repo/src/usr/local/emhttp/plugins/dependency.scanner";
$cli = "$plugin/dependency-scanner.php";
$passed = $failed = 0;

function check(bool $ok, string $what, string $detail = ''): void {
    global $passed, $failed;
    $ok ? $passed++ : $failed++;
    echo $ok ? "  ok    $what\n" : "  FAIL  $what\n" . ($detail === '' ? '' : preg_replace('/^/m', '        ', rtrim($detail)) . "\n");
}
/** [stdout, stderr, exit code] */
function php(string $script, array $args, ?array $env = null): array {
    $p = proc_open(array_merge([PHP_BINARY, '-d', 'display_errors=stderr', $script], $args),
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return [$out, $err, proc_close($p)];
}
function cli(array $args, ?array $env = null): array { global $cli; return php($cli, $args, $env); }
function json(array $args): array {
    [$out, $err, $code] = cli(array_merge($args, ['--json']));
    $d = json_decode($out, true);
    check(is_array($d) && $code === 0, '--json output parses', $err);
    return is_array($d) ? $d : ['edges' => [], 'containers' => [], 'shared_folders' => []];
}
function sameEdges(array $d, array $want, string $what): void {
    $got = [];
    foreach ($d['edges'] as $e) $got["{$e['from']}|{$e['to']}"] = $e['confidence'];
    $diff = [];
    foreach ($want + $got as $k => $_) {
        if (($want[$k] ?? null) !== ($got[$k] ?? null)) $diff[] = sprintf('%-60s want %-9s got %s', $k, $want[$k] ?? '-', $got[$k] ?? '-');
    }
    check(!$diff, $what, implode("\n", $diff));
}
/** Does an evidence line (or with $inNote, its note) of from -> to contain $needle? */
function evidenceHas(array $d, string $from, string $to, string $needle, bool $inNote = false, ?string $conf = null): bool {
    foreach ($d['edges'] as $e) {
        if ($e['from'] !== $from || $e['to'] !== $to) continue;
        foreach ($e['evidence'] as $ev) {
            if (($conf === null || $ev['confidence'] === $conf) && str_contains((string) ($inNote ? $ev['note'] : $ev['text']), $needle)) return true;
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

echo "\nStatic fixture (AGENTS.md §7.1)\n";
[, $err, $code] = php("$repo/test/make_fixture.php", ["$tmp/static"]);
check($code === 0, 'fixture builds', $err);
$S = ['--input', "$tmp/static/inspect.json", '--server-ip', '192.168.1.10', '--server-name', 'tower', '--deep'];

[$text, $err, $code] = cli(array_merge($S, ['--all']));
check($code === 0, 'text run exits 0', $err);
check(str_contains($text, '27 containers, 21 dependencies found.'), '27 containers, 21 dependencies', $text);
check(str_contains($text, 'Config scan: 4 files read'), 'deep scan reads 4 files (log/ and Backups/ skipped)');
check(str_contains($text, 'Live check skipped: not available with --input.'), 'live check skipped with --input');

$d = json($S);
sameEdges($d, [
    'immich_server|immich_postgres' => 'high',
    'immich_server|immich_redis' => 'high',
    'immich_server|immich_machine_learning' => 'high',
    'immich_server|postgres' => 'possible',
    'grafana|postgres' => 'high',
    'nextcloud|mariadb' => 'high',
    'nextcloud|redis' => 'high',
    'homepage|redis' => 'possible',
    'homepage|[host] Docker engine (docker.sock)' => 'explicit',
    'homepage|grafana' => 'high',
    'homepage|2048' => 'high',
    'prowlarr|qbittorrent' => 'high',
    'prowlarr|gluetun' => 'explicit',
    'qbittorrent|gluetun' => 'explicit',
    'tautulli|plex' => 'high',
    'homeassistant|mosquitto' => 'high',
    'zigbee2mqtt|mosquitto' => 'high',
    'paperless-webserver-1|paperless-broker-1' => 'explicit',
    'paperless-webserver-1|paperless-db-1' => 'explicit',
    'adguardhome-sync|pihole' => 'high',
    'orphan-app|' . substr(hash('sha256', 'gone-vpn'), 0, 12) => 'explicit',
], 'exactly the expected 21 dependencies, at the expected levels');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'env DB_HOSTNAME=immich_postgres'), 'immich_server -> immich_postgres via DB_HOSTNAME');
check(evidenceHas($d, 'homepage', 'redis', 'REDIS_IMAGE=redis:7', false, 'possible'), 'an image tag like redis:7 stays possible');
check(evidenceHas($d, 'zigbee2mqtt', 'mosquitto', 'MQTT_BACKUP=mosquitto:1883', false, 'high'), 'name:port on a port the target publishes is likely');
check(evidenceHas($d, 'orphan-app', substr(hash('sha256', 'gone-vpn'), 0, 12), 'no longer exists'), 'network mode of a deleted container still shows as a dependency');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'postgresql://immich:***@immich_postgres:5432/immich'), 'DB_URL password masked as ***');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'Port=5432;Password=***'), 'password inside a connection string is masked');
check(evidenceHas($d, 'grafana', 'postgres', 'the server (192.168.1.10) + port 5432', false, 'high'), 'grafana -> postgres via server IP + GF_DATABASE_PORT');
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
check(($d['deep_scan']['files'] ?? null) === 4, 'JSON deep_scan.files = 4');
check($root || (count($d['deep_scan']['unreadable'] ?? []) === 1 && str_ends_with($d['deep_scan']['unreadable'][0], '/locked')),
    'an appdata folder that cannot be opened is skipped and reported', json_encode($d['deep_scan']));
check(count($d['containers']) === 27 && ($d['tool_version'] ?? null) === 'dev', 'JSON lists 27 containers and tool_version');
check(in_array('2048', array_column($d['containers'], 'name'), true), 'an all-digit container name stays a string in JSON');
check(array_column(array_filter($d['containers'], fn($c) => !$c['running']), 'name') === ['sonarr'], 'JSON marks sonarr as stopped');

[$json] = cli(array_merge($S, ['--json']));
$leaks = array_filter(['hunter2', 'sup3rs3cret', 'Sup3rSecretDbPw', 'grafpw', 'connpw1', 'qspw5', 'cmdpw3', 'mypw4', 'hcpw2', 'tok3n12345678',
    'w0rd9', 'pw10', '9dbpw8', 'ret11', 'is;pw6', 'sa1t', 'n0nce12', 'xmlpw12', 'attr pw13', 'Ab/cd+Ef', 'apik3y12345', 'pap3rt0ken99'],
    fn($s) => str_contains($text . $json, $s));
check(!$leaks, 'no secrets in text or JSON output', implode(', ', $leaks));
[$shown] = cli(array_merge($S, ['--show-secrets']));
check(str_contains($shown, 'sup3rs3cret') && str_contains($shown, 'connpw1') && str_contains($shown, 'hcpw2'), '--show-secrets shows them');

[$out] = cli(array_merge($S, ['--min', 'high']));
check(str_contains($out, '19 dependencies found (min: high)'), '--min high hides the 2 possible matches', strtok($out, "\n"));
[$out, $err, $code] = cli(array_merge($S, ['--target', 'IMMICH_POSTGRES']));
check($code === 0 && str_contains($out, 'immich_postgres is used by (1):') && str_contains($out, 'immich_postgres uses (0):'), '--target is case-insensitive', $out . $err);
[$out, $err, $code] = cli(array_merge($S, ['--target', '2048']));
check($code === 0 && str_contains($out, '2048 is used by (1):'), '--target works for an all-digit name', $out . $err);
[$out, $err, $code] = cli(array_merge($S, ['--target', 'immich']));
check($code === 1 && str_contains($err, 'Did you mean:') && str_contains($err, 'immich_server'), '--target suggests close names', $err);
[, $err, $code] = cli(array_merge($S, ['--min', 'bogus']));
check($code === 1 && str_contains($err, '--min must be'), '--min rejects unknown levels', $err);
[$out, , $code] = cli(['--help']);
check($code === 0 && str_contains($out, 'Usage:') && str_contains($out, '--version'), '--help prints usage');
[$out, , $code] = cli(['--version']);
check($code === 0 && trim($out) === 'dependency-scanner dev', '--version prints the version', $out);
[, $err, $code] = cli([], ['PATH' => "$tmp/no-such-dir"]);
check($code === 1 && str_contains($err, 'no containers found'), 'without docker: "no containers found" and exit 1', $err);

echo "\nLive fixture (AGENTS.md §7.2)\n";
[, $err, $code] = php("$repo/test/make_live_fixture.php", ["$tmp/live"]);
check($code === 0, 'live fixture builds', $err);
$L = ['--input', "$tmp/live/inspect.json", '--proc-root', "$tmp/live/proc", '--server-ip', '192.168.1.10', '--samples', '2', '--interval', '0'];
[$text, $err, $code] = cli($L);
check($code === 0, 'text run exits 0', $err);
check(str_contains($text, '11 containers, 7 dependencies found.'), '11 containers, 7 dependencies (none to the stopped mosquitto-old, none from the stale PID of restarted)', $text);
check(str_contains($text, 'Live check: 5 open connections between containers in 2 checks, 1 container Unix socket.'), '5 distinct connections in 2 checks (not 10 sightings), 1 Unix socket', $text);
$d = json($L);
sameEdges($d, [
    'app|db' => 'observed',
    'db|cache' => 'observed',
    'prowlarr|qbittorrent' => 'observed',
    'homeassistant|mosquitto' => 'observed',
    'zigbee2mqtt|mosquitto' => 'observed',
    'prowlarr|gluetun' => 'explicit',
    'qbittorrent|gluetun' => 'explicit',
], 'exactly the expected 7 dependencies (no db -> app from the incoming side)');
check(evidenceHas($d, 'app', 'db', 'via container IP', false, 'observed'), 'app -> db observed via container IP');
check(evidenceHas($d, 'app', 'db', 'Unix socket /mnt/user/appdata/pgsock/.s.PGSQL.5432', false, 'high'), 'app -> db likely via the Unix socket in a shared folder');
check(evidenceHas($d, 'db', 'cache', 'seen in 2 of 2 checks'), 'db -> cache found through the worker\'s cgroup');
check(evidenceHas($d, 'prowlarr', 'qbittorrent', 'via localhost'), 'prowlarr -> qbittorrent via localhost (not gluetun)');
check(evidenceHas($d, 'homeassistant', 'mosquitto', 'via localhost'), 'homeassistant -> mosquitto via localhost and docker-proxy');
check(evidenceHas($d, 'zigbee2mqtt', 'mosquitto', '192.168.1.10:1883 via server IP'), 'zigbee2mqtt -> mosquitto via server IP (tcp6 v4-mapped)');
[$out] = cli(array_merge($L, ['--no-live']));
check(str_contains($out, 'Live check skipped: turned off with --no-live.'), '--no-live skips the live check');
$LD = array_merge(array_slice($L, 0, 6), ['--duration', '1', '--interval', '0.5']);
check((json($LD)['live_check']['samples'] ?? null) === 3, '--duration 1 --interval 0.5 makes 3 checks');
check((json(array_merge(array_slice($L, 0, 6), ['--duration', '0']))['live_check']['samples'] ?? null) === 1, '--duration 0 makes one check');
[, $err, $code] = cli(array_merge($L, ['--duration', '4']));
check($code !== 0 && str_contains($err, 'not both'), '--duration with --samples is refused', $err);

echo "\nRead-only audit (AGENTS.md §7.3, static part)\n";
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
foreach ([[$cli, 'CLI', 'shell_exec', 3], ["$plugin/include/scan.php", 'web endpoint', 'proc_open', 1], ["$plugin/DependencyScanner.page", 'page', null, 0]] as [$file, $what, $allowed, $times]) {
    $c = calls($file);
    if ($allowed) check(($c[$allowed] ?? 0) === $times, "$what calls $allowed exactly $times time(s)", 'found ' . ($c[$allowed] ?? 0));
    unset($c[$allowed]);
    $bad = array_intersect_key($c, $dangerous);
    check(!$bad, "$what has no other write, exec, network or include calls", json_encode($bad));
}
preg_match_all("/shell_exec\\(\\s*'([^']*)'/", file_get_contents($cli), $mm);   // the literal command text
check(count($mm[1]) === 3 && !array_filter($mm[1], fn($l) => preg_match('/[|;&`]|\$\(/', str_replace('2>/dev/null', '', $l))),
    'each CLI command runs one program (no pipes, ;, & or subshells), so it runs exactly three', implode("\n", $mm[1]));
$scan = file_get_contents("$plugin/include/scan.php");
check(str_contains($scan, "!== 'POST'"), 'web endpoint refuses anything but POST (so the CSRF check applies)');
check(str_contains($scan, 'ignore_user_abort(true)') && str_contains($scan, 'connection_aborted()') && str_contains($scan, 'proc_terminate($proc)'),
    'web endpoint stops the CLI when the browser goes away (Stop button)');
$p = file_get_contents("$plugin/DependencyScanner.page");
check(str_starts_with($p, 'Menu="Utilities"') && str_contains($p, "\n---\n"), 'DependencyScanner.page is a Settings > User Utilities page');

rmTree($tmp);
echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
