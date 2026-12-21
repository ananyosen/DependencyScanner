<?php
// Runs the checks from AGENTS.md §7 against the fixtures, plus a static read-only audit.
//   php test/run_tests.php            exit code 0 when everything passes
declare(strict_types=1);

$repo = dirname(__DIR__);
$plugin = "$repo/src/usr/local/emhttp/plugins/docker-deps";
$cli = "$plugin/docker-deps.php";
$passed = 0;
$failed = 0;

function check(bool $ok, string $what, string $detail = ''): void {
    global $passed, $failed;
    if ($ok) { $passed++; echo "  ok    $what\n"; return; }
    $failed++;
    echo "  FAIL  $what\n";
    if ($detail !== '') echo preg_replace('/^/m', '        ', rtrim($detail)), "\n";
}
function section(string $title): void { echo "\n$title\n"; }

/** Run a PHP script; returns [stdout, stderr, exit code]. */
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
    return is_array($d) ? $d : ['edges' => [], 'containers' => [], 'shared_folders' => [], 'impactguard' => []];
}
function edgeMap(array $d): array {
    $m = [];
    foreach ($d['edges'] as $e) $m["{$e['from']}|{$e['to']}"] = $e['confidence'];
    ksort($m);
    return $m;
}
function edge(array $d, string $from, string $to): ?array {
    foreach ($d['edges'] as $e) if ($e['from'] === $from && $e['to'] === $to) return $e;
    return null;
}
/** Does any evidence line of the edge contain $needle (in the text, or in the note with $inNote)? */
function evidenceHas(array $d, string $from, string $to, string $needle, bool $inNote = false, ?string $conf = null): bool {
    foreach (edge($d, $from, $to)['evidence'] ?? [] as $ev) {
        if ($conf !== null && $ev['confidence'] !== $conf) continue;
        if (str_contains((string) ($inNote ? $ev['note'] : $ev['text']), $needle)) return true;
    }
    return false;
}
function sameMap(array $want, array $got, string $what): void {
    ksort($want);
    $diff = [];
    foreach ($want + $got as $k => $_) {
        if (($want[$k] ?? null) !== ($got[$k] ?? null)) $diff[] = sprintf('%-60s want %-9s got %s', $k, $want[$k] ?? '-', $got[$k] ?? '-');
    }
    check(!$diff, $what, implode("\n", $diff));
}
function rmTree(string $dir): void {
    if (!is_dir($dir) || is_link($dir)) { @unlink($dir); return; }
    foreach (scandir($dir) as $f) if ($f !== '.' && $f !== '..') rmTree("$dir/$f");
    rmdir($dir);
}

$tmp = sys_get_temp_dir() . '/docker-deps-test-' . getmypid();
rmTree($tmp);
mkdir("$tmp/static", 0777, true);
mkdir("$tmp/live", 0777, true);

// ---------------------------------------------------------------- static checks
section('Static fixture (AGENTS.md §7.1)');
[, $err, $code] = php("$repo/test/make_fixture.php", ["$tmp/static"]);
check($code === 0, 'fixture builds', $err);
$S = ['--input', "$tmp/static/inspect.json", '--server-ip', '192.168.1.10', '--server-name', 'tower', '--deep'];

[$text, $err, $code] = cli(array_merge($S, ['--all']));
check($code === 0, 'text run exits 0', $err);
check(str_contains($text, '25 containers, 19 dependencies found.'), '25 containers, 19 dependencies', $text);
check(str_contains($text, 'Config scan: 3 files read.'), 'deep scan reads 3 files (log/ and Backups/ skipped)');
check(str_contains($text, 'Live check skipped: not available with --input.'), 'live check skipped with --input');

$d = json($S);
sameMap([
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
    'prowlarr|qbittorrent' => 'high',
    'prowlarr|gluetun' => 'explicit',
    'qbittorrent|gluetun' => 'explicit',
    'tautulli|plex' => 'high',
    'homeassistant|mosquitto' => 'high',
    'zigbee2mqtt|mosquitto' => 'high',
    'paperless-webserver-1|paperless-broker-1' => 'explicit',
    'paperless-webserver-1|paperless-db-1' => 'explicit',
    'adguardhome-sync|pihole' => 'high',
], edgeMap($d), 'exactly the expected 19 dependencies, at the expected levels');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'env DB_HOSTNAME=immich_postgres'), 'immich_server -> immich_postgres via DB_HOSTNAME');
check(evidenceHas($d, 'immich_server', 'immich_postgres', 'postgresql://immich:***@immich_postgres:5432/immich'), 'DB_URL password masked as ***');
check(evidenceHas($d, 'grafana', 'postgres', 'the server (192.168.1.10) + port 5432', false, 'high'), 'grafana -> postgres via server IP + GF_DATABASE_PORT');
check(evidenceHas($d, 'grafana', 'postgres', 'probably not a real dependency', true), 'GF_DATABASE_TYPE=postgres flagged as probably not real');
check(evidenceHas($d, 'nextcloud', 'mariadb', 'config.php:4'), 'nextcloud -> mariadb from config.php dbhost');
check(evidenceHas($d, 'nextcloud', 'redis', 'no shared custom network', true), 'nextcloud -> redis has the no-shared-network note');
check(evidenceHas($d, 'prowlarr', 'qbittorrent', 'inside the network shared with gluetun'), 'prowlarr -> qbittorrent via localhost in gluetun\'s network');
check(evidenceHas($d, 'tautulli', 'plex', 'port 32400 published by plex'), 'tautulli -> plex via tower:32400 (host network)');
check(evidenceHas($d, 'homeassistant', 'mosquitto', 'localhost on a host-network container + port 1883'), 'homeassistant -> mosquitto via localhost + MQTT_PORT');
check(evidenceHas($d, 'homepage', 'grafana', 'healthcheck'), 'homepage -> grafana from the healthcheck');
check(evidenceHas($d, 'adguardhome-sync', 'pihole', 'container IP', true), 'adguardhome-sync -> pihole has the container-IP note');
$paths = array_column($d['shared_folders'], 'path');
sort($paths);
check($paths === ['/mnt/user/data/downloads', '/mnt/user/data/media', 'volume:z2m_data'], 'shared folders (with /mnt/cache normalization; /etc/localtime not listed)', implode("\n", $paths));
check(($d['deep_scan']['files'] ?? null) === 3, 'JSON deep_scan.files = 3');
check(count($d['containers']) === 25 && ($d['tool_version'] ?? null) === 'dev', 'JSON lists 25 containers and tool_version');
$stopped = array_column(array_filter($d['containers'], fn($c) => !$c['running']), 'name');
check($stopped === ['sonarr'], 'JSON marks sonarr as stopped');

$ig = $d['impactguard'];
check(count($ig) === 14, 'impactguard: 14 entries (no possible, network-mode or host edges)', json_encode($ig));
check(!array_filter($ig, fn($x) => $x['to'] === 'gluetun' || str_starts_with($x['to'], '[host]') || $x['relation'] !== 'requires'), 'impactguard entries are container "requires" edges');
[$out, , $code] = cli(array_merge($S, ['--impactguard']));
$igOut = json_decode($out, true);
check($code === 0 && ($igOut['version'] ?? null) === 1 && $igOut['dependencies'] === $ig, '--impactguard prints version 1 with the same entries as --json');

$secrets = ['hunter2', 'sup3rs3cret', 'Sup3rSecretDbPw', 'grafpw'];
[$json] = cli(array_merge($S, ['--json']));
$leaks = array_filter($secrets, fn($s) => str_contains($text . $json, $s));
check(!$leaks, 'no secrets in text or JSON output', implode(', ', $leaks));
[$shown] = cli(array_merge($S, ['--show-secrets']));
check(str_contains($shown, 'sup3rs3cret'), '--show-secrets shows the DB_URL password');

[$out] = cli(array_merge($S, ['--min', 'high']));
check(str_contains($out, '17 dependencies found (min: high)'), '--min high hides the 2 possible matches', strtok($out, "\n"));
[$out, $err, $code] = cli(array_merge($S, ['--target', 'IMMICH_POSTGRES']));
check($code === 0 && str_contains($out, 'immich_postgres is used by (1):') && str_contains($out, 'immich_postgres uses (0):'), '--target is case-insensitive', $out . $err);
[$out, $err, $code] = cli(array_merge($S, ['--target', 'immich']));
check($code === 1 && str_contains($err, 'Did you mean:') && str_contains($err, 'immich_server'), '--target suggests close names', $err);
[, $err, $code] = cli(array_merge($S, ['--min', 'bogus']));
check($code === 1 && str_contains($err, '--min must be'), '--min rejects unknown levels', $err);
[$out, , $code] = cli(['--help']);
check($code === 0 && str_contains($out, 'Usage:') && str_contains($out, '--version'), '--help prints usage');
[$out, , $code] = cli(['--version']);
check($code === 0 && trim($out) === 'docker-deps dev', '--version prints the version', $out);
[, $err, $code] = cli([], ['PATH' => "$tmp/no-such-dir"]);
check($code === 1 && str_contains($err, 'no containers found'), 'without docker: "no containers found" and exit 1', $err);

// ---------------------------------------------------------------- live check
section('Live fixture (AGENTS.md §7.2)');
[, $err, $code] = php("$repo/test/make_live_fixture.php", ["$tmp/live"]);
check($code === 0, 'live fixture builds', $err);
$L = ['--input', "$tmp/live/inspect.json", '--proc-root', "$tmp/live/proc", '--server-ip', '192.168.1.10', '--samples', '2', '--interval', '0'];
[$text, $err, $code] = cli($L);
check($code === 0, 'text run exits 0', $err);
check(str_contains($text, '9 containers, 7 dependencies found.'), '9 containers, 7 dependencies', $text);
check(str_contains($text, 'Live check: 10 open connections between containers in 2 checks, 1 container Unix socket.'), '10 connections in 2 checks, 1 Unix socket', $text);
$d = json($L);
sameMap([
    'app|db' => 'observed',
    'db|cache' => 'observed',
    'prowlarr|qbittorrent' => 'observed',
    'homeassistant|mosquitto' => 'observed',
    'zigbee2mqtt|mosquitto' => 'observed',
    'prowlarr|gluetun' => 'explicit',
    'qbittorrent|gluetun' => 'explicit',
], edgeMap($d), 'exactly the expected 7 dependencies (no db -> app from the incoming side)');
check(evidenceHas($d, 'app', 'db', 'via container IP', false, 'observed'), 'app -> db observed via container IP');
check(evidenceHas($d, 'app', 'db', "Unix socket /mnt/user/appdata/pgsock/.s.PGSQL.5432", false, 'high'), 'app -> db likely via the Unix socket in a shared folder');
check(evidenceHas($d, 'db', 'cache', 'seen in 2 of 2 checks'), 'db -> cache found through the worker\'s cgroup');
check(evidenceHas($d, 'prowlarr', 'qbittorrent', 'via localhost'), 'prowlarr -> qbittorrent via localhost (not gluetun)');
check(evidenceHas($d, 'homeassistant', 'mosquitto', 'via localhost'), 'homeassistant -> mosquitto via localhost and docker-proxy');
check(evidenceHas($d, 'zigbee2mqtt', 'mosquitto', '192.168.1.10:1883 via server IP'), 'zigbee2mqtt -> mosquitto via server IP (tcp6 v4-mapped)');
[$out] = cli(array_merge($L, ['--no-live']));
check(str_contains($out, 'Live check skipped: turned off with --no-live.'), '--no-live skips the live check');

// ---------------------------------------------------------------- read-only audit
section('Read-only audit (AGENTS.md §7.3, static part)');
/** Function calls in a PHP file: [name => count], plus include/eval/backtick constructs. */
function calls(string $file): array {
    $toks = array_values(array_filter(token_get_all(file_get_contents($file)),
        fn($t) => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
    $found = [];
    foreach ($toks as $i => $t) {
        if ($t === '`') { $found['`backtick`'] = ($found['`backtick`'] ?? 0) + 1; continue; }
        if (!is_array($t)) continue;
        if (in_array($t[0], [T_EVAL, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
            $found[strtolower($t[1])] = ($found[strtolower($t[1])] ?? 0) + 1;
            continue;
        }
        if (!in_array($t[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true) || ($toks[$i + 1] ?? null) !== '(') continue;
        $prev = $toks[$i - 1] ?? null;
        if (is_array($prev) && in_array($prev[0], [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW], true)) continue;
        $name = strtolower(ltrim($t[1], '\\'));
        $found[$name] = ($found[$name] ?? 0) + 1;
        if ($name === 'fwrite' && !(is_array($toks[$i + 2] ?? null) && $toks[$i + 2][1] === 'STDERR')) $found['fwrite(not STDERR)'] = 1;
    }
    return $found;
}
$dangerous = ['file_put_contents', 'fopen', 'unlink', 'rename', 'mkdir', 'rmdir', 'chmod', 'chown', 'chgrp', 'lchown', 'touch',
    'copy', 'symlink', 'link', 'tempnam', 'tmpfile', 'exec', 'system', 'passthru', 'proc_open', 'popen', 'pcntl_exec', 'shell_exec',
    'curl_init', 'curl_exec', 'curl_multi_exec', 'fsockopen', 'pfsockopen', 'stream_socket_client', 'stream_socket_server',
    'socket_create', 'socket_connect', 'mail', 'unserialize', 'putenv', 'error_log', 'move_uploaded_file', 'ftp_connect',
    'posix_kill', 'proc_nice', 'dl', 'ini_set', 'set_include_path', 'fwrite(not STDERR)',
    'eval', 'include', 'include_once', 'require', 'require_once', '`backtick`'];
$c = calls($cli);
check(($c['shell_exec'] ?? 0) === 3, 'CLI runs exactly three commands (shell_exec x3)', 'found ' . ($c['shell_exec'] ?? 0));
unset($c['shell_exec']);
$bad = array_intersect_key($c, array_flip($dangerous));
check(!$bad, 'CLI has no other write, exec, network or include calls (fwrite only to STDERR)', json_encode($bad));
$c = calls("$plugin/include/scan.php");
check(($c['proc_open'] ?? 0) === 1, 'web endpoint starts the CLI once with proc_open');
unset($c['proc_open']);
$bad = array_intersect_key($c, array_flip($dangerous));
check(!$bad, 'web endpoint has no other write, exec, network or include calls', json_encode($bad));
check(str_contains(file_get_contents("$plugin/include/scan.php"), "!== 'POST'"), 'web endpoint refuses anything but POST (so the CSRF check applies)');
$c = calls("$plugin/include/page.php");
$bad = array_intersect_key($c, array_flip($dangerous));
check(!$bad, 'page body has no write, exec, network or include calls', json_encode($bad));
foreach (['DockerDeps.page', 'DockerDepsTab.page'] as $page) {
    $p = file_get_contents("$plugin/$page");
    check(str_contains($p, "\n---\n") && str_contains($p, "require '/usr/local/emhttp/plugins/docker-deps/include/page.php'"), "$page has a header and includes the shared body");
}

rmTree($tmp);
echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
