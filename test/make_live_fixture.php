<?php
// Fake /proc + matching docker inspect for the live connection check.
// Each case below states what the script should conclude.
$root = $argv[1];
$P = "$root/proc";
@mkdir($P, 0777, true);

function hex4(string $ip): string { return strtoupper(bin2hex(strrev(inet_pton($ip)))); }
function hex6mapped(string $ip): string {   // IPv4-mapped IPv6 as written in /proc/net/tcp6
    $b = str_repeat("\0", 10) . "\xff\xff" . inet_pton($ip);
    $o = ''; foreach (str_split($b, 4) as $w) $o .= strtoupper(bin2hex(strrev($w)));
    return $o;
}
function row(string $l, int $lp, string $r, int $rp, string $st, int $inode, bool $v6 = false): string {
    $f = $v6 ? 'hex6mapped' : 'hex4';
    return sprintf("   0: %s:%04X %s:%04X %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 20 4 30 10 -1",
        $f($l), $lp, $f($r), $rp, $st, $inode);
}
$ns = [];   // ns id => ['tcp' => [], 'tcp6' => [], 'unix' => [], 'pids' => []]
function proc(int $pid, int $ppid, string $comm, int $netns, array $sockets, string $cgroupId = '') {
    global $P, $ns;
    @mkdir("$P/$pid/fd", 0777, true); @mkdir("$P/$pid/ns", 0777, true); @mkdir("$P/$pid/net", 0777, true);
    file_put_contents("$P/$pid/stat", "$pid ($comm) S $ppid $pid $pid 0 -1 4194560 0 0 0 0");
    file_put_contents("$P/$pid/cgroup", $cgroupId ? "0::/docker/$cgroupId\n" : "0::/init.scope\n");
    @symlink("net:[$netns]", "$P/$pid/ns/net");
    foreach (array_values($sockets) as $i => $inode) @symlink("socket:[$inode]", "$P/$pid/fd/" . ($i + 3));
    @symlink('/dev/null', "$P/$pid/fd/0");
    $ns[$netns]['pids'][] = $pid;
}
$id = fn($n) => hash('sha256', $n);
$H = 1;   // host network namespace

// Host: init, dockerd's docker-proxy listening for published port 1883.
proc(1, 0, 'init', $H, []);
proc(50, 1, 'docker-proxy', $H, [7000]);
$ns[$H]['tcp'][] = row('0.0.0.0', 1883, '0.0.0.0', 0, '0A', 7000);

// (a) app (bridge, 172.20.0.10) -> db (172.20.0.2:5432). db also has the incoming side, which must be ignored.
proc(1000, 1, 'app', 1001, [8001, 8002, 8003], $id('app'));
proc(2000, 1, 'postgres', 2001, [8100, 8101, 9000], $id('db'));
$ns[1001]['tcp'][] = row('172.20.0.10', 40000, '172.20.0.2', 5432, '01', 8001);
// (j) app's connection pool: a second socket to the same address is the same connection, counted once per check.
$ns[1001]['tcp'][] = row('172.20.0.10', 40001, '172.20.0.2', 5432, '01', 8003);
$ns[1001]['tcp'][] = row('172.20.0.10', 40100, '1.2.3.4', 443, '01', 8002);          // (g) external: ignore
$ns[2001]['tcp'][] = row('0.0.0.0', 5432, '0.0.0.0', 0, '0A', 8100);
$ns[2001]['tcp'][] = row('172.20.0.2', 5432, '172.20.0.10', 40000, '01', 8101);      // incoming
// (e) a db worker that is not a child of the db's main process, found via its cgroup.
proc(2050, 1, 'pg-worker', 2001, [8150], $id('db'));
$ns[2001]['tcp'][] = row('172.20.0.2', 45000, '172.20.0.3', 6379, '01', 8150);       // db worker -> cache
proc(2500, 1, 'redis', 2501, [8200, 8201], $id('cache'));
$ns[2501]['tcp'][] = row('0.0.0.0', 6379, '0.0.0.0', 0, '0A', 8200);
$ns[2501]['tcp'][] = row('172.20.0.3', 6379, '172.20.0.2', 45000, '01', 8201);

// (b) gluetun network namespace: prowlarr -> qbittorrent on localhost:8080.
proc(3000, 1, 'gluetun', 3001, [8300], $id('gluetun'));
proc(3100, 1, 'qbittorrent', 3001, [8310, 8311], $id('qbittorrent'));
proc(3200, 1, 'prowlarr', 3001, [8320], $id('prowlarr'));
$ns[3001]['tcp'][] = row('0.0.0.0', 8080, '0.0.0.0', 0, '0A', 8310);
$ns[3001]['tcp'][] = row('127.0.0.1', 41000, '127.0.0.1', 8080, '01', 8320);
$ns[3001]['tcp'][] = row('127.0.0.1', 8080, '127.0.0.1', 41000, '01', 8311);         // incoming
$ns[3001]['tcp'][] = row('10.64.0.2', 51820, '185.1.1.1', 51820, '01', 8300);        // VPN tunnel: external

// (c) homeassistant on host network -> localhost:1883 (docker-proxy) -> mosquitto.
proc(4000, 1, 'hass', $H, [7100], $id('homeassistant'));
$ns[$H]['tcp'][] = row('127.0.0.1', 42000, '127.0.0.1', 1883, '01', 7100);
proc(4500, 1, 'mosquitto', 4501, [8450], $id('mosquitto'));
$ns[4501]['tcp'][] = row('0.0.0.0', 1883, '0.0.0.0', 0, '0A', 8450);

// (d) zigbee2mqtt (bridge) -> server IP 192.168.1.10:1883, over an IPv6 socket (v4-mapped).
proc(5000, 1, 'z2m', 5001, [8500], $id('zigbee2mqtt'));
$ns[5001]['tcp6'][] = row('172.17.0.10', 43000, '192.168.1.10', 1883, '01', 8500, true);

// (h) 'restarted' still has main PID 6000 in docker inspect, but it restarted and 6000 is now a host
//     process (cron, no container cgroup) with a connection to db. Not restarted -> db.
proc(6000, 1, 'cron', $H, [7200]);
$ns[$H]['tcp'][] = row('192.168.1.10', 44000, '172.20.0.2', 5432, '01', 7200);

// (i) a child of cache's main process, without a cgroup of its own, whose name contains ") ": its stat line
//     reads "2600 (x) S 1) S 2500 ...", so the parent PID (2500) only comes out right when cut at the last ")".
proc(2600, 2500, 'x) S 1', 2501, [8250]);
$ns[2501]['tcp'][] = row('172.20.0.3', 46000, '172.20.0.2', 5432, '01', 8250);      // cache's child -> db

// (f) postgres listens on a Unix socket in a folder that app also mounts (different path alias).
$ns[2001]['unix'][] = "0000000000000000: 00000002 00000000 00010000 0001 01 9000 /var/run/postgresql/.s.PGSQL.5432";
$ns[2001]['unix'][] = "0000000000000000: 00000002 00000000 00000000 0001 03 9001 /var/run/postgresql/client";  // not listening

// Write every namespace's tables into each of its processes (as the kernel shows them).
$hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
$uhdr = "Num       RefCount Protocol Flags    Type St Inode Path";
foreach ($ns as $n => $t) foreach ($t['pids'] as $pid) {
    file_put_contents("$P/$pid/net/tcp", $hdr . "\n" . implode("\n", $t['tcp'] ?? []) . "\n");
    file_put_contents("$P/$pid/net/tcp6", $hdr . "\n" . implode("\n", $t['tcp6'] ?? []) . "\n");
    file_put_contents("$P/$pid/net/unix", $uhdr . "\n" . implode("\n", $t['unix'] ?? []) . "\n");
}

function ctr(string $name, int $pid, array $o = []): array {
    $id = hash('sha256', $name);
    $nets = [];
    foreach ($o['nets'] ?? [] as $net => $ip) $nets[$net] = ['IPAddress' => $ip, 'DNSNames' => [$name]];
    $ports = [];
    foreach ($o['publish'] ?? [] as $hp => $cp) $ports[$cp] = [['HostIp' => '', 'HostPort' => (string) $hp]];
    $running = $o['running'] ?? true;
    return ['Id' => $id, 'Name' => "/$name", 'State' => ['Running' => $running, 'Pid' => $running ? $pid : 0],
        'Config' => ['Hostname' => substr($id, 0, 12), 'Env' => [], 'ExposedPorts' => array_fill_keys($o['expose'] ?? [], new stdClass), 'Labels' => []],
        'HostConfig' => ['NetworkMode' => $o['mode'] ?? 'bridge', 'PortBindings' => $ports],
        'NetworkSettings' => ['Networks' => $nets, 'Ports' => $ports],
        'Mounts' => $o['mounts'] ?? []];
}
$g = hash('sha256', 'gluetun');
$all = [
    ctr('app', 1000, ['nets' => ['appnet' => '172.20.0.10'], 'mounts' => [['Type' => 'bind', 'Source' => '/mnt/user/appdata/pgsock', 'Destination' => '/sock', 'RW' => true]]]),
    ctr('db', 2000, ['nets' => ['appnet' => '172.20.0.2'], 'mounts' => [['Type' => 'bind', 'Source' => '/mnt/cache/appdata/pgsock', 'Destination' => '/var/run/postgresql', 'RW' => true]]]),
    ctr('cache', 2500, ['nets' => ['appnet' => '172.20.0.3']]),
    ctr('gluetun', 3000, ['nets' => ['proxynet' => '172.30.0.5'], 'publish' => [8080 => '8080/tcp']]),
    ctr('qbittorrent', 3100, ['mode' => "container:$g", 'expose' => ['8080/tcp']]),
    ctr('prowlarr', 3200, ['mode' => "container:$g"]),
    ctr('homeassistant', 4000, ['mode' => 'host', 'expose' => ['8123/tcp']]),
    // Stopped, listed first, and still bound to host port 1883: connections to :1883 must go to mosquitto.
    ctr('mosquitto-old', 0, ['running' => false, 'publish' => [1883 => '1883/tcp']]),
    ctr('mosquitto', 4500, ['nets' => ['bridge' => '172.17.0.9'], 'publish' => [1883 => '1883/tcp']]),
    ctr('zigbee2mqtt', 5000, ['nets' => ['bridge' => '172.17.0.10']]),
    ctr('restarted', 6000, ['nets' => ['bridge' => '172.17.0.12']]),
];
file_put_contents("$root/inspect.json", json_encode($all, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
echo "live fixture written\n";
