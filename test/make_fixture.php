<?php
// Builds a docker-inspect-shaped fixture plus appdata config files for testing.
$root = $argv[1];
$appdata = "$root/mnt/user/appdata";
$n = 0;
function c(string $name, array $o = []): array {
    global $n, $appdata;
    $id = hash('sha256', $name);
    $nets = [];
    foreach ($o['nets'] ?? [] as $net => $spec) {
        $nets[$net] = ['IPAddress' => $spec['ip'] ?? '', 'Aliases' => $spec['aliases'] ?? null, 'DNSNames' => array_merge([$name, substr($id, 0, 12)], $spec['aliases'] ?? [])];
    }
    $ports = [];
    foreach ($o['publish'] ?? [] as $hp => $cp) $ports[$cp] = [['HostIp' => '', 'HostPort' => (string) $hp]];
    $mounts = [];
    if (!empty($o['appdata'])) $mounts[] = ['Type' => 'bind', 'Source' => "$appdata/{$o['appdata']}", 'Destination' => '/config', 'RW' => true];
    foreach ($o['mounts'] ?? [] as [$src, $dst, $rw]) $mounts[] = ['Type' => str_starts_with($src, 'vol:') ? 'volume' : 'bind',
        'Name' => str_starts_with($src, 'vol:') ? substr($src, 4) : null, 'Source' => str_starts_with($src, 'vol:') ? '/var/lib/docker/volumes/' . substr($src, 4) . '/_data' : $src, 'Destination' => $dst, 'RW' => $rw];
    return [
        'Id' => $id, 'Name' => "/$name",
        'State' => ['Running' => $o['running'] ?? true],
        'Config' => [
            'Hostname' => substr($id, 0, 12), 'Image' => $o['image'] ?? "example/$name",
            'Env' => array_merge($o['env'] ?? [], ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin', 'TZ=Europe/Berlin']),
            'Cmd' => $o['cmd'] ?? null, 'Entrypoint' => null,
            'ExposedPorts' => array_fill_keys(array_merge(array_values($o['publish'] ?? []), $o['expose'] ?? []), new stdClass),
            'Healthcheck' => isset($o['health']) ? ['Test' => $o['health']] : null,
            'Labels' => array_merge(['net.unraid.docker.managed' => 'dockerman', 'net.unraid.docker.webui' => 'http://[IP]:[PORT:8080]/',
                'org.opencontainers.image.source' => 'https://github.com/example/' . $name], $o['labels'] ?? []),
        ],
        'HostConfig' => ['NetworkMode' => $o['mode'] ?? (array_key_first($o['nets'] ?? []) ?? 'bridge'), 'PortBindings' => $ports,
            'Links' => null, 'VolumesFrom' => null, 'ExtraHosts' => $o['extra'] ?? null],
        'NetworkSettings' => ['Networks' => $nets, 'Ports' => $ports],
        'Mounts' => $mounts,
    ];
}
$gluetun = c('gluetun', ['nets' => ['proxynet' => ['ip' => '172.30.0.5']], 'publish' => [8080 => '8080/tcp']]);
$all = [
    // Immich: the case from the question. Names only resolve via the custom network's DNS.
    c('immich_server', ['nets' => ['immich' => ['ip' => '172.20.0.10']], 'publish' => [2283 => '2283/tcp'], 'env' => [
        'DB_HOSTNAME=immich_postgres', 'DB_USERNAME=postgres', 'DB_PASSWORD=hunter2', 'DB_DATABASE_NAME=immich',
        'REDIS_HOSTNAME=immich_redis', 'IMMICH_MACHINE_LEARNING_URL=http://immich_machine_learning:3003',
        'DB_URL=postgresql://immich:sup3rs3cret@immich_postgres:5432/immich',
        'ConnectionStrings__Default=Host=immich_postgres;Port=5432;Password=connpw1',      // secret inside a value
        'REDIS_URL=redis://default:p@ss@w0rd9@immich_redis:6379',                           // '@' inside a URL password
        'DATABASE_URL=postgres://app:Ab/cd+Ef==@immich_postgres:5432/app',                  // '/' inside a URL password
        'CACHE_DSN=default:dsnpw14@immich_redis:6379',                                      // user:PW@host without a scheme
        'MIGRATE_DSN=app:dsn/pw@15@tcp(immich_postgres:5432)/immich',                        // Go MySQL driver style
        'ConnectionStrings__Redis=immich_redis:6379,password=pw@tail16,ssl=False',          // host:port, then a password holding '@'
        // More common formats, masked today. Keys are not secret-looking, so maskLine decides; hosts are
        // only immich_* containers (other names here would add edges).
        'CACHE_URL=redis://:rpw1@immich_redis:6379/0',                                      // URL with a password and no user
        'HTTP_PROXY=http://vpnuser:pxpw2@immich_redis:8888',                                // proxy URL with credentials
        'GIT_REMOTE=https://gittk40@immich_redis:3000/u/repo.git',                          // token as the URL user
        'GIT_MIRROR=https://gittk41:@immich_redis:3000/u/repo.git',                         // the same with an empty password
        'SSH_REMOTE=ssh://git@immich_redis:2222/u/repo.git',                                // a plain user name stays
        'SUBS_API=http://immich_redis:6767/api?key=qkpw42&x=1',                             // query parameters
        'SUBS_FEED=http://immich_redis:6767/feed?x=1&auth=qapw43',
        'MONGO_URL=mongodb://root:mgpw3@immich_postgres:27017,immich_redis:27017/app?authSource=admin',   // several hosts
        'SQL_CONNECTION=Server=immich_postgres,1433;User Id=sa;Pwd=mspw5;',                 // ADO.NET Pwd=
        "PG_DSN=host=immich_postgres port=5432 user=immich password='lp pw6' dbname=immich", // libpq keywords, quoted password
        'DB_CONFIG={"host":"immich_postgres","user":"immich","password":"jspw12"}'],          // JSON in one variable
        // Each argument is matched and shown on its own, like a healthcheck string, so these stand in for sh -c scripts.
        'cmd' => ['start.sh', '--redis-password', 'pw10@immich_redis',                     // secret in the argument after its flag
            'app --db-password=dbpw18 --db-host immich_postgres',
            'redis-cli -h immich_redis --pass rpw19 ping',
            'mongosh --host immich_postgres -u root -p mgpw32',
            'mosquitto_sub -h immich_redis -p 1883 -u user -P mqpw33 -t up',                   // -p is the port, -P the password
            'app --redis-password rpw34 --redis-host immich_redis',
            'curl -uadmin:cupw35 http://immich_machine_learning:3003',
            'redis-cli -h immich_redis --passwd rpw36 ping',
            'app --token tk37 --redis-host immich_redis',                                      // shorter than 8 characters
            'mkdir -p /data/up && psql --no-password -h immich_postgres',                      // no secret: stays as it is
            'until pg_isready -h immich_postgres -p 5432; do sleep 1; done',                   // ports before punctuation stay too
            'sh -c "pg_isready -h immich_postgres -p 5432"',
            '-p', 'pw38@immich_redis',                                                         // -p and its value as two arguments
            'MYSQL_PWD=mypw23 mysqladmin ping -h immich_postgres',
            'wget -q --http-user=u --http-password=wgpw24 http://immich_machine_learning:3003',
            "curl -fs -H 'Cookie: session=ckpw50; sid=ckpw51==' http://immich_machine_learning:3003",
            'curl -fs -H Cookie: session=ckpw52 http://immich_machine_learning:3003/up',       // CMD form: joined without quotes
            "curl -fs -H 'Cookie: sid=\"ckpw53\"; other=ckpw54' http://immich_machine_learning:3003/q",  // quoted value
            'curl -fs -H "Cookie: sid=\"ckpw55\"; other=ckpw56" http://immich_machine_learning:3003/e',  // with escaped quotes
            "curl -fs -H 'Cookie: a=1; flag; sid=ckpw57' http://immich_machine_learning:3003/f",         // an item without '='
            'curl -fs -H "Authorization: Basic dXNlcjpwYXNzd29yZA==" http://immich_machine_learning:3003',
            'mysql -h immich_postgres -P 3306 -uimmich -pmypw15 -e "select 1"'],              // -P 3306 is a port and stays
        'health' => ['CMD-SHELL', 'PGPASSWORD=pgpw22 pg_isready -h immich_postgres -U immich']]),
    c('immich_postgres', ['nets' => ['immich' => ['ip' => '172.20.0.2']]]),
    c('immich_redis', ['nets' => ['immich' => ['ip' => '172.20.0.3']]]),
    c('immich_machine_learning', ['nets' => ['immich' => ['ip' => '172.20.0.4']]]),
    // A standalone postgres on the default bridge, published on the server.
    c('postgres', ['publish' => [5432 => '5432/tcp'], 'nets' => ['bridge' => ['ip' => '172.17.0.2']]]),
    // Reaches postgres through the server IP, port in a separate variable.
    c('grafana', ['publish' => [3000 => '3000/tcp'], 'nets' => ['bridge' => ['ip' => '172.17.0.3']],
        'env' => ['GF_DATABASE_TYPE=postgres', 'GF_DATABASE_HOST=192.168.1.10', 'GF_DATABASE_PORT=5432', 'GF_DATABASE_PASSWORD=grafpw',
            'GF_DATABASE_URL=postgres://192.168.1.10:5432/grafana?user=g&password=qspw5']]),
    // Nextcloud keeps its DB and Redis hosts in config.php, not env vars.
    c('nextcloud', ['publish' => [444 => '443/tcp'], 'nets' => ['bridge' => ['ip' => '172.17.0.4']], 'appdata' => 'nextcloud',
        'cmd' => ['sh', '-c', 'redis-cli -h redis -a cmdpw3 ping && mysql -h 192.168.1.10 -pmypw4 -e "select 1"'],
        // -p passwords starting with a digit or quoted; -p6379 is a port and stays
        'health' => ['CMD-SHELL', "mysqladmin ping -h 192.168.1.10 -p9dbpw8 && mysql -h 192.168.1.10 -p'S3c ret11' -e 'select 1' && redis-cli -h redis -p6379 ping"]]),
    c('mariadb', ['publish' => [3306 => '3306/tcp'], 'nets' => ['bridge' => ['ip' => '172.17.0.5']], 'appdata' => 'mariadb',
        'mounts' => [["$appdata/locked", '/locked', true]]]),   // an appdata folder that cannot be opened
    c('redis', ['publish' => [6379 => '6379/tcp'], 'nets' => ['bridge' => ['ip' => '172.17.0.6']]]),
    // VPN pattern: qbittorrent uses gluetun's network; sonarr reaches it via gluetun.
    $gluetun,
    c('qbittorrent', ['mode' => 'container:' . $gluetun['Id'], 'expose' => ['8080/tcp'], 'mounts' => [['/mnt/user/data/downloads', '/downloads', true]]]),
    // Behind gluetun too, reaching qbittorrent on localhost.
    c('prowlarr', ['mode' => 'container:' . $gluetun['Id'], 'expose' => ['9696/tcp'], 'env' => ['QBIT_URL=http://localhost:8080']]),
    c('sonarr', ['nets' => ['proxynet' => ['ip' => '172.30.0.6']], 'appdata' => 'sonarr', 'running' => false, 'mounts' => [['/mnt/user/data', '/data', true]]]),
    // Plex on host network; Tautulli reaches it by the server's hostname.
    c('plex', ['mode' => 'host', 'expose' => ['32400/tcp'], 'mounts' => [['/mnt/cache/data/media', '/media', false]]]),
    c('tautulli', ['nets' => ['bridge' => ['ip' => '172.17.0.8']], 'env' => ['PLEX_URL=http://tower:32400']]),
    // MQTT broker; Home Assistant (host network) uses localhost, zigbee2mqtt uses host.docker.internal.
    c('mosquitto', ['publish' => [1883 => '1883/tcp'], 'nets' => ['bridge' => ['ip' => '172.17.0.9']]]),
    c('homeassistant', ['mode' => 'host', 'expose' => ['8123/tcp'], 'env' => ['MQTT_HOST=localhost', 'MQTT_PORT=1883']]),
    c('zigbee2mqtt', ['nets' => ['bridge' => ['ip' => '172.17.0.10']], 'extra' => ['host.docker.internal:host-gateway'],
        'env' => ['ZIGBEE2MQTT_CONFIG_MQTT_SERVER=mqtt://host.docker.internal:1883',
            'ZIGBEE2MQTT_CONFIG_MQTT_BACKUP=mosquitto:1883'],   // host:port on a port mosquitto publishes: likely
        'mounts' => [['vol:z2m_data', '/app/data', true]]]),
    c('z2m-backup', ['nets' => ['bridge' => ['ip' => '172.17.0.11']], 'mounts' => [['vol:z2m_data', '/backup/z2m', false]]]),
    // Compose stack (e.g. via Compose Manager): explicit depends_on plus env.
    c('paperless-webserver-1', ['nets' => ['paperless_default' => ['ip' => '172.40.0.4', 'aliases' => ['webserver']]],
        'labels' => ['com.docker.compose.project' => 'paperless', 'com.docker.compose.service' => 'webserver',
            'com.docker.compose.depends_on' => 'broker:service_started:false,db:service_started:false'],
        'env' => ['PAPERLESS_REDIS=redis://broker:6379', 'PAPERLESS_DBHOST=db'],
        'health' => ['CMD', 'curl', '-fs', '-H', 'Authorization: Token pap3rt0ken99', 'http://db:5432']]),   // CMD form: joined with spaces
    c('paperless-broker-1', ['nets' => ['paperless_default' => ['ip' => '172.40.0.2', 'aliases' => ['broker']]],
        'labels' => ['com.docker.compose.project' => 'paperless', 'com.docker.compose.service' => 'broker']]),
    c('paperless-db-1', ['nets' => ['paperless_default' => ['ip' => '172.40.0.3', 'aliases' => ['db']]],
        'labels' => ['com.docker.compose.project' => 'paperless', 'com.docker.compose.service' => 'db']]),
    // Container with its own LAN IP on br0, referenced by IP.
    c('pihole', ['nets' => ['br0' => ['ip' => '192.168.1.50']]]),
    c('adguardhome-sync', ['nets' => ['bridge' => ['ip' => '172.17.0.7']], 'env' => ['ORIGIN_URL=http://192.168.1.50:80', 'ORIGIN_PASSWORD=x']]),
    // Bait: words that happen to equal container names.
    c('homepage', ['nets' => ['proxynet' => ['ip' => '172.30.0.9']], 'env' => ['CACHE_TYPE=redis', 'HOMEPAGE_VAR_TITLE=my server',
        'REDIS_IMAGE=redis:7',   // an image tag, not host:port: redis does not listen on 7
        'HOMEPAGE_VAR_GAME_URL=http://2048:8080'],
        'mounts' => [['/var/run/docker.sock', '/var/run/docker.sock', false], ['/etc/localtime', '/etc/localtime', false]],
        'health' => ['CMD-SHELL', "curl -fsu admin:hcpw2 -H 'Authorization: Bearer tok3n12345678' -H 'X-Api-Key: apik3y12345' http://grafana:3000/api/health || exit 1"]]),
    // Uses the network of a container that has since been deleted: it has no network at all.
    c('orphan-app', ['mode' => 'container:' . hash('sha256', 'gone-vpn')]),
    // An all-digit name becomes an int array key in PHP.
    c('2048', ['nets' => ['proxynet' => ['ip' => '172.30.0.20']]]),
];
file_put_contents("$root/inspect.json", json_encode($all, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

// Config files in appdata. $read: whether --deep should read it (false: in a folder it skips).
$read = 0;
function conf(string $path, string $text, bool $shouldRead = true): void {
    global $appdata, $read;
    @mkdir(dirname("$appdata/$path"), 0777, true);
    file_put_contents("$appdata/$path", $text);
    if ($shouldRead) $read++;
}
conf('nextcloud/www/nextcloud/config/config.php', <<<'PHP'
<?php
$CONFIG = array (
  'dbtype' => 'mysql',
  'dbhost' => '192.168.1.10:3306',
  'dbname' => 'nextcloud',
  'dbuser' => 'nextcloud',
  'dbpassword' => 'Sup3rSecretDbPw',
  'memcache.locking' => '\\OC\\Memcache\\Redis',
  'redis' => array ('host' => 'redis', 'port' => 6379, 'password' => 'red is;pw6'),
  // WordPress style: define( 'DB_HOST', 'redis' ); define( 'AUTH_SALT', 'salty sa1t;x' ); define('NONCE_KEY', "n0nce12");
  'overwrite.cli.url' => 'https://cloud.example.com',
);
PHP);
// XML forms: an element and a key/value attribute pair.
conf('nextcloud/www/nextcloud/config/cache.config',
    "<Redis><Host>redis</Host><Password>xmlpw12</Password></Redis>\n<add key=\"RedisPassword\" value=\"attr pw13\" host=\"redis\"/>\n");
// One-line formats that hold a host and a password, masked today.
conf('nextcloud/www/nextcloud/config/connections.yml', "redis: { host: 'redis', password: 'cfpw26' }\nurl: redis://u:cfpw27@redis:6379/0\n");
conf('nextcloud/www/nextcloud/config/connections.json', "{\"host\": \"redis\", \"password\": \"cfpw30\"}\n");
conf('nextcloud/www/nextcloud/config/web.config', <<<'XML'
<add name="Default" connectionString="Server=redis;Password=cfpw28;" />
<Server host="redis" password="cfpw31"/>

XML);
conf('nextcloud/log/nextcloud.log', "connect to postgres failed\n", false);
conf('sonarr/config.xml', "<Config>\n  <Port>8989</Port>\n  <PostgresHost></PostgresHost>\n</Config>\n");
conf('sonarr/Backups/old.xml', "<Host>immich_postgres</Host>\n", false);
conf('mariadb/custom.cnf', "[mysqld]\nbind-address=0.0.0.0\n");
@mkdir("$appdata/locked", 0777, true);
chmod("$appdata/locked", 0);

file_put_contents("$root/expected.json", json_encode(['containers' => count($all), 'config_files_read' => $read]));
echo "fixture written\n";
