<?php
// Runs the read-only scanner (scanner.php) and returns its JSON. POST only, so Unraid's local_prepend.php checks the csrf_token first.
// While it runs, a space goes out every 2 s: it keeps nginx from timing out a long scan, and once the browser
// has gone (the Stop button aborts the request) the write fails and the scanner is stopped.
declare(strict_types=1);
header('Content-Type: application/json');
header('Cache-Control: no-store');
header('X-Accel-Buffering: no');
const HEARTBEAT = 2;   // seconds between spaces

function reply(int $status, array $body): never {
    if (!headers_sent()) http_response_code($status);   // after the first space only the body can carry an error
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') reply(405, ['error' => 'use POST']);
$config = json_decode((string) file_get_contents(__DIR__ . '/config.json'), true);
$max = (int) ($config['max_duration'] ?? 0);
$duration = filter_var($_POST['duration'] ?? '0', FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => $max]]);
if ($duration === false) reply(400, ['error' => "the live check duration must be a whole number of seconds from 0 to $max"]);

// Argument array: no shell. Warnings off, so they can't corrupt the JSON or be logged to disk.
// allow_url_fopen=0: file functions can't open URLs, so the scanner can't reach the network even by mistake.
$cmd = [is_executable('/usr/bin/php') ? '/usr/bin/php' : 'php', '-d', 'display_errors=0', '-d', 'log_errors=0', '-d', 'allow_url_fopen=0',
    __DIR__ . '/scanner.php', '--duration', (string) $duration];
if (($_POST['deep'] ?? '') === '1') $cmd[] = '--deep';

ignore_user_abort(true);   // notice the disconnect ourselves, so the scanner is stopped instead of left running
set_time_limit($duration + 900);
// An argument array runs without a shell. The user input is $duration (validated as an integer above) and
// whether to add the fixed '--deep'.
// nosemgrep: php.lang.security.injection.tainted-exec.tainted-exec, php.lang.security.tainted-exec.tainted-exec
$proc = proc_open($cmd,[0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
if (!is_resource($proc)) reply(500, ['error' => 'could not start the scanner']);
stream_set_blocking($pipes[1], false);
stream_set_blocking($pipes[2], false);
while (ob_get_level()) ob_end_flush();

$out = $err = '';
$beat = microtime(true);
while (!feof($pipes[1]) || !feof($pipes[2])) {
    $read = array_filter([$pipes[1], $pipes[2]], fn($p) => !feof($p));
    $none = null;
    if (stream_select($read, $none, $none, 1) === false) break;
    foreach ($read as $p) {
        $chunk = (string) fread($p, 65536);
        if ($p === $pipes[1]) $out .= $chunk; else $err .= $chunk;
    }
    if (microtime(true) - $beat >= HEARTBEAT) {
        echo ' ';
        flush();
        $beat = microtime(true);
        if (connection_aborted()) {
            proc_terminate($proc);
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($proc);
            exit;
        }
    }
}
fclose($pipes[1]);
fclose($pipes[2]);
$code = proc_close($proc);

if ($code !== 0) reply(500, ['error' => preg_replace('/^dependency-scanner: /', '', trim($err)) ?: "the scanner exited with code $code"]);
if (!is_array(json_decode($out, true))) reply(500, ['error' => 'the scanner returned output that is not JSON']);
echo $out;
