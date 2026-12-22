<?php
// Runs the read-only CLI and returns its JSON. POST only, so Unraid's local_prepend.php checks the csrf_token first.
// While the CLI runs, a space goes out every 2 s: it keeps nginx from timing out a long scan, and once the browser
// has gone (the Stop button aborts the request) the write fails and the CLI is stopped.
declare(strict_types=1);
header('Content-Type: application/json');
header('Cache-Control: no-store');
header('X-Accel-Buffering: no');

function reply(int $status, array $body): never {
    if (!headers_sent()) http_response_code($status);   // after the first space only the body can carry an error
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') reply(405, ['error' => 'use POST']);
$duration = filter_var($_POST['duration'] ?? '0', FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 3600]]);
if ($duration === false) reply(400, ['error' => 'the live check duration must be a whole number of seconds from 0 to 3600']);

// Argument array: no shell. Warnings off, so they can't corrupt the JSON or be logged to disk.
$cmd = [is_executable('/usr/bin/php') ? '/usr/bin/php' : 'php', '-d', 'display_errors=0', '-d', 'log_errors=0',
    dirname(__DIR__) . '/dependency-scanner.php', '--json', '--duration', (string) $duration, '--interval', '2'];
if (($_POST['deep'] ?? '') === '1') $cmd[] = '--deep';

ignore_user_abort(true);   // notice the disconnect ourselves, so the CLI is stopped instead of left running
set_time_limit($duration + 900);
$proc = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
if (!is_resource($proc)) reply(500, ['error' => 'could not start dependency-scanner']);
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
    if (microtime(true) - $beat >= 2) {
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

if ($code !== 0) reply(500, ['error' => preg_replace('/^dependency-scanner: /', '', trim($err)) ?: "dependency-scanner exited with code $code"]);
if (!is_array(json_decode($out, true))) reply(500, ['error' => 'dependency-scanner returned output that is not JSON']);
echo $out;
