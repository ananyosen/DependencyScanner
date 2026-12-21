<?php
// Runs the read-only CLI and returns its JSON. POST only, so Unraid's local_prepend.php checks the csrf_token first.
declare(strict_types=1);
header('Content-Type: application/json');
header('Cache-Control: no-store');

function reply(int $status, array $body): never {
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') reply(405, ['error' => 'use POST']);
$samples = filter_var($_POST['samples'] ?? '1', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 10]]);
if ($samples === false) reply(400, ['error' => 'samples must be a whole number from 1 to 10']);

// Argument array: no shell. Warnings off, so they can't corrupt the JSON or be logged to disk.
$cmd = [is_executable('/usr/bin/php') ? '/usr/bin/php' : 'php', '-d', 'display_errors=0', '-d', 'log_errors=0',
    dirname(__DIR__) . '/dependency-scanner.php', '--json', '--samples', (string) $samples, '--interval', '2'];
if (($_POST['deep'] ?? '') === '1') $cmd[] = '--deep';

set_time_limit(600);
$proc = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
if (!is_resource($proc)) reply(500, ['error' => 'could not start dependency-scanner']);
$out = (string) stream_get_contents($pipes[1]);   // stderr holds at most one short line, so this can't block
$err = trim((string) stream_get_contents($pipes[2]));
fclose($pipes[1]);
fclose($pipes[2]);
$code = proc_close($proc);

if ($code !== 0) reply(500, ['error' => preg_replace('/^dependency-scanner: /', '', $err) ?: "dependency-scanner exited with code $code"]);
if (!is_array(json_decode($out, true))) reply(500, ['error' => 'dependency-scanner returned output that is not JSON']);
echo $out;
