<?php
/*
 * Web endpoint for the docker-deps page: runs a scan and returns its JSON.
 *
 * POST only, so Unraid's local_prepend.php checks the csrf_token before this
 * file runs. It takes two inputs, both validated, and runs exactly one thing:
 * the read-only docker-deps CLI, started without a shell (argument array).
 */
declare(strict_types=1);

header('Content-Type: application/json');
header('Cache-Control: no-store');

function reply(int $status, array $body): never {
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') reply(405, ['error' => 'use POST']);

$deep = in_array($_POST['deep'] ?? '', ['1', 'true', 'on'], true);
$samples = filter_var($_POST['samples'] ?? '1', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 10]]);
if ($samples === false) reply(400, ['error' => 'samples must be a whole number from 1 to 10']);

$php = is_executable('/usr/bin/php') ? '/usr/bin/php' : 'php';
// PHP warnings off: on stdout they would corrupt the JSON, and logging them could write to disk.
$cmd = [$php, '-d', 'display_errors=0', '-d', 'log_errors=0', dirname(__DIR__) . '/docker-deps.php', '--json', '--samples', (string) $samples, '--interval', '2'];
if ($deep) $cmd[] = '--deep';

set_time_limit(600);
$proc = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
if (!is_resource($proc)) reply(500, ['error' => 'could not start docker-deps']);
// stderr only carries a short error line, so reading stdout first cannot block on a full stderr pipe.
$out = stream_get_contents($pipes[1]);
$err = trim((string) stream_get_contents($pipes[2]));
fclose($pipes[1]);
fclose($pipes[2]);
$code = proc_close($proc);

if ($code !== 0) reply(500, ['error' => preg_replace('/^docker-deps: /', '', $err) ?: "docker-deps exited with code $code"]);
$data = json_decode((string) $out, true);
if (!is_array($data)) reply(500, ['error' => 'docker-deps returned output that is not JSON', 'detail' => substr($err, 0, 500)]);
echo $out;
