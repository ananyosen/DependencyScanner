<?php
// Checks dependency.scanner.plg after build.sh: it parses, and its package entry points at the built file.
//   php test/check_plg.php VERSION dist/dependency.scanner-VERSION-noarch-1.txz [--changes]
declare(strict_types=1);

[$self, $version, $pkgFile] = array_pad($argv, 3, '');
$wantChanges = in_array('--changes', $argv, true);
$plg = dirname(__DIR__) . '/dependency.scanner.plg';
$errors = [];
$err = function (string $m) use (&$errors) { $errors[] = $m; };

// Entities are expanded the way Unraid's plugin manager reads the file.
$xml = @simplexml_load_file($plg, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_NOCDATA);
if ($xml === false) { fwrite(STDERR, "check_plg: dependency.scanner.plg is not valid XML\n"); exit(1); }

$pkg = "dependency.scanner-$version-noarch-1";
$a = $xml->attributes();
if ((string) $a['name'] !== 'dependency.scanner') $err('PLUGIN name is not dependency.scanner');
if ((string) $a['version'] !== $version) $err("PLUGIN version is '{$a['version']}', want '$version'");
if ((string) $a['pluginURL'] !== 'https://github.com/ananyosen/DependencyScanner/releases/latest/download/dependency.scanner.plg') $err("pluginURL is '{$a['pluginURL']}'");
if ((string) $a['min'] === '') $err('PLUGIN has no min Unraid version');

// The Community Applications template must agree with the .plg, and its icon must exist in the repo.
$root = dirname(__DIR__);
$ca = @simplexml_load_file("$root/plugins/dependency.scanner.xml");
if ($ca === false) {
    $err('plugins/dependency.scanner.xml is not valid XML');
} else {
    if (trim((string) $ca->PluginURL) !== (string) $a['pluginURL']) $err("CA template PluginURL '{$ca->PluginURL}' differs from the .plg pluginURL");
    if (trim((string) $ca->Support) !== (string) $a['support']) $err("CA template Support '{$ca->Support}' differs from the .plg support");
    if (trim((string) $ca->PluginAuthor) !== (string) $a['author']) $err("CA template PluginAuthor '{$ca->PluginAuthor}' differs from the .plg author");
    if (trim((string) $ca->MinVer) !== (string) $a['min']) $err("CA template MinVer '{$ca->MinVer}' differs from the .plg min");
    $raw = 'https://raw.githubusercontent.com/ananyosen/DependencyScanner/main/';
    foreach (['Icon' => $ca->Icon, 'Screenshot' => $ca->Screenshot] as $tag => $url) {
        $url = trim((string) $url);
        if ($tag === 'Screenshot' && $url === '') continue;   // optional
        if (!str_starts_with($url, $raw) || !is_file($root . '/' . substr($url, strlen($raw)))) {
            $err("CA template $tag '$url' is not a file in this repo on raw.githubusercontent.com");
        }
    }
}
$profile = @simplexml_load_file("$root/ca_profile.xml");
if ($profile === false || trim((string) $profile->Profile) === '') $err('ca_profile.xml is missing, invalid or has an empty Profile');

$downloads = [];
foreach ($xml->FILE as $f) if (isset($f->URL)) $downloads[] = $f;
if (count($downloads) !== 1) {
    $err('want exactly one FILE with a URL, found ' . count($downloads));
} else {
    $f = $downloads[0];
    $name = (string) $f->attributes()['Name'];
    $url = trim((string) $f->URL);
    $sha = strtolower(trim((string) $f->SHA256));
    if ($name !== "/boot/config/plugins/dependency.scanner/$pkg.txz") $err("package FILE Name is '$name'");
    if ($url !== "https://github.com/ananyosen/DependencyScanner/releases/download/$version/$pkg.txz") $err("package URL is '$url'");
    if (!str_starts_with((string) $f->attributes()['Run'], 'upgradepkg --install-new')) $err('package is not installed with upgradepkg --install-new');
    if (!is_file($pkgFile)) $err("no built package at $pkgFile");
    elseif ($sha !== hash_file('sha256', $pkgFile)) $err("SHA256 in .plg ($sha) does not match $pkgFile (" . hash_file('sha256', $pkgFile) . ')');
}

$remove = '';
foreach ($xml->FILE as $f) if (str_contains((string) $f->attributes()['Method'], 'remove')) $remove .= (string) $f->INLINE;
if (!str_contains($remove, "removepkg $pkg")) $err("the remove script does not run 'removepkg $pkg'");
foreach ($xml->FILE as $f) {
    if (isset($f->INLINE) && preg_match('/&(?!amp;|lt;|gt;)|<!ENTITY/', (string) $f->INLINE)) $err('an INLINE script contains an unexpanded entity');
}

$changes = (string) $xml->CHANGES;
if (!str_contains($changes, '##dependency.scanner')) $err('CHANGES lost its ##dependency.scanner heading');
if ($wantChanges && !preg_match('/^###' . preg_quote($version, '/') . '$/m', $changes)) $err("CHANGES has no ###$version entry");

if ($errors) { fwrite(STDERR, "check_plg:\n  " . implode("\n  ", $errors) . "\n"); exit(1); }
echo "check_plg: dependency.scanner.plg is valid for $version\n";
