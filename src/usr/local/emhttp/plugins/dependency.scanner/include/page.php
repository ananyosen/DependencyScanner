<?php
// Shared body of both .page files. Nothing runs until the user clicks Scan.
$dsVersion = preg_match("/^const VERSION = '([^']+)'/m", (string) @file_get_contents('/usr/local/emhttp/plugins/dependency.scanner/dependency-scanner.php'), $dsM) ? $dsM[1] : 'dev';
$dsV = rawurlencode($dsVersion);
?>
<link rel="stylesheet" href="/plugins/dependency.scanner/dependency-scanner.css?v=<?= $dsV ?>">
<div id="ds-root" class="ds">
  <div class="ds-bar">
    <input type="button" id="ds-scan" value="Scan">
    <label title="Reads config files in each container's appdata folder. Finds database hosts set inside apps (e.g. Nextcloud's config.php). Can wake array disks if appdata is on the array.">
      <input type="checkbox" id="ds-deep"> Also scan appdata config files</label>
    <label title="Looks for open connections between containers this many times, 2 seconds apart, to catch connections that come and go.">
      Live checks <select id="ds-samples">
        <option value="1">1</option><option value="3">3 (4 s)</option><option value="5">5 (8 s)</option><option value="10">10 (18 s)</option>
      </select></label>
    <span id="ds-status" class="ds-status"></span>
  </div>
  <div id="ds-filters" class="ds-bar" hidden>
    <label>Show <select id="ds-min">
      <option value="1">everything</option>
      <option value="2">likely and stronger</option>
      <option value="3">explicit and observed only</option>
    </select></label>
    <label>Container <select id="ds-target"><option value="">all</option></select></label>
    <input type="button" id="ds-download" value="Download JSON">
  </div>
  <div id="ds-result">
    <div class="ds-intro">
      <p>Finds which containers depend on which, so you know what breaks before you stop or change one.
        Click <b>Scan</b> to start. It only reads: it never changes containers or files.</p>
      <p>Each result has a confidence level:</p>
      <ul>
        <li><span class="ds-badge ds-explicit">explicit</span> recorded by Docker: shared network (<code>container:X</code>), links, <code>--volumes-from</code>, Compose <code>depends_on</code>, a <code>docker.sock</code> mount.</li>
        <li><span class="ds-badge ds-observed">observed</span> an open connection seen during the live check.</li>
        <li><span class="ds-badge ds-high">likely</span> a container's name or IP used as a host (e.g. <code>DB_HOSTNAME=immich_postgres</code>), the server's address plus a published port, a reachable Unix socket.</li>
        <li><span class="ds-badge ds-possible">possible</span> a bare word that happens to equal a container name (e.g. <code>CACHE_TYPE=redis</code>). Often not a real dependency.</li>
      </ul>
    </div>
  </div>
  <div class="ds-footer">Dependency Scanner <?= htmlspecialchars($dsVersion) ?> &middot; also available as the <code>dependency-scanner</code> command</div>
</div>
<script src="/plugins/dependency.scanner/dependency-scanner.js?v=<?= $dsV ?>"></script>
