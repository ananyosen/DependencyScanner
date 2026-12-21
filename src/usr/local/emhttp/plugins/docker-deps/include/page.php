<?php
// Shared body of DockerDeps.page (Settings > User Utilities) and DockerDepsTab.page (Docker tab).
// Nothing runs on page load: the scan starts only when the user clicks "Scan".
$ddDir = '/usr/local/emhttp/plugins/docker-deps';
$ddVersion = preg_match("/^const VERSION = '([^']+)'/m", (string) @file_get_contents("$ddDir/docker-deps.php"), $ddM) ? $ddM[1] : 'dev';
$ddV = rawurlencode($ddVersion);
?>
<link rel="stylesheet" href="/plugins/docker-deps/docker-deps.css?v=<?= $ddV ?>">
<div id="dd-root" class="dd">
  <div class="dd-bar">
    <input type="button" id="dd-scan" value="Scan">
    <label title="Reads config files in each container's appdata folder. Finds database hosts set inside apps (e.g. Nextcloud's config.php). Can wake array disks if appdata is on the array.">
      <input type="checkbox" id="dd-deep"> Also scan appdata config files</label>
    <label title="Looks for open connections between containers this many times, 2 seconds apart, to catch connections that come and go.">
      Live checks <select id="dd-samples">
        <option value="1">1</option><option value="3">3 (4 s)</option><option value="5">5 (8 s)</option><option value="10">10 (18 s)</option>
      </select></label>
    <span id="dd-status" class="dd-status"></span>
  </div>
  <div id="dd-filters" class="dd-bar" hidden>
    <label>Show <select id="dd-min">
      <option value="1">everything</option>
      <option value="2">likely and stronger</option>
      <option value="3">explicit and observed only</option>
    </select></label>
    <label>Container <select id="dd-target"><option value="">all</option></select></label>
    <input type="button" id="dd-download" value="Download JSON">
  </div>
  <div id="dd-result">
    <div class="dd-intro">
      <p>Finds which containers depend on which, so you know what breaks before you stop or change one.
        Click <b>Scan</b> to start. It only reads: it never changes containers or files.</p>
      <p>Each result has a confidence level:</p>
      <ul>
        <li><span class="dd-badge dd-explicit">explicit</span> recorded by Docker: shared network (<code>container:X</code>), links, <code>--volumes-from</code>, Compose <code>depends_on</code>, a <code>docker.sock</code> mount.</li>
        <li><span class="dd-badge dd-observed">observed</span> an open connection seen during the live check.</li>
        <li><span class="dd-badge dd-high">likely</span> a container's name or IP used as a host (e.g. <code>DB_HOSTNAME=immich_postgres</code>), the server's address plus a published port, a reachable Unix socket.</li>
        <li><span class="dd-badge dd-possible">possible</span> a bare word that happens to equal a container name (e.g. <code>CACHE_TYPE=redis</code>). Often not a real dependency.</li>
      </ul>
    </div>
  </div>
  <div class="dd-footer">docker-deps <?= htmlspecialchars($ddVersion) ?> &middot; also available as the <code>docker-deps</code> command</div>
</div>
<script src="/plugins/docker-deps/docker-deps.js?v=<?= $ddV ?>"></script>
