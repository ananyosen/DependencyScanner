// Every value from the scan comes from container images: escape it before it becomes markup.
(function () {
  'use strict';
  var root = document.getElementById('ds-root');
  if (!root || root.dataset.ready) return;
  root.dataset.ready = '1';

  var STORE = 'dependency-scanner.options', SHOWN = 4;
  var el = function (id) { return document.getElementById(id); };
  var data = null, request = null, timer = null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
  function byName(a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : 1; }

  function loadOptions() {
    var o = {};
    try { o = JSON.parse(localStorage.getItem(STORE)) || {}; } catch (e) {}
    el('ds-deep').checked = !!o.deep;
    if (o.duration && el('ds-duration').querySelector('option[value="' + o.duration + '"]')) el('ds-duration').value = o.duration;
    if (o.custom >= 0) el('ds-custom').value = String(o.custom);
    if (o.min && el('ds-min').querySelector('option[value="' + o.min + '"]')) el('ds-min').value = o.min;
    toggleCustom();
  }
  function saveOptions() {
    try {
      localStorage.setItem(STORE, JSON.stringify({ deep: el('ds-deep').checked, duration: el('ds-duration').value,
        custom: +el('ds-custom').value, min: el('ds-min').value }));
    } catch (e) {}
  }
  function toggleCustom() { el('ds-custom-box').hidden = el('ds-duration').value !== 'custom'; }
  // Seconds of live checking, or -1 if the custom value is not a whole number from 0 to the limit.
  function duration() {
    var v = el('ds-duration').value === 'custom' ? el('ds-custom').value.trim() : el('ds-duration').value;
    return /^\d+$/.test(v) && +v <= +el('ds-custom').max ? +v : -1;
  }
  function clock(s) { return Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2); }
  function setStatus(html, isError) {
    el('ds-status').innerHTML = html;
    el('ds-status').classList.toggle('ds-error', !!isError);
  }

  function running(on) {
    el('ds-scan').hidden = on;
    el('ds-stop').hidden = !on;
    el('ds-duration').disabled = el('ds-custom').disabled = el('ds-deep').disabled = on;
    if (!on) { clearInterval(timer); request = null; }
  }

  function scan() {
    var secs = duration(), deep = el('ds-deep').checked, start = Date.now();
    if (secs < 0) { setStatus('Enter a custom duration from 0 to ' + esc(el('ds-custom').max) + ' seconds.', true); return; }
    saveOptions();
    running(true);
    var tick = function () {
      var t = Math.round((Date.now() - start) / 1000);
      setStatus('<i class="fa fa-spinner fa-spin"></i> Scanning ' + clock(t) + (secs ? ' (watching connections for ' + clock(secs) + ')' : '') +
        (deep ? ', reading appdata config files' : '') + '&hellip;');
    };
    tick();
    timer = setInterval(tick, 1000);
    // A jQuery POST gets Unraid's csrf_token added automatically. Aborting the request stops the scan on the server.
    request = jQuery.ajax({ url: '/plugins/dependency.scanner/include/scan.php', type: 'POST', dataType: 'json', timeout: 0,
      data: { deep: deep ? '1' : '0', duration: secs } });
    request
      .done(function (d) {
        running(false);
        // Once the scan has started, errors arrive as a normal reply with an "error" field.
        if (!d || d.error || !d.edges) return failed((d && d.error) || 'no valid reply');
        data = d;
        fillTargets();
        el('ds-filters').hidden = false;
        render();
        setStatus('Scanned at ' + esc(new Date().toLocaleTimeString()) + '.');
      })
      .fail(function (xhr, textStatus) {
        running(false);
        if (textStatus === 'abort') return setStatus('Scan stopped.');
        // A rejected csrf_token gets an empty reply (or a 403): usually the page is older than the session.
        failed((xhr.responseJSON && xhr.responseJSON.error) ||
          (xhr.status === 403 || textStatus === 'parsererror' ? 'no valid reply; reload the page and try again' : xhr.statusText || 'request failed'));
      });
  }
  function failed(msg) { setStatus('<i class="fa fa-exclamation-triangle"></i> Scan failed: ' + esc(msg), true); }
  function stop() { if (request) request.abort(); }

  function fillTargets() {
    var sel = el('ds-target'), keep = sel.value;
    var names = data.containers.map(function (c) { return c.name; });
    data.edges.forEach(function (e) { if (names.indexOf(e.to) < 0) names.push(e.to); });
    names.sort(byName);
    sel.innerHTML = '<option value="">all</option>' + names.map(function (n) {
      return '<option value="' + esc(n) + '">' + esc(n) + '</option>';
    }).join('');
    sel.value = names.indexOf(keep) >= 0 ? keep : '';
  }

  function stateOf(name) {
    var c = data.containers.filter(function (x) { return x.name === name; })[0];
    if (c) return c.running ? '' : ' <span class="ds-muted">(stopped)</span>';
    return name.indexOf('[host]') === 0 ? '' : ' <span class="ds-warn">(not installed!)</span>';
  }
  function nameLink(name) {
    return name.indexOf('[host]') === 0 ? '<span class="ds-host">' + esc(name) + '</span>'
      : '<a href="#" class="ds-name" data-name="' + esc(name) + '">' + esc(name) + '</a>';
  }
  function badge(conf) { return '<span class="ds-badge ds-' + esc(conf) + '">' + esc(conf) + '</span>'; }
  function evidenceItem(ev) {
    return '<li>' + badge(ev.confidence) + ' <span class="ds-ev">' + esc(ev.text) + '</span>' +
      (ev.note ? '<div class="ds-note"><i class="fa fa-exclamation-triangle"></i> ' + esc(ev.note) + '</div>' : '') + '</li>';
  }
  function edgeTable(edges, otherKey) {
    return '<table class="ds-table"><thead><tr><td>Container</td><td>Confidence</td><td>Evidence</td></tr></thead><tbody>' +
      edges.map(function (e) {
        var ev = e.evidence || [], rest = ev.slice(SHOWN), other = e[otherKey];
        return '<tr><td class="ds-who">' + nameLink(other) + stateOf(other) + '</td><td class="ds-conf">' + badge(e.confidence) +
          '</td><td><ul class="ds-evlist">' + ev.slice(0, SHOWN).map(evidenceItem).join('') + '</ul>' +
          (rest.length ? '<details><summary>' + plural(rest.length, 'more piece', 'more pieces') + ' of evidence</summary><ul>' +
            rest.map(evidenceItem).join('') + '</ul></details>' : '') + '</td></tr>';
      }).join('') + '</tbody></table>';
  }
  // How strong a confidence level is; the scan lists the levels and their order.
  function rank(level) { return data.confidence_levels[level] || 0; }
  function byStrength(a, b) { return (rank(b.confidence) - rank(a.confidence)) || (a.from + a.to < b.from + b.to ? -1 : 1); }

  function sharedHtml(list) {
    if (!list.length) return '';
    return '<h3 class="ds-h">Shared folders <span class="ds-muted">(shared data, not necessarily a startup dependency)</span></h3>' +
      '<table class="ds-table"><thead><tr><td>Folder</td><td>Container</td><td>Access</td><td>Mounted at</td></tr></thead><tbody>' +
      list.map(function (s) {
        return s.users.map(function (u, i) {
          return '<tr>' + (i ? '' : '<td rowspan="' + s.users.length + '"><code>' + esc(s.path) + '</code>' +
            (s.sockets && s.sockets.length ? '<div class="ds-muted">contains socket: ' + esc(s.sockets.join(', ')) + '</div>' : '') + '</td>') +
            '<td>' + nameLink(u.container) + '</td><td>' + (u.rw ? 'read-write' : 'read-only') + '</td><td><code>' + esc(u.at) + '</code></td></tr>';
        }).join('');
      }).join('') + '</tbody></table>';
  }

  function summaryHtml() {
    var lc = data.live_check || {}, ds = data.deep_scan, parts = [];
    parts.push(lc.status === 'done'
      ? 'Live check: ' + plural(lc.connections, 'open connection', 'open connections') + ' between containers in ' +
        plural(lc.samples, 'check', 'checks') + ', ' + plural(lc.unix_listeners, 'container Unix socket', 'container Unix sockets') + '.' +
        (lc.samples === 1 ? ' Watch for longer to catch connections that come and go.' : '')
      : 'Live check skipped: ' + esc(lc.reason || 'unknown reason') + '.');
    parts.push(ds
      ? 'Config scan: ' + plural(ds.files, 'file', 'files') + ' read' +
        (ds.skipped_large ? ', ' + ds.skipped_large + ' large files skipped' : '') +
        (ds.capped && ds.capped.length ? ', stopped early (' + esc(ds.max_files) + ' files) for ' + esc(ds.capped.join(', ')) : '') +
        (ds.unreadable && ds.unreadable.length ? ', could not open ' + esc(ds.unreadable.join(', ')) : '') + '.'
      : 'Appdata config files were not scanned. Tick "Scan appdata config files" to find database hosts set inside apps.');
    return '<div class="ds-summary"><p>' + parts.join('</p><p>') + '</p></div>';
  }

  function render() {
    if (!data) return;
    saveOptions();
    var min = rank(el('ds-min').value), target = el('ds-target').value, html = '';
    var edges = data.edges.filter(function (e) { return rank(e.confidence) >= min; });
    var none = '<p class="ds-muted">Nothing found.</p>';
    if (target) {
      var usedBy = edges.filter(function (e) { return e.to === target; }).sort(byStrength);
      var uses = edges.filter(function (e) { return e.from === target; }).sort(byStrength);
      html += '<h3 class="ds-h">' + esc(target) + stateOf(target) + ' is used by ' + usedBy.length + '</h3>' + (usedBy.length ? edgeTable(usedBy, 'from') : none) +
        '<h3 class="ds-h">' + esc(target) + ' uses ' + uses.length + '</h3>' + (uses.length ? edgeTable(uses, 'to') : none) +
        sharedHtml(data.shared_folders.filter(function (s) { return s.users.some(function (u) { return u.container === target; }); }));
    } else {
      var groups = {}, involved = {};
      edges.forEach(function (e) { (groups[e.to] = groups[e.to] || []).push(e); involved[e.from] = involved[e.to] = true; });
      var keys = Object.keys(groups).sort(function (a, b) { return (groups[b].length - groups[a].length) || byName(a, b); });
      html += '<p class="ds-count">' + plural(data.containers.length, 'container', 'containers') + ', ' +
        plural(edges.length, 'dependency', 'dependencies') + ' found' + (edges.length < data.edges.length ? ' (weaker matches hidden)' : '') + '.</p>';
      keys.forEach(function (to) {
        html += '<h3 class="ds-h">' + nameLink(to) + stateOf(to) + ' <span class="ds-muted">&larr; used by ' + groups[to].length + '</span></h3>' +
          edgeTable(groups[to].sort(byStrength), 'from');
      });
      if (!keys.length) html += '<p class="ds-muted">No dependencies found.</p>';
      html += sharedHtml(data.shared_folders);
      var lonely = data.containers.filter(function (c) { return !involved[c.name]; }).map(function (c) { return c.name; });
      if (lonely.length) html += '<p class="ds-muted">No dependencies found for: ' + esc(lonely.join(', ')) + '</p>';
    }
    el('ds-result').innerHTML = html + summaryHtml();
  }

  function download() {
    if (!data) return;
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
    a.download = 'dependency-scanner-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 60000);   // some browsers read the blob after click() returns
  }

  loadOptions();
  el('ds-scan').addEventListener('click', scan);
  el('ds-stop').addEventListener('click', stop);
  el('ds-duration').addEventListener('change', toggleCustom);
  el('ds-min').addEventListener('change', render);
  el('ds-target').addEventListener('change', render);
  el('ds-download').addEventListener('click', download);
  el('ds-result').addEventListener('click', function (ev) {
    var a = ev.target.closest && ev.target.closest('a.ds-name');
    if (!a) return;
    ev.preventDefault();
    el('ds-target').value = a.getAttribute('data-name');
    render();
    root.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
})();
