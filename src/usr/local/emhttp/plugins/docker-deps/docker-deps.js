/* docker-deps web page: runs a scan through include/scan.php and renders the result.
 * Every value from the scan is escaped before it is inserted: env values, labels and
 * config lines come from container images and must never become markup. */
(function () {
  'use strict';
  var root = document.getElementById('dd-root');
  if (!root || root.dataset.ready) return;
  root.dataset.ready = '1';

  var RANK = { explicit: 3, observed: 3, high: 2, possible: 1 };
  var LABEL = { explicit: 'explicit', observed: 'observed', high: 'likely', possible: 'possible' };
  var STORE = 'docker-deps.options';
  var EVIDENCE_SHOWN = 4;
  var el = function (id) { return document.getElementById(id); };
  var data = null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

  // ---------- options (kept in this browser only) ----------
  function loadOptions() {
    var o = {};
    try { o = JSON.parse(localStorage.getItem(STORE)) || {}; } catch (e) { o = {}; }
    el('dd-deep').checked = !!o.deep;
    if (o.samples) el('dd-samples').value = String(o.samples);
    if (o.min) el('dd-min').value = String(o.min);
  }
  function saveOptions() {
    try {
      localStorage.setItem(STORE, JSON.stringify({
        deep: el('dd-deep').checked, samples: +el('dd-samples').value, min: +el('dd-min').value
      }));
    } catch (e) { /* private mode: options just are not remembered */ }
  }

  // ---------- scan ----------
  function setStatus(html, isError) {
    var s = el('dd-status');
    s.innerHTML = html;
    s.classList.toggle('dd-error', !!isError);
  }
  function scan() {
    var samples = +el('dd-samples').value || 1;
    var deep = el('dd-deep').checked;
    saveOptions();
    el('dd-scan').disabled = true;
    var wait = (samples - 1) * 2;
    setStatus('<i class="fa fa-spinner fa-spin"></i> Scanning' + (wait ? ' (live check takes about ' + wait + ' s)' : '') +
      (deep ? ', reading appdata config files' : '') + '&hellip;');
    // jQuery POST: Unraid adds the csrf_token to it automatically.
    jQuery.ajax({
      url: '/plugins/docker-deps/include/scan.php', type: 'POST', dataType: 'json', timeout: 0,
      data: { deep: deep ? '1' : '0', samples: samples }
    }).done(function (d) {
      data = d;
      fillTargets();
      el('dd-filters').hidden = false;
      render();
      setStatus('Scanned at ' + esc(new Date().toLocaleTimeString()) + '.');
    }).fail(function (xhr) {
      var msg = (xhr.responseJSON && xhr.responseJSON.error) || xhr.statusText || 'request failed';
      if (xhr.status === 403) msg += ' (reload the page and try again)';
      setStatus('<i class="fa fa-exclamation-triangle"></i> Scan failed: ' + esc(msg), true);
    }).always(function () {
      el('dd-scan').disabled = false;
    });
  }

  // ---------- rendering ----------
  function fillTargets() {
    var sel = el('dd-target');
    var keep = sel.value;
    var names = data.containers.map(function (c) { return c.name; });
    data.edges.forEach(function (e) { if (names.indexOf(e.to) < 0) names.push(e.to); });
    names.sort(function (a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : 1; });
    sel.innerHTML = '<option value="">all</option>' + names.map(function (n) {
      return '<option value="' + esc(n) + '">' + esc(n) + '</option>';
    }).join('');
    sel.value = names.indexOf(keep) >= 0 ? keep : '';
  }

  function stateOf(name) {
    var c = data.containers.filter(function (x) { return x.name === name; })[0];
    if (c) return c.running ? '' : ' <span class="dd-muted">(stopped)</span>';
    return name.indexOf('[host]') === 0 ? '' : ' <span class="dd-warn">(not installed!)</span>';
  }
  function nameLink(name) {
    if (name.indexOf('[host]') === 0) return '<span class="dd-host">' + esc(name) + '</span>';
    return '<a href="#" class="dd-name" data-name="' + esc(name) + '">' + esc(name) + '</a>';
  }
  function badge(conf) {
    return '<span class="dd-badge dd-' + esc(conf) + '">' + esc(LABEL[conf] || conf) + '</span>';
  }
  function evidenceItem(ev) {
    return '<li>' + badge(ev.confidence) + ' <span class="dd-ev">' + esc(ev.text) + '</span>' +
      (ev.note ? '<div class="dd-note"><i class="fa fa-exclamation-triangle"></i> ' + esc(ev.note) + '</div>' : '') + '</li>';
  }
  function edgeRow(e, other) {
    var ev = e.evidence || [];
    var first = ev.slice(0, EVIDENCE_SHOWN).map(evidenceItem).join('');
    var rest = ev.slice(EVIDENCE_SHOWN);
    var more = rest.length ? '<details><summary>' + plural(rest.length, 'more piece', 'more pieces') + ' of evidence</summary><ul>' +
      rest.map(evidenceItem).join('') + '</ul></details>' : '';
    return '<tr><td class="dd-who">' + nameLink(other) + stateOf(other) + '</td><td class="dd-conf">' + badge(e.confidence) +
      '</td><td><ul class="dd-evlist">' + first + '</ul>' + more + '</td></tr>';
  }
  function edgeTable(edges, otherKey) {
    return '<table class="dd-table"><thead><tr><td>Container</td><td>Confidence</td><td>Evidence</td></tr></thead><tbody>' +
      edges.map(function (e) { return edgeRow(e, e[otherKey]); }).join('') + '</tbody></table>';
  }
  function byStrength(a, b) {
    return (RANK[b.confidence] - RANK[a.confidence]) || (a.from + a.to < b.from + b.to ? -1 : 1);
  }

  function sharedHtml(list) {
    if (!list.length) return '';
    return '<h3 class="dd-h">Shared folders <span class="dd-muted">(shared data, not necessarily a startup dependency)</span></h3>' +
      '<table class="dd-table"><thead><tr><td>Folder</td><td>Container</td><td>Access</td><td>Mounted at</td></tr></thead><tbody>' +
      list.map(function (s) {
        return s.users.map(function (u, i) {
          return '<tr>' + (i === 0 ? '<td rowspan="' + s.users.length + '"><code>' + esc(s.path) + '</code>' +
            (s.sockets && s.sockets.length ? '<div class="dd-muted">contains socket: ' + esc(s.sockets.join(', ')) + '</div>' : '') +
            '</td>' : '') + '<td>' + nameLink(u.container) + '</td><td>' + (u.rw ? 'read-write' : 'read-only') +
            '</td><td><code>' + esc(u.at) + '</code></td></tr>';
        }).join('');
      }).join('') + '</tbody></table>';
  }

  function summaryHtml() {
    var lc = data.live_check || {}, ds = data.deep_scan, parts = [];
    if (lc.status === 'done') {
      parts.push('Live check: ' + plural(lc.connections, 'open connection', 'open connections') + ' between containers in ' +
        plural(lc.samples, 'check', 'checks') + ', ' + plural(lc.unix_listeners, 'container Unix socket', 'container Unix sockets') + '.' +
        (lc.samples === 1 ? ' Use more live checks to catch connections that come and go.' : ''));
    } else {
      parts.push('Live check skipped: ' + esc(lc.reason || 'unknown reason') + '.');
    }
    if (ds) {
      parts.push('Config scan: ' + plural(ds.files, 'file', 'files') + ' read' +
        (ds.skipped_large ? ', ' + ds.skipped_large + ' large files skipped' : '') +
        (ds.capped && ds.capped.length ? ', stopped early (3000 files) for ' + esc(ds.capped.join(', ')) : '') + '.');
    } else {
      parts.push('Appdata config files were not scanned. Tick "Also scan appdata config files" to find database hosts set inside apps.');
    }
    return '<div class="dd-summary">' + parts.map(function (p) { return '<p>' + p + '</p>'; }).join('') + '</div>';
  }

  function impactguardHtml() {
    var deps = data.impactguard || [];
    if (!deps.length) return '';
    var json = JSON.stringify({ version: 1, dependencies: deps }, null, 2);
    return '<details class="dd-ig"><summary>ImpactGuard dependencies.json (' + plural(deps.length, 'entry', 'entries') + ')</summary>' +
      '<p>Likely and stronger dependencies between installed containers, in the format the ImpactGuard plugin reads. ' +
      'Review it, then save it yourself as <code>/boot/config/plugins/impactguard/dependencies.json</code>. ' +
      'This plugin never writes that file.</p><textarea readonly rows="12" spellcheck="false">' + esc(json) + '</textarea></details>';
  }

  function render() {
    if (!data) return;
    saveOptions();
    var min = +el('dd-min').value || 1;
    var target = el('dd-target').value;
    var edges = data.edges.filter(function (e) { return RANK[e.confidence] >= min; });
    var html = '';
    if (target) {
      var usedBy = edges.filter(function (e) { return e.to === target; }).sort(byStrength);
      var uses = edges.filter(function (e) { return e.from === target; }).sort(byStrength);
      html += '<h3 class="dd-h">' + esc(target) + stateOf(target) + ' is used by ' + usedBy.length + '</h3>' +
        (usedBy.length ? edgeTable(usedBy, 'from') : '<p class="dd-muted">Nothing found.</p>');
      html += '<h3 class="dd-h">' + esc(target) + ' uses ' + uses.length + '</h3>' +
        (uses.length ? edgeTable(uses, 'to') : '<p class="dd-muted">Nothing found.</p>');
      html += sharedHtml(data.shared_folders.filter(function (s) {
        return s.users.some(function (u) { return u.container === target; });
      }));
    } else {
      var groups = {};
      edges.forEach(function (e) { (groups[e.to] = groups[e.to] || []).push(e); });
      var keys = Object.keys(groups).sort(function (a, b) {
        return (groups[b].length - groups[a].length) || (a.toLowerCase() < b.toLowerCase() ? -1 : 1);
      });
      html += '<p class="dd-count">' + plural(data.containers.length, 'container', 'containers') + ', ' +
        plural(edges.length, 'dependency', 'dependencies') + ' found' + (min > 1 ? ' (weaker matches hidden)' : '') + '.</p>';
      keys.forEach(function (to) {
        html += '<h3 class="dd-h">' + nameLink(to) + stateOf(to) + ' <span class="dd-muted">&larr; used by ' +
          groups[to].length + '</span></h3>' + edgeTable(groups[to].sort(byStrength), 'from');
      });
      if (!keys.length) html += '<p class="dd-muted">No dependencies found.</p>';
      html += sharedHtml(data.shared_folders);
      var involved = {};
      edges.forEach(function (e) { involved[e.from] = involved[e.to] = true; });
      var none = data.containers.filter(function (c) { return !involved[c.name]; }).map(function (c) { return c.name; });
      if (none.length) html += '<p class="dd-muted">No dependencies found for: ' + esc(none.join(', ')) + '</p>';
    }
    html += summaryHtml() + impactguardHtml();
    el('dd-result').innerHTML = html;
  }

  function download() {
    if (!data) return;
    var blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'docker-deps-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.json';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  // ---------- wiring ----------
  loadOptions();
  el('dd-scan').addEventListener('click', scan);
  el('dd-min').addEventListener('change', render);
  el('dd-target').addEventListener('change', render);
  el('dd-download').addEventListener('click', download);
  el('dd-result').addEventListener('click', function (ev) {
    var a = ev.target.closest && ev.target.closest('a.dd-name');
    if (!a) return;
    ev.preventDefault();
    el('dd-target').value = a.getAttribute('data-name');
    render();
    root.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
})();
