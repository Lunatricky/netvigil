const TOKEN = (document.querySelector('meta[name="netvigil-token"]') || {}).content || '';
let STATE = null;
let ACTIVE_SEV = 'ALL';
let PENDING_ACTION = null;
let BUSY_TASK = null;      // client-side label of the tracked long task
let POLL_TIMER = null;
let ELAPSED_TIMER = null;
let LOCAL_START = 0;

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// ---------- Toast stack: every click gets visible feedback ----------
// kind: 'success' | 'info' | 'warn' | 'error'; legacy callers pass (msg, true) for errors.
function showToast(msg, kind) {
  if (kind === true) kind = 'error';
  if (!kind || kind === false) kind = 'success';
  const stack = document.getElementById('toastStack');
  if (!stack) { console.log('[netvigil]', kind, msg); return; }
  const el = document.createElement('div');
  el.className = 'toast-item toast-' + kind;
  el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  const icon = { success: '✔', info: 'ℹ', warn: '⚠', error: '✖' }[kind] || '';
  el.innerHTML = '<span class="toast-icon">' + icon + '</span><span class="toast-msg"></span><button class="toast-close" aria-label="Close">×</button>';
  el.querySelector('.toast-msg').textContent = msg;
  const close = () => { el.classList.add('toast-out'); setTimeout(() => el.remove(), 250); };
  el.querySelector('.toast-close').addEventListener('click', close);
  stack.appendChild(el);
  while (stack.children.length > 6) stack.firstChild.remove();
  setTimeout(close, kind === 'error' ? 9000 : 5000);
}

// Surface every uncaught JS error / rejected promise instead of failing silently.
window.addEventListener('error', ev => {
  showToast('UI error: ' + (ev.message || ev.error || 'unknown'), 'error');
  setBanner('error', 'UI error', String(ev.message || ev.error || 'unknown'));
});
window.addEventListener('unhandledrejection', ev => {
  const m = (ev.reason && ev.reason.message) || String(ev.reason);
  showToast('Request failed: ' + m, 'error');
  setBanner('error', 'Request failed', m);
});

async function apiPost(url, body) {
  let res;
  try {
    res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Netvigil-Token': TOKEN },
      body: JSON.stringify(body || {})
    });
  } catch (e) {
    throw new Error('Cannot reach netvigil ui server (' + e.message + '). Is it still running?');
  }
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { data = { error: text.slice(0, 200) || ('HTTP ' + res.status) }; }
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

async function refresh() {
  const res = await fetch('/api/status', { cache: 'no-store' });
  if (!res.ok) throw new Error('GET /api/status failed: HTTP ' + res.status);
  STATE = await res.json();
  try { renderAll(); } catch (e) { showToast('Render error: ' + e.message, 'error'); console.error(e); }
  renderActivity(STATE.active_task, STATE.recent_activity);
  renderAdmin();
}

function renderAll() {
  if (!STATE) return;
  document.getElementById('verPill').textContent = 'v' + STATE.version;
  document.getElementById('hostMeta').textContent = STATE.hostname + ' · ' + STATE.data_dir;
  renderSummary();
  renderFindings();
  renderSockets();
  renderLAN();
  renderWatchdog();
  renderTrust();
}

function renderSummary() {
  const s = (STATE.report && STATE.report.summary) || { max_risk:0, critical:0, high:0, medium:0, low:0, info:0, allowlisted:0 };
  document.getElementById('summaryCards').innerHTML =
    '<div class="card card-click" title="Highest risk score of any finding (0–100). Click to jump to the top finding." onclick="jumpToTopFinding()"><div class="num">' + s.max_risk + '<span class="muted small"> / 100</span></div><div class="lbl">Max Risk ↗</div></div>' +
    '<div class="card c-critical"><div class="num">' + s.critical + '</div><div class="lbl">Critical</div></div>' +
    '<div class="card c-high"><div class="num">' + s.high + '</div><div class="lbl">High</div></div>' +
    '<div class="card c-medium"><div class="num">' + s.medium + '</div><div class="lbl">Medium</div></div>' +
    '<div class="card c-low"><div class="num">' + s.low + '</div><div class="lbl">Low</div></div>' +
    '<div class="card"><div class="num">' + s.allowlisted + '</div><div class="lbl">Allowlisted</div></div>';

  const warns = (STATE.report && STATE.report.warnings) || [];
  const wb = document.getElementById('warningsBox');
  if (warns.length) {
    wb.innerHTML = '<strong>Warnings:</strong><ul>' + warns.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul>';
    wb.classList.remove('hidden');
  } else {
    wb.classList.add('hidden');
  }
}

function parentFolder(p) {
  if (!p) return '';
  const norm = p.replace(/\\/g, '/');
  const idx = norm.lastIndexOf('/');
  return idx > 0 ? norm.slice(0, idx) : '';
}


function sigBadge(p) {
  const st = p.signature_status || '';
  if (!st) return '';
  if (/^valid$/i.test(st)) return '<span class="badge sig-ok">Signed · ' + esc(p.publisher || 'verified publisher') + '</span>';
  if (/notsigned/i.test(st)) return '<span class="badge sig-warn">Unsigned</span>';
  if (/hashmismatch|nottrusted|incompatible|notsupported/i.test(st)) return '<span class="badge sig-bad">Invalid Signature (' + esc(st) + ')</span>';
  return '<span class="badge sig-warn">Signature: ' + esc(st) + '</span>';
}
function kvRow(label, val, mono) { return val ? '<div class="kv' + (mono ? ' mono' : '') + '"><span>' + label + ':</span> ' + val + '</div>' : ''; }
function fmtWhen(at, age) { if (!at) return ''; let d = at; try { d = new Date(at).toLocaleString(); } catch (e) {} return esc(d) + (age ? ' <span class="muted">(' + esc(age) + ')</span>' : ''); }
function whereItCameFrom(f, p, t, motwHtml) {
  const rows = [
    sigBadge(p) ? '<div class="kv">' + sigBadge(p) + (p.signed_at ? ' <span class="muted">timestamped ' + esc(new Date(p.signed_at).toLocaleDateString()) + '</span>' : '') + '</div>' : '',
    kvRow('Service', p.service_display_name ? esc(p.service_display_name) + (p.service_description ? ' — <span class="muted">' + esc(p.service_description) + '</span>' : '') + (p.service_start_mode ? ' <span class="badge b-tag">' + esc(p.service_start_mode) + '</span>' : '') : ''),
    kvRow('Description', esc(p.file_description || '')),
    kvRow('Product', esc([p.product_name, p.file_version].filter(Boolean).join(' · '))),
    kvRow('Vendor', esc(p.vendor || '')),
    kvRow('Installed / Created', fmtWhen(p.file_created_at, p.file_created_age)),
    kvRow('Built / Modified', fmtWhen(p.file_modified_at, p.file_modified_age)),
    kvRow('Origin Location', esc(p.origin_location || '')),
    motwHtml,
    kvRow('Persistence', p.persistence_triggers && p.persistence_triggers.length ? esc(p.persistence_triggers.join('; ')) : '', true),
    kvRow('Signer / Package', esc(p.package_or_signer || '')),
    kvRow('Threat Intel', p.intel_feed ? esc(p.intel_feed + ' (' + (p.intel_indicator || '') + ')') : ''),
    kvRow('MAC / Vendor', p.mac ? esc(p.mac + (p.oui_vendor ? ' (' + p.oui_vendor + ')' : '')) : '', true),
    kvRow('Reverse DNS', esc(p.reverse_dns || ''), true),
    kvRow('Banner', esc(p.banner || ''), true),
    t.sha256 ? '<div class="kv mono"><span>SHA-256:</span> ' + esc(t.sha256) + ' <a href="https://www.virustotal.com/gui/file/' + encodeURIComponent(t.sha256) + '" target="_blank" rel="noopener">VirusTotal ↗</a></div>' : ''
  ].filter(Boolean);
  let note = p.origin_note || '';
  if (!note && rows.length === 0) {
    note = f.category === 'lan' || t.ip ? 'Remote device on your network — NetVigil can only see what it exposes (ports, banner, MAC vendor).' : 'No binary metadata available for this item — run NetVigil as Administrator for full path, signature, and hash.';
  }
  return '<div class="box"><h4>Where It Came From</h4>' + rows.join('') + (note ? '<div class="kv origin-note">ℹ ' + esc(note) + '</div>' : '') + '</div>';
}

function renderFindings() {
  const list = (STATE.report && STATE.report.findings) || [];
  const q = (document.getElementById('findingSearch').value || '').toLowerCase().trim();
  const incAllow = document.getElementById('showAllowCb').checked;
  renderFindingChips(list);
  const filtered = list.filter(f => {
    if (f.allowlisted && !incAllow) return false;
    if (ACTIVE_SEV !== 'ALL' && f.severity !== ACTIVE_SEV) return false;
    if (!findingChipFilter(f)) return false;
    if (q && !JSON.stringify(f).toLowerCase().includes(q)) return false;
    return true;
  });

  const box = document.getElementById('findingsContainer');
  if (!filtered.length) {
    box.innerHTML = '<div class="empty">' + (list.length ? 'No findings match the current filter.' : 'No scan data yet — click <strong>Scan Local</strong> or <strong>Scan LAN</strong> above.') + '</div>';
    return;
  }

  box.innerHTML = filtered.map((f, idx) => {
    const p = f.provenance || {};
    const t = f.target || {};
    const sevCls = 'b-' + (f.severity || 'info').toLowerCase();
    const scopeBadge = p.bind_scope === 'lan-exposed' ? '<span class="badge b-lan">LAN-EXPOSED</span>' :
                       p.bind_scope === 'loopback' ? '<span class="badge b-loop">LOOPBACK</span>' : '';
    const ancHtml = (p.ancestry && p.ancestry.length)
      ? '<div class="ancestry">' + p.ancestry.map(a => '<span class="anc-node">' + esc(a.name) + ' (' + a.pid + ')</span>').join(' → ') + '</div>'
      : '';
    const motwHtml = p.motw
      ? '<div class="kv"><span>MOTW Zone:</span> ' + esc(p.motw.zone_id + ' (' + p.motw.zone_name + ')') + '</div>' +
        (p.motw.host_url ? '<div class="kv mono"><span>Download URL:</span> ' + esc(p.motw.host_url) + '</div>' : '') +
        (p.motw.referrer_url ? '<div class="kv mono"><span>Referrer:</span> ' + esc(p.motw.referrer_url) + '</div>' : '')
      : '';

    const actions = [];
    const osCtrlId = findingOSControlID(f);
    if (osCtrlId) actions.push('<button class="btn btn-primary btn-sm" onclick="manageOSControl(\'' + esc(osCtrlId) + '\')">Manage in OS Controls</button>');
    if (t.sha256 && t.path && !f.allowlisted) {
      actions.push('<button class="btn btn-sm" onclick="trustBinary(' + idx + ', this)">Trust (Pin SHA-256)</button>');
    }
    if (t.path && parentFolder(t.path)) {
      actions.push('<button class="btn btn-sm" onclick="trustParentDir(' + idx + ', this)">Trust Parent Dev Folder</button>');
    }
    const isFrozen = t.pid > 4 && Array.isArray(STATE.suspended_pids) && STATE.suspended_pids.includes(t.pid);
    if (t.pid > 4 && !p.is_verified_os) {
      if (isFrozen) {
        actions.push('<button class="btn btn-primary btn-sm" onclick="resumeProcess(' + t.pid + ', this)">▶ Resume Process</button>');
      } else {
        actions.push('<button class="btn btn-sm btn-freeze"' +
          (adminNeeded() ? ' title="Requires Administrator — freezes all threads of this process (reversible)"' : ' title="Suspend all threads of this process while you inspect it (reversible)"') +
          ' onclick="suspendProcess(' + t.pid + ', ' + esc(JSON.stringify(t.process_name || 'process')) + ', this)">❄ Freeze Process' +
          (adminNeeded() ? ' <span class="admin-req">🛡</span>' : '') +
          '</button>');
      }
    }
    if (t.pid > 1) {
      actions.push('<button class="btn btn-sm btn-danger" onclick="promptKill(' + idx + ')">Kill Process</button>');
    }
    if (t.ip && t.ip !== '0.0.0.0' && t.ip !== '::' && t.ip !== '127.0.0.1') {
      actions.push('<button class="btn btn-sm btn-danger" onclick="promptBlockIP(\'' + esc(t.ip) + '\', this)">Block IP</button>');
    }
    if (t.port > 0) {
      actions.push('<button class="btn btn-sm btn-danger" onclick="promptBlockPort(' + t.port + ',\'' + esc(t.protocol || 'tcp') + '\', this)">Block Port</button>');
    }
    if (p.remediation_cmds && p.remediation_cmds.length) {
      actions.push('<button class="btn btn-sm" onclick="copyCmds(' + idx + ')">Copy Commands</button>');
    }
    if (t.sha256) {
      actions.push('<a class="ext" target="_blank" rel="noopener" href="https://www.virustotal.com/gui/file/' + esc(t.sha256) + '">VirusTotal Hash ↗</a>');
    }
    if (t.ip && t.ip !== '0.0.0.0' && t.ip !== '::') {
      actions.push('<a class="ext" target="_blank" rel="noopener" href="https://www.abuseipdb.com/check/' + esc(t.ip) + '">AbuseIPDB ↗</a>');
    }

    return '<div class="finding open' + (f.allowlisted ? ' allowlisted' : '') + '">' +
      '<div class="f-head" onclick="this.parentElement.classList.toggle(\'open\')">' +
        '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
          '<span class="badge ' + sevCls + '">' + esc(f.severity) + ' · ' + f.score + '</span>' +
          (isFrozen ? '<span class="badge frozen-pill">❄ FROZEN</span>' : '') +
          '<span class="badge b-tag">' + esc(f.category) + '</span>' +
          scopeBadge +
          (f.allowlisted ? '<span class="badge b-tag">ALLOWLISTED</span>' : '') +
          '<strong>' + esc(f.title) + '</strong>' +
        '</div>' +
      '</div>' +
      '<div class="f-body">' +
        '<div class="muted">' + esc(f.summary) + '</div>' +
        (f.category === 'process' && t.cmdline ? '<div class="cmdline-callout mono"><strong>Command Line:</strong> ' + esc(t.cmdline) + '</div>' : '') +
        '<ul>' + (f.reasons || []).map(r => '<li class="muted">' + esc(r) + '</li>').join('') + '</ul>' +
        '<div class="grid2">' +
          '<div class="box"><h4>Who Opened It</h4>' +
            (t.pid ? '<div class="kv"><span>Process:</span> ' + esc(t.process_name) + ' (PID ' + t.pid + ')</div>' : '') +
            (p.user ? '<div class="kv"><span>User:</span> ' + esc(p.user) + '</div>' : '') +
            (p.service ? '<div class="kv"><span>Service:</span> ' + esc(p.service) + '</div>' : '') +
            (p.bind_scope ? '<div class="kv"><span>Bind Scope:</span> ' + esc(p.bind_scope) + '</div>' : '') +
            (p.start_time ? '<div class="kv"><span>Started:</span> ' + esc(p.start_time) + (p.uptime ? ' (uptime ' + esc(p.uptime) + ')' : '') + '</div>' : '') +
            (p.launch_context ? '<div class="kv"><span>Launch Context:</span> ' + esc(p.launch_context) + '</div>' : '') +
            ancHtml +
            (p.remote_peers && p.remote_peers.length ? '<div class="kv mono"><span>Remote Peers:</span> ' + esc(p.remote_peers.join(', ')) + '</div>' : '') +
            (t.path ? '<div class="kv mono"><span>Path:</span> ' + esc(t.path) + '</div>' : '') +
            (t.cmdline ? '<div class="kv mono"><span>CmdLine:</span> ' + esc(t.cmdline) + '</div>' : '') +
          '</div>' +
          whereItCameFrom(f, p, t, motwHtml) +
        '</div>' +
        '<div class="action-row">' + actions.join('') + '</div>' +
      '</div></div>';
  }).join('');
  window._filteredFindings = filtered;
  decorateAdmin();
}


function renderLAN() {
  const tbody = document.querySelector('#lanTable tbody');
  const hosts = (STATE.network && STATE.network.hosts) || [];
  if (!hosts.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">No LAN devices scanned yet — click Scan LAN.</td></tr>';
    return;
  }
  tbody.innerHTML = hosts.map(h => {
    const ports = (h.ports || []).map(p => '<span class="badge b-tag" style="margin:2px">' + p.port + '/' + esc(p.service) + (p.banner ? ' · ' + esc(p.banner.slice(0, 40)) : '') + '</span>').join(' ');
    return '<tr><td class="mono">' + esc(h.ip) + '</td><td class="mono">' + esc(h.hostname || '-') + '</td><td class="mono">' + esc(h.mac || '-') + '</td><td>' + esc(h.vendor || '-') + '</td><td>' + (ports || '<span class="muted">none</span>') + '</td></tr>';
  }).join('');
}

function renderWatchdog() {
  const w = STATE.watchdog || {};
  const badge = document.getElementById('wdBadge');
  if (w.unacked_alerts > 0) {
    badge.textContent = w.unacked_alerts;
    badge.classList.remove('hidden');
  } else {
    badge.classList.add('hidden');
  }
  document.getElementById('wdStatusText').textContent =
    'Status: ' + (w.running ? 'RUNNING' : 'STOPPED') +
    ' · Mode: ' + (w.mode || 'local') +
    ' · Interval: ' + Math.round((w.interval_sec || 900) / 60) + 'm' +
    ' · Runs: ' + (w.total_runs || 0) +
    (w.last_run ? ' · Last run: ' + w.last_run : '');

  const alerts = STATE.alerts || [];
  const box = document.getElementById('alertsContainer');
  if (!alerts.length) {
    box.innerHTML = '<div class="empty">No watchdog alerts recorded yet. Click <strong>Check Now</strong> or <strong>Start Watchdog</strong>.</div>';
    return;
  }
  box.innerHTML = alerts.map(a => {
    const sevCls = 'b-' + (a.severity || 'info').toLowerCase();
    return '<div class="list-item" style="opacity:' + (a.acknowledged ? '0.55' : '1') + '">' +
      '<div>' +
        '<span class="badge ' + sevCls + '">' + esc(a.severity) + '</span> ' +
        '<strong>' + esc(a.title) + '</strong> ' +
        '<span class="muted">' + esc(a.timestamp) + '</span>' +
        '<div class="muted">' + esc(a.summary) + '</div>' +
      '</div>' +
      (a.acknowledged ? '<span class="badge b-tag">ACKED</span>' : '<button class="btn btn-sm" onclick="ackAlert(\'' + esc(a.id) + '\', this)">Acknowledge</button>') +
    '</div>';
  }).join('');
}

function renderTrust() {
  const al = STATE.allowlist || { entries: [], trusted_dirs: [] };
  const tdEl = document.getElementById('trustedDirsList');
  const dirs = al.trusted_dirs || [];
  tdEl.innerHTML = dirs.length ? dirs.map(d =>
    '<div class="list-item"><div><div class="mono">' + esc(d.path) + '</div><div class="muted">' + esc(d.reason || '') + '</div></div>' +
    '<button class="btn btn-sm btn-danger" onclick="removeTrustedDir(' + esc(JSON.stringify(d.path)) + ', this)">Remove</button></div>'
  ).join('') : '<div class="muted">No trusted dev folders configured.</div>';

  const alEl = document.getElementById('allowlistList');
  const entries = al.entries || [];
  alEl.innerHTML = entries.length ? entries.map(e =>
    '<div class="list-item"><div><div class="mono">' + esc(e.path) + '</div><div class="muted mono">' + esc(e.sha256.slice(0, 20)) + '... ' + esc(e.note || '') + '</div></div>' +
    '<button class="btn btn-sm btn-danger" onclick="removeAllowlist(\'' + esc(e.id) + '\', this)">Remove</button></div>'
  ).join('') : '<div class="muted">No SHA-256 allowlist pins yet.</div>';
}


// ---------- Live activity banner + progress bar ----------
function fmtSecs(ms) { return (ms / 1000).toFixed(1) + 's'; }

function setBanner(state, title, stage, percent, elapsedMs) {
  const b = document.getElementById('activityBanner');
  if (!b) return;
  b.className = 'activity-banner ' + state;
  document.getElementById('actTitle').textContent = title || '';
  document.getElementById('actStage').textContent = stage || '';
  const bar = document.getElementById('actBar');
  const pct = document.getElementById('actPct');
  if (percent == null) { bar.classList.add('indeterminate'); bar.style.width = '100%'; pct.textContent = ''; }
  else { bar.classList.remove('indeterminate'); bar.style.width = Math.max(2, Math.min(100, percent)) + '%'; pct.textContent = Math.round(percent) + '%'; }
  document.getElementById('actElapsed').textContent = elapsedMs != null ? fmtSecs(elapsedMs) : '';
  if (state !== 'running') {
    clearTimeout(window._bannerHide);
    window._bannerHide = setTimeout(() => { if (!BUSY_TASK) b.className = 'activity-banner hidden'; }, state === 'error' ? 12000 : 4000);
  }
}

function renderActivity(task, recent) {
  if (task && task.running) {
    setBanner('running', task.name, task.stage + (task.detail ? ' — ' + task.detail : ''), task.indeterminate ? null : task.percent, task.elapsed_ms);
  }
  const list = document.getElementById('recentList');
  const last = document.getElementById('recentLast');
  if (!list || !recent) return;
  if (!recent.length) { last.textContent = 'No actions yet'; list.innerHTML = ''; return; }
  const line = e => (e.ok ? '✔ ' : '✖ ') + e.name + (e.ok ? ' finished' : ' failed') + ' in ' + fmtSecs(e.duration_ms) + ' — ' + e.detail;
  last.textContent = line(recent[0]) + ' · ' + new Date(recent[0].finished_at).toLocaleTimeString();
  list.innerHTML = recent.map(e => '<li class="' + (e.ok ? 'ok' : 'bad') + '"><span class="muted">' + esc(new Date(e.finished_at).toLocaleTimeString()) + '</span> ' + esc(line(e)) + '</li>').join('');
}

async function pollActivity() {
  try {
    const res = await fetch('/api/activity', { cache: 'no-store' });
    const a = await res.json();
    if (a.active_task && a.active_task.running) renderActivity(a.active_task, a.recent_activity);
    else if (BUSY_TASK) setBanner('running', BUSY_TASK, 'Finishing…', null, performance.now() - LOCAL_START);
  } catch (e) { /* the main request reports connection errors */ }
}

// runAction: spinner + disabled button + banner + toast for ANY click.
// opts.tracked => long server task, poll /api/activity every 400 ms.
async function runAction(btn, busyLabel, fn, opts) {
  opts = opts || {};
  if (btn && btn.disabled) return;
  const orig = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.classList.add('busy'); btn.innerHTML = '<span class="spinner"></span>' + esc(busyLabel); }
  LOCAL_START = performance.now();
  if (opts.tracked) {
    BUSY_TASK = opts.title || busyLabel;
    document.querySelectorAll('[data-long]').forEach(b => { if (b !== btn) b.disabled = true; });
    setBanner('running', BUSY_TASK, 'Starting…', null, 0);
    showToast(BUSY_TASK + ' started — progress is shown in the bar at the top', 'info');
    clearInterval(POLL_TIMER); clearInterval(ELAPSED_TIMER);
    POLL_TIMER = setInterval(pollActivity, 400);
    ELAPSED_TIMER = setInterval(() => { const el = document.getElementById('actElapsed'); if (el && BUSY_TASK) el.textContent = fmtSecs(performance.now() - LOCAL_START); }, 100);
  }
  try {
    const msg = await fn();
    const secs = fmtSecs(performance.now() - LOCAL_START);
    if (opts.tracked) setBanner('done', BUSY_TASK + ' finished in ' + secs, msg || 'Done', 100, performance.now() - LOCAL_START);
    if (msg !== false) showToast((msg || 'Done') + (opts.tracked ? ' (' + secs + ')' : ''), opts.warn ? 'warn' : 'success');
  } catch (e) {
    if (opts.tracked) setBanner('error', (BUSY_TASK || busyLabel) + ' failed', e.message, 100, performance.now() - LOCAL_START);
    showToast(adminHint(e.message), 'error');
  } finally {
    if (opts.tracked) {
      clearInterval(POLL_TIMER); clearInterval(ELAPSED_TIMER); BUSY_TASK = null;
      document.querySelectorAll('[data-long]').forEach(b => { if (!b.classList.contains('busy')) b.disabled = false; });
    }
    if (btn) { btn.disabled = false; btn.classList.remove('busy'); btn.innerHTML = orig; }
    try { await refresh(); } catch (e) { showToast(e.message, 'error'); }
  }
}

function openModal(title, msg, cmd, fn) {
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalMsg').textContent = msg;
  document.getElementById('modalCmd').textContent = cmd;
  PENDING_ACTION = fn;
  document.getElementById('confirmModal').classList.remove('hidden');
}

function closeModal() {
  document.getElementById('confirmModal').classList.add('hidden');
  PENDING_ACTION = null;
}

function copyToClipboard(txt) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(txt).then(() => showToast('Copied to clipboard'), e => showToast('Copy failed: ' + e.message, 'error'));
  }
  const ta = document.createElement('textarea');
  ta.value = txt; document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); showToast('Copied to clipboard'); } catch (e) { showToast('Copy failed: ' + e.message, 'error'); }
  ta.remove();
}
window.copyText = copyToClipboard;
window.copyCmds = function(idx) {
  const f = window._filteredFindings[idx];
  copyToClipboard(((f.provenance && f.provenance.remediation_cmds) || []).join('\n'));
};

window.trustBinary = function(idx, btn) {
  const f = window._filteredFindings[idx];
  return runAction(btn, 'Pinning…', async () => {
    await apiPost('/api/allowlist/add', { sha256: f.target.sha256, path: f.target.path, signer: f.target.signer || '', note: 'Trusted from UI' });
    return 'Pinned SHA-256 allowlist entry for ' + f.target.process_name;
  });
};

window.trustParentDir = function(idx, btn) {
  const f = window._filteredFindings[idx];
  const dir = parentFolder(f.target.path);
  return runAction(btn, 'Adding…', async () => {
    await apiPost('/api/trusted-dirs/add', { path: dir, reason: 'Added from finding ' + f.target.process_name });
    return 'Added trusted dev folder: ' + dir;
  });
};

window.promptKill = function(idx) {
  const f = window._filteredFindings[idx];
  const cmd = (f.provenance && f.provenance.remediation_cmds && f.provenance.remediation_cmds[0]) || ('kill PID ' + f.target.pid);
  openModal('Kill Process ' + f.target.process_name + ' (PID ' + f.target.pid + ')?',
    'netvigil will verify that PID ' + f.target.pid + ' still matches ' + (f.target.path || 'the target binary') + ' before terminating.',
    cmd,
    async () => {
      const res = await apiPost('/api/action/kill', { pid: f.target.pid, path: f.target.path || '' });
      if (!res.ok) throw new Error(adminHint(res.message + (res.needs_elevation ? ' (requires Administrator) — command: ' + res.command : '')));
      return res.message;
    });
};

window.promptBlockIP = function(ip, btn) {
  return runAction(btn, 'Preparing…', async () => {
    const prev = await apiPost('/api/action/block-ip', { ip, preview: true });
    openModal('Block Remote IP ' + ip + '?', 'This will add an outbound OS firewall block rule using the command below:', prev.command,
      async () => {
        const res = await apiPost('/api/action/block-ip', { ip, preview: false });
        if (!res.ok) throw new Error(adminHint(res.message + (res.needs_elevation ? ' (requires Administrator) — command: ' + res.command : '')));
        return res.message;
      });
    return false;
  });
};

window.promptBlockPort = function(port, proto, btn) {
  return runAction(btn, 'Preparing…', async () => {
    const prev = await apiPost('/api/action/block-port', { port, protocol: proto, preview: true });
    openModal('Block Local Port ' + port + '/' + proto + '?', 'This will add an inbound OS firewall block rule using the command below:', prev.command,
      async () => {
        const res = await apiPost('/api/action/block-port', { port, protocol: proto, preview: false });
        if (!res.ok) throw new Error(adminHint(res.message + (res.needs_elevation ? ' (requires Administrator) — command: ' + res.command : '')));
        return res.message;
      });
    return false;
  });
};

window.ackAlert = function(id, btn) {
  return runAction(btn, 'Acknowledging…', async () => { await apiPost('/api/watchdog/ack', { id }); return 'Alert acknowledged'; });
};

window.removeTrustedDir = function(p, btn) {
  return runAction(btn, 'Removing…', async () => { await apiPost('/api/trusted-dirs/remove', { path: p }); return 'Removed trusted folder: ' + p; });
};

window.removeAllowlist = function(id, btn) {
  return runAction(btn, 'Removing…', async () => { await apiPost('/api/allowlist/remove', { id }); return 'Removed allowlist entry ' + id; });
};

// ---------- Wire up UI events ----------
function on(id, fn) {
  const el = document.getElementById(id);
  if (!el) { showToast('UI wiring error: missing #' + id, 'error'); return; }
  el.addEventListener('click', ev => fn(el, ev));
}

document.querySelectorAll('.tab').forEach(btn => btn.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(x => x.classList.add('hidden'));
  btn.classList.add('active');
  document.getElementById('tab-' + btn.dataset.tab).classList.remove('hidden');
}));

document.querySelectorAll('.sev-btn').forEach(btn => btn.addEventListener('click', () => {
  document.querySelectorAll('.sev-btn').forEach(x => x.classList.remove('active'));
  btn.classList.add('active');
  ACTIVE_SEV = btn.dataset.sev;
  renderFindings();
}));

document.getElementById('findingSearch').addEventListener('input', renderFindings);
document.getElementById('showAllowCb').addEventListener('change', renderFindings);
document.getElementById('portSearch').addEventListener('input', renderSockets);
document.getElementById('onlyListenCb').addEventListener('change', renderSockets);
document.getElementById('onlyLanCb').addEventListener('change', renderSockets);

document.getElementById('modalCancel').addEventListener('click', () => { closeModal(); showToast('Cancelled', 'info'); });
on('modalConfirm', btn => {
  const fn = PENDING_ACTION;
  closeModal();
  if (fn) runAction(null, '', fn);
});

on('btnScanLocal', btn => runAction(btn, 'Scanning…', async () => {
  const r = await apiPost('/api/scan/local');
  const s = (r.report && r.report.summary) || {};
  return 'Local scan finished — ' + (s.total != null ? s.total : ((r.report && r.report.findings) || []).length) + ' finding(s)';
}, { tracked: true, title: 'Local scan' }));

on('btnScanNet', btn => runAction(btn, 'Scanning…', async () => {
  const r = await apiPost('/api/scan/net', { cidr: document.getElementById('netCidrInput').value, ports: document.getElementById('netPortsSelect').value });
  const hosts = (r.report && r.report.network && r.report.network.hosts) || [];
  return 'LAN scan finished' + (hosts.length ? ' — ' + hosts.length + ' device(s)' : '');
}, { tracked: true, title: 'Network scan' }));
on('btnScanNetCustom', () => document.getElementById('btnScanNet').click());

on('btnUpdateIntel', btn => runAction(btn, 'Updating…', async () => {
  const r = await apiPost('/api/intel/update');
  if (!r.ok) throw new Error('Threat feed update partial/failed: ' + r.error);
  return 'Threat intel updated (' + ((r.meta && r.meta.feeds) || []).length + ' feeds)';
}, { tracked: true, title: 'Update threat feeds' }));

on('btnSaveBase', btn => runAction(btn, 'Saving…', async () => {
  const r = await apiPost('/api/baseline/save', { mode: 'local' }); return 'Saved baseline: ' + r.path;
}));
on('btnDiffBase', btn => runAction(btn, 'Comparing…', async () => {
  const r = await apiPost('/api/baseline/diff', { mode: 'local' }); return 'Baseline diff found ' + r.diff_count + ' change(s)';
}));
on('btnWdStart', btn => runAction(btn, 'Starting…', async () => {
  await apiPost('/api/watchdog/start', {
    mode: document.getElementById('wdMode').value,
    interval_min: parseInt(document.getElementById('wdInterval').value, 10),
    cidr: document.getElementById('netCidrInput').value,
    notify: document.getElementById('wdNotify').checked
  });
  return 'Watchdog started';
}));
on('btnWdStop', btn => runAction(btn, 'Stopping…', async () => { await apiPost('/api/watchdog/stop'); return 'Watchdog stopped'; }));
on('btnWdTick', btn => runAction(btn, 'Checking…', async () => {
  const r = await apiPost('/api/watchdog/tick');
  return 'Watchdog check complete: ' + ((r.tick && r.tick.new_alerts) || []).length + ' new alert(s)';
}, { tracked: true, title: 'Watchdog check' }));
on('btnWdAccept', btn => runAction(btn, 'Accepting…', async () => { await apiPost('/api/watchdog/accept-baseline'); return 'Accepted current state into watchdog baseline'; }));
on('btnWdAckAll', btn => runAction(btn, 'Acknowledging…', async () => { await apiPost('/api/watchdog/ack', { id: 'all' }); return 'All alerts acknowledged'; }));
on('btnAddTrustedDir', btn => runAction(btn, 'Adding…', async () => {
  const p = document.getElementById('tdPathInput').value.trim();
  if (!p) throw new Error('Enter a folder path first');
  await apiPost('/api/trusted-dirs/add', { path: p, reason: document.getElementById('tdReasonInput').value });
  document.getElementById('tdPathInput').value = '';
  document.getElementById('tdReasonInput').value = '';
  return 'Added trusted dev folder: ' + p;
}));
document.querySelectorAll('a[href^="/api/export/"]').forEach(a => a.addEventListener('click', () => showToast('Downloading ' + a.textContent.trim() + '…', 'info')));
on('recentToggle', () => document.getElementById('recentPanel').classList.toggle('open'));


// ---------- Administrator awareness ----------
function adminNeeded() { return STATE && STATE.is_admin === false; }
function renderAdmin() {
  const b = document.getElementById('adminBanner');
  if (!b || !STATE) return;
  const dismissed = sessionStorage.getItem('nv_admin_dismissed') === '1';
  b.classList.toggle('hidden', !adminNeeded() || dismissed);
  const c = document.getElementById('adminCmd');
  if (c) c.textContent = STATE.admin_command || '';
  decorateAdmin();
}
function decorateAdmin() {
  if (!adminNeeded()) return;
  document.querySelectorAll('button.btn-danger').forEach(btn => {
    if (/Kill|Block/.test(btn.textContent) && !btn.dataset.adminNote) {
      btn.dataset.adminNote = '1';
      btn.title = 'Requires Administrator — NetVigil is not running elevated';
      btn.insertAdjacentHTML('beforeend', ' <span class="admin-req">🛡</span>');
    }
  });
}
function adminHint(msg) {
  if (adminNeeded() && /denied|elevat|admin|privilege|permission|not permitted|requires/i.test(msg)) {
    return msg + ' — Run NetVigil as Administrator: click "Copy Admin Command" in the yellow banner at the top.';
  }
  return msg;
}
on('btnCopyAdmin', () => copyToClipboard((STATE && STATE.admin_command) || ''));
on('btnDismissAdmin', () => { sessionStorage.setItem('nv_admin_dismissed', '1'); document.getElementById('adminBanner').classList.add('hidden'); showToast('Hidden for this session', 'info'); });
window.jumpToTopFinding = function() {
  document.querySelector('.tab[data-tab="overview"]').click();
  document.querySelectorAll('.sev-btn').forEach(x => x.classList.toggle('active', x.dataset.sev === 'ALL'));
  ACTIVE_SEV = 'ALL'; renderFindings();
  const first = document.querySelector('.f-head');
  if (!first) { showToast('No findings yet — run a scan first', 'info'); return; }
  first.parentElement.classList.add('open');
  first.scrollIntoView({ behavior: 'smooth', block: 'center' });
  first.parentElement.classList.add('flash'); setTimeout(() => first.parentElement.classList.remove('flash'), 1500);
};


// ---------- v1.3.0 OS Controls & Change History ----------
let OS_CONTROLS = { controls: [], history: [], platform: '' };

function findingOSControlID(f) {
  const p = f.provenance || {};
  if (p.os_control_id) return p.os_control_id;
  const t = f.target || {};
  const port = t.port || 0;
  const os = (STATE && STATE.os) || OS_CONTROLS.platform || '';
  if (port === 3389 && os === 'windows') return 'rdp';
  if (port === 445) return os === 'linux' ? 'samba' : (os === 'windows' ? 'smb' : '');
  if ((port === 5985 || port === 5986) && os === 'windows') return 'winrm';
  if ((port === 1900 || port === 3702 || port === 5357) && os === 'windows') return 'netdiscovery';
  if (port === 22 && (os === 'windows' || os === 'linux')) return 'ssh';
  if (port === 5353 && os === 'linux') return 'avahi';
  if (port === 631 && os === 'linux') return 'cups';
  return '';
}

async function loadOSControls() {
  const res = await fetch('/api/oscontrols', { cache: 'no-store' });
  if (!res.ok) throw new Error('GET /api/oscontrols failed: HTTP ' + res.status);
  OS_CONTROLS = await res.json();
  renderOSControls();
  return OS_CONTROLS;
}

function renderOSControls() {
  const ctrls = OS_CONTROLS.controls || [];
  const hist = OS_CONTROLS.history || [];
  const enabledCount = ctrls.filter(c => c.status === 'enabled').length;
  const badge = document.getElementById('osCtrlBadge');
  if (badge) {
    badge.textContent = String(enabledCount);
    badge.classList.toggle('hidden', enabledCount === 0);
  }
  const grid = document.getElementById('osControlsGrid');
  if (grid) {
    if (!ctrls.length) {
      grid.innerHTML = '<div class="card"><div class="muted">No OS controls available for this platform.</div></div>';
    } else {
      grid.innerHTML = ctrls.map(c => {
        const isOn = c.status === 'enabled';
        const isNA = c.status === 'not_installed';
        const pillCls = isOn ? 'st-on' : (c.status === 'disabled' ? 'st-off' : 'st-na');
        const pillLbl = isOn ? 'ENABLED' : (c.status === 'disabled' ? 'DISABLED' : (isNA ? 'NOT INSTALLED' : 'UNKNOWN'));
        const cmd = isOn ? (c.disable_cmd || '') : (c.enable_cmd || '');
        const toggleBtn = isNA ? '' : (
          '<button class="btn btn-sm ' + (isOn ? 'btn-danger' : 'btn-primary') + '"' +
          (adminNeeded() ? ' title="Requires Administrator — NetVigil is not running elevated"' : '') +
          ' onclick="toggleOSControl(\'' + esc(c.id) + '\',' + (!isOn) + ',this)">' +
          (isOn ? 'Disable' : 'Re-enable') +
          (adminNeeded() ? ' <span class="admin-req">🛡</span>' : '') +
          '</button>'
        );
        const settingsBtn = c.settings_uri
          ? '<button class="btn btn-sm" onclick="openOSSettings(\'' + esc(c.id) + '\',this)">Open OS Settings</button>'
          : '';
        const copyBtn = cmd
          ? '<button class="btn btn-sm" onclick="copyOSCmd(\'' + esc(c.id) + '\')">Copy Command</button>'
          : '';
        return '<div class="os-card" id="osctrl-' + esc(c.id) + '">' +
          '<div class="os-head">' +
            '<div><strong>' + esc(c.title) + '</strong> <span class="badge b-tag mono">' + esc(c.ports) + '</span></div>' +
            '<span class="badge ' + pillCls + '">' + pillLbl + '</span>' +
          '</div>' +
          '<p class="os-summary">' + esc(c.summary) + '</p>' +
          '<p class="muted os-impact">' + esc(c.impact) + '</p>' +
          (c.detail ? '<div class="kv mono os-detail">' + esc(c.detail) + '</div>' : '') +
          '<div class="action-row">' + toggleBtn + settingsBtn + copyBtn + '</div>' +
        '</div>';
      }).join('');
    }
  }

  const hlist = document.getElementById('osHistoryList');
  if (hlist) {
    if (!hist.length) {
      hlist.innerHTML = '<div class="muted">No OS control toggles or NetVigil firewall blocks recorded yet.</div>';
    } else {
      hlist.innerHTML = hist.map(h => {
        const when = h.timestamp ? new Date(h.timestamp).toLocaleString() : '';
        const kindLbl = h.kind === 'firewall_block' ? 'Firewall Block' : (h.kind === 'process_suspend' ? 'Process Frozen' : 'OS Control');
        const revLbl = h.kind === 'firewall_block' ? 'Revert (Unblock)' : (h.kind === 'process_suspend' ? 'Resume Process' : 'Revert');
        const statusPill = h.reverted
          ? '<span class="badge st-na">Reverted</span>'
          : '<span class="badge st-on">Active</span>';
        const revBtn = h.reverted ? '' : (
          '<button class="btn btn-sm btn-primary"' +
          (adminNeeded() ? ' title="Requires Administrator — NetVigil is not running elevated"' : '') +
          ' onclick="revertChange(\'' + esc(h.id) + '\',this)">' + revLbl +
          (adminNeeded() ? ' <span class="admin-req">🛡</span>' : '') +
          '</button>'
        );
        return '<div class="hist-item">' +
          '<div class="hist-main">' +
            '<div><span class="badge b-tag">' + kindLbl + '</span> ' + statusPill + ' <strong>' + esc(h.label) + '</strong></div>' +
            '<div class="muted mono">' + esc(when) + ' · target: ' + esc(h.target_id) +
              (h.previous_state ? ' (' + esc(h.previous_state) + ' → ' + esc(h.new_state) + ')' : '') +
            '</div>' +
          '</div>' +
          '<div class="hist-actions">' + revBtn + '</div>' +
        '</div>';
      }).join('');
    }
  }
}

window.copyOSCmd = function(id) {
  const c = (OS_CONTROLS.controls || []).find(x => x.id === id);
  if (!c) return;
  const cmd = c.status === 'enabled' ? (c.disable_cmd || c.enable_cmd) : (c.enable_cmd || c.disable_cmd);
  if (cmd) copyToClipboard(cmd);
};

window.toggleOSControl = function(id, enable, btn) {
  const verb = enable ? 'Enabling…' : 'Disabling…';
  return runAction(btn, verb, async () => {
    const r = await apiPost('/api/oscontrols/toggle', { id, enable });
    if (r.controls) OS_CONTROLS.controls = r.controls;
    if (r.history) OS_CONTROLS.history = r.history;
    renderOSControls();
    return (r.change && r.change.label) || ((enable ? 'Enabled ' : 'Disabled ') + id);
  }, { tracked: true, title: (enable ? 'Enable ' : 'Disable ') + id });
};

window.openOSSettings = function(id, btn) {
  return runAction(btn, 'Opening…', async () => {
    const r = await apiPost('/api/oscontrols/open-settings', { id });
    return r.message || 'Opened OS Settings';
  });
};

window.revertChange = function(changeId, btn) {
  return runAction(btn, 'Reverting…', async () => {
    const r = await apiPost('/api/oscontrols/revert', { change_id: changeId });
    if (r.controls) OS_CONTROLS.controls = r.controls;
    if (r.history) OS_CONTROLS.history = r.history;
    renderOSControls();
    return 'Reverted change ' + changeId;
  }, { tracked: true, title: 'Revert change' });
};

window.suspendProcess = function(pid, name, btn) {
  return runAction(btn, 'Freezing…', async () => {
    const r = await apiPost('/api/action/suspend', { pid, process_name: name || '' });
    if (r.suspended_pids && STATE) STATE.suspended_pids = r.suspended_pids;
    loadOSControls().catch(() => {});
    return r.message || ('Frozen PID ' + pid);
  });
};

window.resumeProcess = function(pid, btn) {
  return runAction(btn, 'Resuming…', async () => {
    const r = await apiPost('/api/action/resume', { pid });
    if (r.suspended_pids && STATE) STATE.suspended_pids = r.suspended_pids;
    loadOSControls().catch(() => {});
    return r.message || ('Resumed PID ' + pid);
  });
};

window.manageOSControl = async function(id) {
  const tabBtn = document.querySelector('.tab[data-tab="oscontrols"]');
  if (tabBtn) tabBtn.click();
  if (!OS_CONTROLS.controls || !OS_CONTROLS.controls.length) {
    try { await loadOSControls(); } catch (e) { showToast(e.message, 'error'); }
  }
  const el = document.getElementById('osctrl-' + id);
  if (!el) { showToast('Control ' + id + ' is not available on this OS', 'info'); return; }
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.classList.add('flash');
  setTimeout(() => el.classList.remove('flash'), 1600);
};

on('btnRefreshOSControls', btn => runAction(btn, 'Refreshing…', async () => {
  const d = await loadOSControls();
  const n = (d.controls || []).filter(c => c.status === 'enabled').length;
  return 'OS Controls refreshed (' + n + ' enabled)';
}));

document.querySelectorAll('.tab[data-tab="oscontrols"]').forEach(b => b.addEventListener('click', () => {
  loadOSControls().catch(e => showToast(e.message, 'error'));
}));


// ---------- v1.4.0 filter chips + auto-refresh ----------
const FILTER_KEY = 'netvigil.filters.v1';
const FILTER_DEFAULTS = { pApps: true, pUnknown: true, pOS: false, pLan: true, pLoop: true, pListen: true, fApps: true, fUnknown: true, fOS: true };
let FILTERS = Object.assign({}, FILTER_DEFAULTS);
try { Object.assign(FILTERS, JSON.parse(localStorage.getItem(FILTER_KEY) || '{}')); } catch (e) {}
function saveFilters() { try { localStorage.setItem(FILTER_KEY, JSON.stringify(FILTERS)); } catch (e) {} }

function sockBucket(s) { return s.is_verified_os ? 'os' : (s.category === 'unknown' ? 'unknown' : 'app'); }
function findingBucket(f) {
  const p = f.provenance || {};
  if (p.is_verified_os) return 'os';
  return p.category === 'unknown' ? 'unknown' : 'app';
}
function chipHtml(key, label, count) {
  return '<button type="button" class="chip' + (FILTERS[key] ? ' on' : '') + '" data-chip="' + key + '" aria-pressed="' + !!FILTERS[key] + '">' +
    (FILTERS[key] ? '✓ ' : '') + esc(label) + (count != null ? ' <span class="chip-n">' + count + '</span>' : '') + '</button>';
}
function wireChips(container, rerender) {
  container.querySelectorAll('.chip').forEach(c => c.addEventListener('click', () => {
    FILTERS[c.dataset.chip] = !FILTERS[c.dataset.chip];
    saveFilters(); rerender();
  }));
  container.querySelectorAll('[data-reset-filters]').forEach(a => a.addEventListener('click', ev => {
    ev.preventDefault(); FILTERS = Object.assign({}, FILTER_DEFAULTS); saveFilters(); rerender(); showToast('Filters reset', 'info');
  }));
  container.querySelectorAll('[data-goto-os]').forEach(a => a.addEventListener('click', ev => {
    ev.preventDefault(); const t = document.querySelector('.tab[data-tab="oscontrols"]'); if (t) t.click();
  }));
}

function renderSockets() {
  const tbody = document.querySelector('#socketsTable tbody');
  const bar = document.getElementById('portChips');
  const socks = (STATE.local && STATE.local.sockets) || [];
  const q = (document.getElementById('portSearch').value || '').toLowerCase().trim();
  const base = socks.filter(s => {
    if (FILTERS.pListen && (s.state || '').toUpperCase() !== 'LISTEN') return false;
    const lan = s.bind_scope === 'lan-exposed';
    if (lan && !FILTERS.pLan) return false;
    if (!lan && !FILTERS.pLoop) return false;
    if (q && !JSON.stringify(s).toLowerCase().includes(q)) return false;
    return true;
  });
  const cnt = { app: 0, unknown: 0, os: 0 };
  base.forEach(s => cnt[sockBucket(s)]++);
  const scopeBase = socks.filter(s => !FILTERS.pListen || (s.state || '').toUpperCase() === 'LISTEN');
  const nLan = scopeBase.filter(s => s.bind_scope === 'lan-exposed').length;
  const show = { app: FILTERS.pApps, unknown: FILTERS.pUnknown, os: FILTERS.pOS };
  const rows = base.filter(s => show[sockBucket(s)]);
  let note = '';
  if (!FILTERS.pOS && cnt.os) note = cnt.os + ' verified OS port' + (cnt.os === 1 ? '' : 's') + ' hidden — click <b>Verified OS</b> to show, or <a href="#" data-goto-os>manage them in OS Controls</a>.';
  if (bar) {
    bar.innerHTML = chipHtml('pApps', 'Apps', cnt.app) + chipHtml('pUnknown', 'Unknown / Unsigned', cnt.unknown) + chipHtml('pOS', 'Verified OS', cnt.os) +
      '<span class="chip-sep"></span>' + chipHtml('pLan', 'LAN-Exposed', nLan) + chipHtml('pLoop', 'Loopback', scopeBase.length - nLan) + chipHtml('pListen', 'Listening only', null) +
      (note ? '<div class="chip-note">' + note + '</div>' : '');
    wireChips(bar, renderSockets);
  }
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="muted">' + (socks.length ? 'Everything is filtered out. <a href="#" data-reset-filters>Reset filters</a>' : 'No sockets to display (run Scan Local first).') + '</td></tr>';
    wireChips(tbody, renderSockets);
    return;
  }
  tbody.innerHTML = rows.map(s => {
    const isLan = s.bind_scope === 'lan-exposed';
    const b = sockBucket(s);
    const tag = b === 'os' ? ' <span class="badge os-pill" title="Verified built-in OS component">OS</span>' : (b === 'unknown' ? ' <span class="badge unk-pill" title="Unsigned or unidentified binary">?</span>' : '');
    return '<tr class="' + (isLan ? 'lan-row' : '') + (b === 'os' ? ' os-row' : '') + '">' +
      '<td>' + (isLan ? '<span class="badge b-lan">LAN</span>' : '<span class="badge b-loop">' + esc(s.bind_scope || '-') + '</span>') + '</td>' +
      '<td class="mono">' + esc(s.protocol) + '</td>' +
      '<td class="mono">' + esc(s.local_ip + ':' + s.local_port) + '</td>' +
      '<td class="mono">' + esc(s.remote_ip ? (s.remote_ip + ':' + s.remote_port) : '-') + '</td>' +
      '<td>' + esc(s.state) + '</td>' +
      '<td class="mono">' + (s.pid || '-') + '</td>' +
      '<td>' + esc(s.process_name || '-') + tag + (s.publisher ? '<div class="muted small2">' + esc(s.publisher) + '</div>' : '') + '</td>' +
      '<td>' + esc(s.user || '-') + '</td>' +
      '<td>' + (s.local_port ? '<button class="btn btn-sm btn-danger" onclick="promptBlockPort(' + s.local_port + ',\'' + esc(s.protocol) + '\', this)">Block Port</button>' : '') + '</td>' +
    '</tr>';
  }).join('');
  decorateAdmin();
}

function findingChipFilter(f) {
  const b = findingBucket(f);
  return (b === 'os' && FILTERS.fOS) || (b === 'unknown' && FILTERS.fUnknown) || (b === 'app' && FILTERS.fApps);
}
function renderFindingChips(list) {
  const bar = document.getElementById('findingChips');
  if (!bar) return;
  const cnt = { app: 0, unknown: 0, os: 0 };
  list.forEach(f => cnt[findingBucket(f)]++);
  let note = '';
  if (!FILTERS.fOS && cnt.os) note = cnt.os + ' OS-managed finding' + (cnt.os === 1 ? '' : 's') + ' hidden — <a href="#" data-goto-os>manage in OS Controls</a>.';
  const hiddenAll = list.length && !list.some(findingChipFilter);
  if (hiddenAll) note += ' Everything is filtered out. <a href="#" data-reset-filters>Reset filters</a>';
  bar.innerHTML = chipHtml('fApps', 'Apps & Services', cnt.app) + chipHtml('fUnknown', 'Unknown / Unsigned', cnt.unknown) + chipHtml('fOS', 'OS-Managed', cnt.os) +
    (note ? '<div class="chip-note">' + note + '</div>' : '');
  wireChips(bar, renderFindings);
}

// Auto-refresh (local scan only — never LAN, so it can't flood the network)
const AR_KEY = 'netvigil.autorefresh.v1';
let AR_SECS = parseInt(localStorage.getItem(AR_KEY) || '0', 10) || 0;
let AR_LEFT = AR_SECS;
function arLabel(s) { return s >= 60 ? (s / 60) + 'm' : s + 's'; }
function arReset() { AR_LEFT = AR_SECS; arPaint(); }
function arPaint() {
  const b = document.getElementById('arBadge');
  if (!b) return;
  if (!AR_SECS) { b.classList.add('hidden'); return; }
  b.classList.remove('hidden');
  b.textContent = BUSY_TASK ? 'Paused' : 'Next: ' + AR_LEFT + 's';
}
setInterval(() => {
  if (!AR_SECS) return;
  if (BUSY_TASK || document.querySelector('.btn.busy')) { arPaint(); return; }
  AR_LEFT--;
  if (AR_LEFT <= 0) {
    AR_LEFT = AR_SECS;
    const btn = document.getElementById('btnScanLocal');
    if (btn && !btn.disabled) btn.click();
  }
  arPaint();
}, 1000);
(function initAR() {
  const sel = document.getElementById('arSelect');
  if (!sel) return;
  sel.value = String(AR_SECS);
  sel.addEventListener('change', () => {
    AR_SECS = parseInt(sel.value, 10) || 0;
    localStorage.setItem(AR_KEY, String(AR_SECS));
    arReset();
    showToast(AR_SECS ? 'Auto-refresh set to every ' + arLabel(AR_SECS) + ' (local scan only)' : 'Auto-refresh off', 'info');
  });
  document.getElementById('btnScanLocal').addEventListener('click', () => setTimeout(arReset, 0));
  arPaint();
})();

refresh().then(() => {
  loadOSControls().catch(() => {});
  if (STATE && STATE.active_task && STATE.active_task.running) {
    // A task started elsewhere (other tab / CLI watchdog) — follow it.
    POLL_TIMER = setInterval(async () => {
      const res = await fetch('/api/activity', { cache: 'no-store' }); const a = await res.json();
      if (a.active_task) renderActivity(a.active_task, a.recent_activity);
      else { clearInterval(POLL_TIMER); setBanner('done', 'Background task finished', '', 100); refresh(); }
    }, 400);
  }
}).catch(e => { showToast('Could not load status: ' + e.message, 'error'); setBanner('error', 'Could not load status', e.message, 100); });
