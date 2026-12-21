const TOKEN = document.querySelector('meta[name="netvigil-token"]').content;
let STATE = null;
let ACTIVE_SEV = 'ALL';
let PENDING_ACTION = null;

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showToast(msg, isErr) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.borderColor = isErr ? '#ef4444' : '#60a5fa';
  el.style.background = isErr ? '#450a0a' : '#1e3a8a';
  el.classList.remove('hidden');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add('hidden'), 5500);
}

async function apiPost(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Netvigil-Token': TOKEN },
    body: JSON.stringify(body || {})
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

async function refresh() {
  const res = await fetch('/api/status');
  STATE = await res.json();
  renderAll();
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
    '<div class="card"><div class="num">' + s.max_risk + '</div><div class="lbl">Max Risk</div></div>' +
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

function renderFindings() {
  const list = (STATE.report && STATE.report.findings) || [];
  const q = (document.getElementById('findingSearch').value || '').toLowerCase().trim();
  const incAllow = document.getElementById('showAllowCb').checked;
  const filtered = list.filter(f => {
    if (f.allowlisted && !incAllow) return false;
    if (ACTIVE_SEV !== 'ALL' && f.severity !== ACTIVE_SEV) return false;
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
    if (t.sha256 && t.path && !f.allowlisted) {
      actions.push('<button class="btn btn-sm" onclick="trustBinary(' + idx + ')">Trust (Pin SHA-256)</button>');
    }
    if (t.path && parentFolder(t.path)) {
      actions.push('<button class="btn btn-sm" onclick="trustParentDir(' + idx + ')">Trust Parent Dev Folder</button>');
    }
    if (t.pid > 1) {
      actions.push('<button class="btn btn-sm btn-danger" onclick="promptKill(' + idx + ')">Kill Process</button>');
    }
    if (t.ip && t.ip !== '0.0.0.0' && t.ip !== '::' && t.ip !== '127.0.0.1') {
      actions.push('<button class="btn btn-sm btn-danger" onclick="promptBlockIP(\'' + esc(t.ip) + '\')">Block IP</button>');
    }
    if (t.port > 0) {
      actions.push('<button class="btn btn-sm btn-danger" onclick="promptBlockPort(' + t.port + ',\'' + esc(t.protocol || 'tcp') + '\')">Block Port</button>');
    }
    if (p.remediation_cmds && p.remediation_cmds.length) {
      actions.push('<button class="btn btn-sm" onclick="copyText(' + JSON.stringify(p.remediation_cmds.join('\n')) + ')">Copy Commands</button>');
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
          '<span class="badge b-tag">' + esc(f.category) + '</span>' +
          scopeBadge +
          (f.allowlisted ? '<span class="badge b-tag">ALLOWLISTED</span>' : '') +
          '<strong>' + esc(f.title) + '</strong>' +
        '</div>' +
      '</div>' +
      '<div class="f-body">' +
        '<div class="muted">' + esc(f.summary) + '</div>' +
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
          '<div class="box"><h4>Where It Came From</h4>' +
            (p.origin_location ? '<div class="kv"><span>Origin Location:</span> ' + esc(p.origin_location) + '</div>' : '') +
            motwHtml +
            (p.persistence_triggers && p.persistence_triggers.length ? '<div class="kv mono"><span>Persistence:</span> ' + esc(p.persistence_triggers.join('; ')) + '</div>' : '') +
            (p.package_or_signer ? '<div class="kv"><span>Signer / Package:</span> ' + esc(p.package_or_signer) + '</div>' : '') +
            (p.intel_feed ? '<div class="kv"><span>Threat Intel:</span> ' + esc(p.intel_feed + ' (' + (p.intel_indicator || '') + ')') + '</div>' : '') +
            (p.mac ? '<div class="kv mono"><span>MAC / Vendor:</span> ' + esc(p.mac + (p.oui_vendor ? ' (' + p.oui_vendor + ')' : '')) + '</div>' : '') +
            (p.reverse_dns ? '<div class="kv mono"><span>Reverse DNS:</span> ' + esc(p.reverse_dns) + '</div>' : '') +
            (p.banner ? '<div class="kv mono"><span>Banner:</span> ' + esc(p.banner) + '</div>' : '') +
            (t.sha256 ? '<div class="kv mono"><span>SHA-256:</span> ' + esc(t.sha256) + '</div>' : '') +
          '</div>' +
        '</div>' +
        '<div class="action-row">' + actions.join('') + '</div>' +
      '</div></div>';
  }).join('');
  window._filteredFindings = filtered;
}

function renderSockets() {
  const tbody = document.querySelector('#socketsTable tbody');
  const socks = (STATE.local && STATE.local.sockets) || [];
  const q = (document.getElementById('portSearch').value || '').toLowerCase().trim();
  const onlyListen = document.getElementById('onlyListenCb').checked;
  const onlyLan = document.getElementById('onlyLanCb').checked;
  const rows = socks.filter(s => {
    if (onlyListen && (s.state || '').toUpperCase() !== 'LISTEN') return false;
    if (onlyLan && s.bind_scope !== 'lan-exposed') return false;
    if (q && !JSON.stringify(s).toLowerCase().includes(q)) return false;
    return true;
  });
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="muted">No sockets to display (run Scan Local first).</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map(s => {
    const isLan = s.bind_scope === 'lan-exposed';
    return '<tr class="' + (isLan ? 'lan-row' : '') + '">' +
      '<td>' + (isLan ? '<span class="badge b-lan">LAN</span>' : '<span class="badge b-loop">' + esc(s.bind_scope || '-') + '</span>') + '</td>' +
      '<td class="mono">' + esc(s.protocol) + '</td>' +
      '<td class="mono">' + esc(s.local_ip + ':' + s.local_port) + '</td>' +
      '<td class="mono">' + esc(s.remote_ip ? (s.remote_ip + ':' + s.remote_port) : '-') + '</td>' +
      '<td>' + esc(s.state) + '</td>' +
      '<td class="mono">' + (s.pid || '-') + '</td>' +
      '<td>' + esc(s.process_name || '-') + '</td>' +
      '<td>' + esc(s.user || '-') + '</td>' +
      '<td>' + (s.local_port ? '<button class="btn btn-sm btn-danger" onclick="promptBlockPort(' + s.local_port + ',\'' + esc(s.protocol) + '\')">Block Port</button>' : '') + '</td>' +
    '</tr>';
  }).join('');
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
      (a.acknowledged ? '<span class="badge b-tag">ACKED</span>' : '<button class="btn btn-sm" onclick="ackAlert(\'' + esc(a.id) + '\')">Acknowledge</button>') +
    '</div>';
  }).join('');
}

function renderTrust() {
  const al = STATE.allowlist || { entries: [], trusted_dirs: [] };
  const tdEl = document.getElementById('trustedDirsList');
  const dirs = al.trusted_dirs || [];
  tdEl.innerHTML = dirs.length ? dirs.map(d =>
    '<div class="list-item"><div><div class="mono">' + esc(d.path) + '</div><div class="muted">' + esc(d.reason || '') + '</div></div>' +
    '<button class="btn btn-sm btn-danger" onclick="removeTrustedDir(' + JSON.stringify(d.path) + ')">Remove</button></div>'
  ).join('') : '<div class="muted">No trusted dev folders configured.</div>';

  const alEl = document.getElementById('allowlistList');
  const entries = al.entries || [];
  alEl.innerHTML = entries.length ? entries.map(e =>
    '<div class="list-item"><div><div class="mono">' + esc(e.path) + '</div><div class="muted mono">' + esc(e.sha256.slice(0, 20)) + '... ' + esc(e.note || '') + '</div></div>' +
    '<button class="btn btn-sm btn-danger" onclick="removeAllowlist(\'' + esc(e.id) + '\')">Remove</button></div>'
  ).join('') : '<div class="muted">No SHA-256 allowlist pins yet.</div>';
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

window.copyText = function(txt) {
  navigator.clipboard.writeText(txt).then(() => showToast('Copied to clipboard'));
};

window.trustBinary = async function(idx) {
  const f = window._filteredFindings[idx];
  try {
    await apiPost('/api/allowlist/add', { sha256: f.target.sha256, path: f.target.path, signer: f.target.signer || '', note: 'Trusted from UI' });
    showToast('Pinned SHA-256 allowlist entry for ' + f.target.process_name);
    await refresh();
  } catch (e) { showToast(e.message, true); }
};

window.trustParentDir = async function(idx) {
  const f = window._filteredFindings[idx];
  const dir = parentFolder(f.target.path);
  try {
    await apiPost('/api/trusted-dirs/add', { path: dir, reason: 'Added from finding ' + f.target.process_name });
    showToast('Added trusted dev folder: ' + dir);
    await refresh();
  } catch (e) { showToast(e.message, true); }
};

window.promptKill = function(idx) {
  const f = window._filteredFindings[idx];
  const cmd = (f.provenance && f.provenance.remediation_cmds && f.provenance.remediation_cmds[0]) || ('kill PID ' + f.target.pid);
  openModal('Kill Process ' + f.target.process_name + ' (PID ' + f.target.pid + ')?',
    'netvigil will verify that PID ' + f.target.pid + ' still matches ' + (f.target.path || 'the target binary') + ' before terminating.',
    cmd,
    async () => {
      const res = await apiPost('/api/action/kill', { pid: f.target.pid, path: f.target.path || '' });
      showToast(res.message + (res.needs_elevation ? ' — Command: ' + res.command : ''), !res.ok);
    });
};

window.promptBlockIP = async function(ip) {
  const prev = await apiPost('/api/action/block-ip', { ip, preview: true });
  openModal('Block Remote IP ' + ip + '?', 'This will add an outbound OS firewall block rule using the command below:', prev.command,
    async () => {
      const res = await apiPost('/api/action/block-ip', { ip, preview: false });
      showToast(res.message + (res.needs_elevation ? ' — Copy: ' + res.command : ''), !res.ok);
    });
};

window.promptBlockPort = async function(port, proto) {
  const prev = await apiPost('/api/action/block-port', { port, protocol: proto, preview: true });
  openModal('Block Local Port ' + port + '/' + proto + '?', 'This will add an inbound OS firewall block rule using the command below:', prev.command,
    async () => {
      const res = await apiPost('/api/action/block-port', { port, protocol: proto, preview: false });
      showToast(res.message + (res.needs_elevation ? ' — Copy: ' + res.command : ''), !res.ok);
    });
};

window.ackAlert = async function(id) {
  await apiPost('/api/watchdog/ack', { id });
  await refresh();
};

window.removeTrustedDir = async function(p) {
  await apiPost('/api/trusted-dirs/remove', { path: p });
  showToast('Removed trusted folder: ' + p);
  await refresh();
};

window.removeAllowlist = async function(id) {
  await apiPost('/api/allowlist/remove', { id });
  showToast('Removed allowlist entry ' + id);
  await refresh();
};

// Wire up UI events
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

document.getElementById('modalCancel').addEventListener('click', closeModal);
document.getElementById('modalConfirm').addEventListener('click', async () => {
  const fn = PENDING_ACTION;
  closeModal();
  if (fn) { try { await fn(); await refresh(); } catch (e) { showToast(e.message, true); } }
});

document.getElementById('btnScanLocal').addEventListener('click', async () => {
  showToast('Running local security audit...');
  try { await apiPost('/api/scan/local'); showToast('Local scan complete'); await refresh(); } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnScanNet').addEventListener('click', async () => {
  showToast('Scanning LAN...');
  try { await apiPost('/api/scan/net', { cidr: document.getElementById('netCidrInput').value, ports: document.getElementById('netPortsSelect').value }); showToast('LAN scan complete'); await refresh(); } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnScanNetCustom').addEventListener('click', () => document.getElementById('btnScanNet').click());
document.getElementById('btnUpdateIntel').addEventListener('click', async () => {
  showToast('Updating threat-intel feeds...');
  try { const r = await apiPost('/api/intel/update'); showToast(r.ok ? 'Threat intel updated' : ('Partial/failed: ' + r.error), !r.ok); await refresh(); } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnSaveBase').addEventListener('click', async () => {
  try { const r = await apiPost('/api/baseline/save', { mode: 'local' }); showToast('Saved baseline: ' + r.path); } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnDiffBase').addEventListener('click', async () => {
  try { const r = await apiPost('/api/baseline/diff', { mode: 'local' }); showToast('Baseline diff found ' + r.diff_count + ' change(s)'); await refresh(); } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnWdStart').addEventListener('click', async () => {
  try {
    await apiPost('/api/watchdog/start', {
      mode: document.getElementById('wdMode').value,
      interval_min: parseInt(document.getElementById('wdInterval').value, 10),
      cidr: document.getElementById('netCidrInput').value,
      notify: document.getElementById('wdNotify').checked
    });
    showToast('Watchdog started');
    await refresh();
  } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnWdStop').addEventListener('click', async () => {
  await apiPost('/api/watchdog/stop'); showToast('Watchdog stopped'); await refresh();
});
document.getElementById('btnWdTick').addEventListener('click', async () => {
  showToast('Running watchdog check...');
  try { const r = await apiPost('/api/watchdog/tick'); showToast('Watchdog check complete: ' + (r.tick.new_alerts || []).length + ' new alert(s)'); await refresh(); } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnWdAccept').addEventListener('click', async () => {
  try { await apiPost('/api/watchdog/accept-baseline'); showToast('Accepted current state into watchdog baseline'); await refresh(); } catch (e) { showToast(e.message, true); }
});
document.getElementById('btnWdAckAll').addEventListener('click', async () => {
  await apiPost('/api/watchdog/ack', { id: 'all' }); showToast('All alerts acknowledged'); await refresh();
});
document.getElementById('btnAddTrustedDir').addEventListener('click', async () => {
  try {
    await apiPost('/api/trusted-dirs/add', { path: document.getElementById('tdPathInput').value, reason: document.getElementById('tdReasonInput').value });
    document.getElementById('tdPathInput').value = '';
    document.getElementById('tdReasonInput').value = '';
    showToast('Added trusted dev folder');
    await refresh();
  } catch (e) { showToast(e.message, true); }
});

refresh();
