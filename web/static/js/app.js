// FallBCK Web UI Core JavaScript

// 0. Authenticated API access: same-origin session cookie + CSRF header.
// A 401 means the session expired: send the user back through login.
async function apiFetch(url, options = {}) {
  const headers = Object.assign({ 'X-Requested-With': 'fallbck' }, options.headers || {});
  const resp = await fetch(url, Object.assign({}, options, { headers, credentials: 'same-origin' }));
  if (resp.status === 401) {
    window.location.href = '/auth/login?next=' + encodeURIComponent(window.location.pathname + window.location.search);
    throw new Error('Session expired, redirecting to login');
  }
  return resp;
}

// 0b. Access control. The server renders the principal's permissions (the union over
// all its bindings) into <body data-perms>. Elements marked data-perm="a:b c:d" are
// hidden unless one of those is held: that is what the user can never do. The
// server checks every request anyway; labels decide per object.
function userPerms() { return new Set((document.body.dataset.perms || '').split(' ').filter(Boolean)); }
function can(perm) { return userPerms().has(perm); }
function applyPermVisibility(root = document) {
  const perms = userPerms();
  root.querySelectorAll('[data-perm]').forEach(el => {
    if (!el.dataset.perm.split(' ').some(p => perms.has(p))) el.style.display = 'none';
  });
}
document.addEventListener('DOMContentLoaded', () => applyPermVisibility());

// Labels: one key=value per line in forms, an object in the API
function parseLabels(text) {
  const out = {};
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const i = line.indexOf('=');
    if (i <= 0) throw new Error(`Label "${line}" is not key=value`);
    out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}
function formatLabels(labels) {
  return Object.keys(labels || {}).sort().map(k => `${k}=${labels[k]}`).join('\n');
}
// formLabels reads a labels textarea; undefined when the form has none (the server
// then keeps the stored labels on update)
function formLabels(form, name = 'labels') {
  const el = form.querySelector(`[name="${name}"]`);
  return el ? parseLabels(el.value) : undefined;
}
function setFormLabels(form, labels, name = 'labels') {
  const el = form.querySelector(`[name="${name}"]`);
  if (el) el.value = formatLabels(labels);
}
// previewSelector shows how the server reads a selector field (its own parser, so
// the preview is exactly what gets stored), in the .selector-preview next to it
const selectorPreviewTimers = new WeakMap();
function previewSelector(input) {
  const out = input.parentElement.querySelector('.selector-preview');
  if (!out) return;
  clearTimeout(selectorPreviewTimers.get(input));
  selectorPreviewTimers.set(input, setTimeout(async () => {
    const q = input.value.trim();
    if (!q) { out.innerText = 'Matches everything.'; out.style.color = ''; return; }
    try {
      const resp = await apiFetch('/api/v1/rbac/selector?q=' + encodeURIComponent(q));
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Invalid selector');
      out.innerText = 'Reads as: ' + (data.requirements || []).map(r => ({
        in: r.values.length === 1 ? `${r.key} is ${r.values[0]}` : `${r.key} is one of ${r.values.join(', ')}`,
        notin: `${r.key} is not ${r.values.join(' or ')} (or missing)`,
        exists: `has ${r.key}`, '!': `has no ${r.key}`
      }[r.op])).join(' AND ');
      out.style.color = '';
    } catch (err) {
      out.innerText = err.message;
      out.style.color = 'var(--danger-text)';
    }
  }, 250));
}

function labelChips(labels) {
  return Object.keys(labels || {}).sort().map(k => `<span class="badge badge-neutral" style="font-family: var(--font-mono); font-size: 11px;">${rdEsc(k)}=${rdEsc(labels[k])}</span>`).join(' ');
}

async function logout() {
  try {
    await apiFetch('/auth/logout', { method: 'POST' });
  } finally {
    window.location.href = '/login';
  }
}

// 1. Theme Management (Light / Dark Mode)
(function initTheme() {
  const savedTheme = localStorage.getItem('fallbck_theme') || 
    (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.setAttribute('data-theme', savedTheme);
})();

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('fallbck_theme', next);
  updateThemeIcon();
}

function updateThemeIcon() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const sunIcon = document.getElementById('theme-icon-sun');
  const moonIcon = document.getElementById('theme-icon-moon');
  if (sunIcon && moonIcon) {
    if (current === 'dark') {
      sunIcon.style.display = 'block';
      moonIcon.style.display = 'none';
    } else {
      sunIcon.style.display = 'none';
      moonIcon.style.display = 'block';
    }
  }
}

document.addEventListener('DOMContentLoaded', () => {
  updateThemeIcon();
});

// 2. Toast Notifications
function showToast(message, type = 'info') {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    document.body.appendChild(container);
  }

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  
  let icon = 'ℹ️';
  if (type === 'success') icon = '✓';
  if (type === 'error') icon = '✕';
  if (type === 'warning') icon = '⚠';

  toast.innerHTML = `<span>${icon}</span> <span>${rdEsc(message)}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transition = 'opacity 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// 3. Modal Helpers
function openModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) {
    modal.classList.add('open');
  }
}

function closeModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) {
    modal.classList.remove('open');
  }
}

// Close modal when clicking outside
window.addEventListener('click', (e) => {
  if (e.target.classList.contains('modal-backdrop')) {
    e.target.classList.remove('open');
  }
});

// 4. Copy to Clipboard
function copyToClipboard(elementIdOrText) {
  let text = elementIdOrText;
  const el = document.getElementById(elementIdOrText);
  if (el) {
    text = el.innerText || el.value;
  }

  navigator.clipboard.writeText(text).then(() => {
    showToast('Copied to clipboard!', 'success');
  }).catch(err => {
    showToast('Failed to copy', 'error');
  });
}

// 6. Action Handlers for Target, Job, and Run Creation
// ---- Target form: shared by the Targets modal and the onboarding page -----------

function targetForm() { return document.getElementById('target-form'); }

// resetTargetForm prepares a form for a new target (token required)
function resetTargetForm(form) {
  form.reset();
  form.dataset.targetId = '';
  const tok = form.querySelector('[name="auth_token"]');
  tok.required = true;
  tok.placeholder = 'user@pbs!fallbck:xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx';
  const hint = form.querySelector('#target-token-hint');
  if (hint) hint.innerText = 'Encrypted on the server. Agents never receive this token directly.';
  form.elements['tls_verify'].checked = true;
  form.elements['encryption_mode'].value = 'none';
  loadKeyRingOptions(form, null);
  updateTargetEncryption(form, null);
  renderTokenCheck(form, null);
}

// loadKeyRingOptions fills the key ring selector: a new ring, or any existing one
async function loadKeyRingOptions(form, t) {
  const sel = form.elements && form.elements['key_ring_id'];
  if (!sel) return;
  const current = t && t.key_ring_id ? t.key_ring_id : '';
  sel.innerHTML = '<option value="">New key ring for this target</option>';
  try {
    const resp = await apiFetch('/api/v1/keyrings');
    if (!resp.ok) return;
    for (const ring of await resp.json()) {
      const opt = document.createElement('option');
      opt.value = ring.id;
      const fp = ring.key_fingerprint ? ring.key_fingerprint.replace(/:/g, '').slice(0, 8) : 'no key';
      opt.textContent = `${ring.name} (${fp}, ${ring.target_count} target${ring.target_count === 1 ? '' : 's'})`;
      sel.appendChild(opt);
    }
  } finally {
    sel.value = current;
    if (sel.value !== current) sel.value = '';
  }
}

// loadKeyRings renders the key rings table on the Targets page
async function loadKeyRings() {
  const body = document.getElementById('keyrings-body');
  if (!body) return;
  try {
    const resp = await apiFetch('/api/v1/keyrings');
    if (!resp.ok) throw new Error('Failed to load key rings');
    const rings = await resp.json();
    if (!rings.length) {
      body.innerHTML = '<tr><td colspan="5" style="color: var(--text-dim);">No key rings yet. One is created when you enable encryption on a target.</td></tr>';
      return;
    }
    body.innerHTML = rings.map(r => {
      const fp = r.key_fingerprint ? `<span class="badge badge-success" title="${rdEsc(r.key_fingerprint)}">&#128274; ${rdEsc(r.key_fingerprint.slice(0, 11))}</span>` : '<span style="color: var(--text-dim);">none</span>';
      const used = r.target_count > 0;
      // Names go through data- attributes: an HTML-escaped quote inside an inline
      // handler is decoded before the script runs
      const btn = (perm, cls, fn, label) => can(perm)
        ? `<button class="btn ${cls} btn-sm" data-id="${rdEsc(r.id)}" data-name="${rdEsc(r.name)}" data-targets="${r.target_count}" onclick="${fn}(this.dataset.id, this.dataset.name, +this.dataset.targets)">${label}</button>` : '';
      return `<tr>
        <td>${rdEsc(r.name)}<br>${labelChips(r.labels)}</td>
        <td>${fp}${r.key_created_at ? ` <span style="font-size: 11px; color: var(--text-muted);">${rdEsc(new Date(r.key_created_at).toLocaleDateString())}</span>` : ''}</td>
        <td>${!used ? '<span style="color: var(--text-dim);">unused</span>'
          : rdEsc(r.targets.join(', ')) + (r.target_count > r.targets.length ? ` <span style="color: var(--text-dim);">+${r.target_count - r.targets.length} outside your scope</span>` : '')}</td>
        <td>${r.master_public_key ? 'RSA master key' : '<span style="color: var(--text-dim);">no</span>'}</td>
        <td style="text-align: right; white-space: nowrap;">
          ${btn('keyrings:export', 'btn-secondary', 'exportKeyRing', 'Export')}
          ${btn('keyrings:write', 'btn-secondary', 'rotateKeyRing', 'Rotate')}
          ${used ? '' : btn('keyrings:delete', 'btn-danger', 'deleteKeyRing', 'Delete')}
        </td>
      </tr>`;
    }).join('');
  } catch (err) {
    body.innerHTML = `<tr><td colspan="5" style="color: var(--danger-text);">${rdEsc(err.message)}</td></tr>`;
  }
}

async function exportKeyRing(id, name) {
  const passphrase = prompt(`Passphrase for the exported key file of ring "${name}" (at least 12 characters):`);
  if (passphrase === null) return;
  if (passphrase.length < 12) { showToast('Choose a passphrase of at least 12 characters for the key file', 'error'); return; }
  try {
    const resp = await apiFetch(`/api/v1/keyrings/${id}/export`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ passphrase })
    });
    if (!resp.ok) { const e = await resp.json().catch(() => ({})); throw new Error(e.error || 'Export failed'); }
    const cd = resp.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    downloadBlob(await resp.blob(), m ? m[1] : `fallbck-${name}.key.json`);
    showToast('Key file downloaded. Store it and its passphrase separately from the server.', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function rotateKeyRing(id, name, targetCount) {
  if (!confirm(`Generate a new key for ring "${name}"?\n\nEvery target on it (${targetCount}) switches to the new key: new snapshots do not deduplicate against the old ones. The old key is kept for the snapshots written with it and can still be exported.`)) return;
  try {
    const resp = await apiFetch(`/api/v1/keyrings/${id}/rotate`, { method: 'POST' });
    if (!resp.ok) { const e = await resp.json().catch(() => ({})); throw new Error(e.error || 'Rotation failed'); }
    showToast('Key rotated. Export the new key now.', 'success');
    loadKeyRings();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function deleteKeyRing(id, name) {
  if (!confirm(`Delete key ring "${name}" and its keys?\n\nNothing uses it, but any snapshot ever written with one of its keys becomes unreadable unless you exported the key file.`)) return;
  try {
    let resp = await apiFetch(`/api/v1/keyrings/${id}`, { method: 'DELETE' });
    if (resp.status === 409) {
      // Runs were written with its keys: only go ahead once the keys are exported
      const e = await resp.json().catch(() => ({}));
      if (!e.runs) throw new Error(e.error || 'Delete failed');
      if (prompt(`${e.error}\n\nType the ring's name to delete it anyway:`) !== name) return;
      resp = await apiFetch(`/api/v1/keyrings/${id}?force=true`, { method: 'DELETE' });
    }
    if (!resp.ok) { const e = await resp.json().catch(() => ({})); throw new Error(e.error || 'Delete failed'); }
    showToast('Key ring deleted', 'success');
    loadKeyRings();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

document.addEventListener('DOMContentLoaded', loadKeyRings);

// updateTargetEncryption shows the encryption options for the chosen mode and, for a
// stored target, the active key with its export / rotate / import actions
function updateTargetEncryption(form, t) {
  if (t === undefined) t = form._target || null;
  form._target = t;
  const modeEl = form.elements && form.elements['encryption_mode'];
  if (!modeEl) return; // stand-in form (onboarding key gate)
  const on = modeEl.value === 'encrypt';
  form.querySelectorAll('.target-encryption-opts').forEach(el => { el.hidden = !on; });
  const status = form.querySelector('.target-key-status');
  const actions = form.querySelector('.target-key-actions');
  if (!status || !actions) return;
  const stored = !!(t && t.id);
  const hasKey = stored && t.encryption_mode === 'encrypt' && t.key_fingerprint;
  actions.hidden = !hasKey;
  status.hidden = !on;
  if (!on) return;
  if (!stored) status.innerHTML = 'The key is generated when the target is saved. <strong>Export it right after saving</strong> and store the file somewhere safe.';
  else if (!hasKey) status.innerText = 'Encryption is turned on when you save; the key is generated then.';
  else {
    const created = t.key_created_at ? new Date(t.key_created_at).toLocaleString() : '';
    status.innerHTML = `Key ring <strong>${rdEsc(t.key_ring_name || '')}</strong>, active key <code style="font-family:var(--font-mono);font-size:11px;">${rdEsc(t.key_fingerprint)}</code>${created ? ' created ' + rdEsc(created) : ''}.` +
      (form.dataset.keyNotice ? `<div style="color:var(--danger-text);margin-top:6px;">${rdEsc(form.dataset.keyNotice)}</div>` : '');
  }
}

// downloadBlob saves a response body as a file named by its Content-Disposition
function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function exportTargetKey(form) {
  const t = form._target;
  const passphrase = form.elements['key_passphrase'].value;
  if (!t || !t.id) return;
  if (passphrase.length < 12) { showToast('Choose a passphrase of at least 12 characters for the key file', 'error'); return; }
  try {
    const resp = await apiFetch(`/api/v1/targets/${t.id}/encryption/export`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ passphrase })
    });
    if (!resp.ok) { const e = await resp.json().catch(() => ({})); throw new Error(e.error || 'Export failed'); }
    const cd = resp.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    downloadBlob(await resp.blob(), m ? m[1] : `fallbck-${t.name}.key.json`);
    form.elements['key_passphrase'].value = '';
    form.dataset.keyNotice = '';
    form.dataset.keyExported = t.key_fingerprint;
    updateTargetEncryption(form, t);
    showToast('Key file downloaded. Store it and its passphrase separately from the server.', 'success');
    if (typeof obKeyExported === 'function') obKeyExported(t);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function rotateTargetKey(form) {
  const t = form._target;
  if (!t || !t.id) return;
  if (!confirm(`Generate a new key for ring "${t.key_ring_name || t.name}"?\n\nEvery target on the ring switches to the new key: new snapshots do not deduplicate against the old ones. The old key is kept for the snapshots written with it and can still be exported.`)) return;
  try {
    const resp = await apiFetch(`/api/v1/targets/${t.id}/encryption/rotate`, { method: 'POST' });
    if (!resp.ok) { const e = await resp.json().catch(() => ({})); throw new Error(e.error || 'Rotation failed'); }
    const info = await resp.json();
    t.key_fingerprint = info.fingerprint; t.key_created_at = info.key_created_at; t.encryption_mode = info.mode;
    form.dataset.keyNotice = 'New key active. Export it now.';
    updateTargetEncryption(form, t);
    showToast('Key rotated', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function importTargetKey(form) {
  const t = form._target;
  const file = form.elements['key_file'].files[0];
  if (!t || !t.id) return;
  if (!file) { showToast('Choose a key file to import', 'error'); return; }
  try {
    const keyfile = await file.text();
    const resp = await apiFetch(`/api/v1/targets/${t.id}/encryption/import`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keyfile, passphrase: form.elements['key_passphrase'].value })
    });
    if (!resp.ok) { const e = await resp.json().catch(() => ({})); throw new Error(e.error || 'Import failed'); }
    const info = await resp.json();
    t.key_fingerprint = info.fingerprint; t.key_created_at = info.key_created_at; t.encryption_mode = info.mode;
    form.elements['key_file'].value = '';
    form.dataset.keyNotice = '';
    updateTargetEncryption(form, t);
    showToast(`Key ${info.fingerprint.slice(0, 23)}… is now active`, 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function loadTargetIntoForm(form, t) {
  form.reset();
  form.dataset.targetId = t.id;
  form.elements['name'].value = t.name || '';
  form.elements['endpoint'].value = t.endpoint || '';
  form.elements['datastore'].value = t.datastore || '';
  form.elements['namespace'].value = t.namespace || '';
  form.elements['fingerprint'].value = t.fingerprint || '';
  form.elements['pxar_format'].value = t.pxar_format || 'v1';
  form.elements['tls_verify'].checked = !!t.tls_verify;
  const tok = form.querySelector('[name="auth_token"]');
  tok.value = '';
  tok.required = false;
  tok.placeholder = t.has_token ? 'leave blank to keep the current token' : 'no token stored — enter one';
  const hint = form.querySelector('#target-token-hint');
  if (hint) hint.innerText = 'Leave blank to keep the stored token, or enter a new one to replace it.';
  form.elements['encryption_mode'].value = t.encryption_mode || 'none';
  form.elements['master_public_key'].value = t.master_public_key || '';
  setFormLabels(form, t.labels);
  loadKeyRingOptions(form, t);
  form.dataset.keyNotice = '';
  updateTargetEncryption(form, t);
  renderTokenCheck(form, t);
}

// renderTokenCheck shows what PBS says the target's API token may do. Anything but
// ok stays visible until a check passes: FallBCK needs Datastore.Backup only.
function renderTokenCheck(form, t) {
  const box = form.querySelector('.target-token-check');
  if (!box) return;
  if (!t || !t.id) { box.hidden = true; return; }
  const c = t.token_check;
  const when = c && c.checked_at ? ` (checked ${new Date(c.checked_at).toLocaleString()})` : '';
  const store = `/datastore/${t.datastore}${t.namespace ? '/' + t.namespace.replace(/^\/+|\/+$/g, '') : ''}`;
  const tokenID = (c && c.token_id) || '<token id>';
  const fix = `<pre style="font-size: 11px; white-space: pre-wrap; margin: 6px 0 0;">proxmox-backup-manager acl list | grep '${rdEsc(tokenID)}'
proxmox-backup-manager acl update ${rdEsc(store)} DatastoreBackup --auth-id '${rdEsc(tokenID)}'
proxmox-backup-manager acl update &lt;path&gt; &lt;role&gt; --auth-id '${rdEsc(tokenID)}' --delete   # each other entry</pre>`;
  const button = can('targets:write') ? `<button type="button" class="btn btn-secondary btn-sm" style="margin-top: 6px;" data-id="${rdEsc(t.id)}" onclick="checkTargetToken(this)">Check now</button>` : '';
  let style = 'background: var(--bg-subtle);', html;
  if (!c) {
    html = `The token's permissions on PBS haven't been checked yet.`;
  } else if (c.status === 'ok') {
    html = `PBS confirms the token holds Datastore.Backup on this datastore and nothing else${rdEsc(when)}.`;
  } else if (c.status === 'error') {
    style = 'background: var(--warning-bg); border: 1px solid var(--warning-border);';
    html = `<strong>Couldn't check the token${rdEsc(when)}:</strong> ${rdEsc(c.error)}`;
  } else {
    const danger = c.status === 'missing';
    style = danger ? 'background: var(--danger-bg); border: 1px solid var(--danger-border);' : 'background: var(--warning-bg); border: 1px solid var(--warning-border);';
    html = (danger
      ? `<strong>The token has no Datastore.Backup on ${rdEsc(store)}${rdEsc(when)}.</strong> Backups to this target will fail.`
      : `<strong>The token can do more than FallBCK needs${rdEsc(when)}.</strong> Anyone who gets hold of it can do the same.`)
      + (c.findings && c.findings.length ? '<ul style="margin: 6px 0 0 18px;">' + c.findings.map(f => `<li><code>${rdEsc(f.path)}</code>: ${rdEsc(f.problem)}</li>`).join('') + '</ul>' : '')
      + `<div style="margin-top: 6px;">Give the token (<code>${rdEsc(tokenID)}</code>) the DatastoreBackup role on ${rdEsc(store)} or the whole datastore, and remove its other ACL entries:</div>${fix}`;
  }
  if (box.dataset.base === undefined) box.dataset.base = box.style.cssText;
  box.style.cssText = box.dataset.base + style;
  box.innerHTML = html + button;
  box.hidden = false;
}

async function checkTargetToken(btn) {
  const form = btn.closest('form');
  btn.disabled = true;
  btn.innerText = 'Checking…';
  try {
    const resp = await apiFetch(`/api/v1/targets/${btn.dataset.id}/token-check`, { method: 'POST' });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Token check failed');
    form._target = Object.assign({}, form._target, { token_check: data });
    renderTokenCheck(form, form._target);
  } catch (err) {
    showToast(err.message, 'error');
    btn.disabled = false;
    btn.innerText = 'Check now';
  }
}

function buildTargetPayload(form) {
  const fd = new FormData(form);
  return {
    name: fd.get('name'),
    target_type: fd.get('target_type') || 'pbs',
    endpoint: fd.get('endpoint'),
    datastore: fd.get('datastore'),
    namespace: fd.get('namespace') || '',
    auth_token: fd.get('auth_token') || '',
    fingerprint: fd.get('fingerprint') || '',
    tls_verify: fd.get('tls_verify') === 'on',
    pxar_format: fd.get('pxar_format') || 'v1',
    encryption_mode: fd.get('encryption_mode') || 'none',
    key_ring_id: fd.get('key_ring_id') || '',
    master_public_key: (fd.get('master_public_key') || '').trim(),
    labels: formLabels(form)
  };
}

// saveTarget creates (no id) or updates a target and returns the stored record
async function saveTarget(payload, id) {
  const resp = await apiFetch(id ? `/api/v1/targets/${id}` : '/api/v1/targets', {
    method: id ? 'PUT' : 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!resp.ok) {
    const errData = await resp.json().catch(() => ({}));
    throw new Error(errData.error || 'Failed to save target');
  }
  return resp.json();
}

function newTarget() {
  const form = targetForm();
  resetTargetForm(form);
  document.getElementById('target-modal-title').innerText = 'Add Proxmox Backup Server Target';
  document.getElementById('target-submit').innerText = 'Save Target';
  openModal('modal-add-target');
}

async function editTarget(id) {
  try {
    const resp = await apiFetch(`/api/v1/targets/${id}`);
    if (!resp.ok) throw new Error('Failed to load target');
    loadTargetIntoForm(targetForm(), await resp.json());
    document.getElementById('target-modal-title').innerText = 'Edit PBS Target';
    document.getElementById('target-submit').innerText = 'Save Changes';
    openModal('modal-add-target');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function submitTargetForm(e) {
  e.preventDefault();
  const form = e.target;
  const id = form.dataset.targetId || '';
  try {
    const t = await saveTarget(buildTargetPayload(form), id);
    showToast(id ? 'Backup target updated' : 'Backup target added successfully!', 'success');
    // A freshly generated key must be exported before the admin moves on: keep the
    // modal open on the saved target with the export action shown
    const freshKey = t.encryption_mode === 'encrypt' && t.key_fingerprint && (!id || form.dataset.keyExported !== t.key_fingerprint) && (!form._target || form._target.key_fingerprint !== t.key_fingerprint);
    if (freshKey) {
      loadTargetIntoForm(form, t);
      form.dataset.keyNotice = 'Export the key file now. Without it (or the server database and its master key) nothing on this target can be restored.';
      updateTargetEncryption(form, t);
      document.getElementById('target-modal-title').innerText = 'Export the encryption key';
      document.getElementById('target-submit').innerText = 'Save Changes';
      form.querySelector('.target-key-actions').scrollIntoView({ block: 'nearest' });
      return;
    }
    closeModal('modal-add-target');
    setTimeout(() => window.location.reload(), 800);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// Clone a target into another namespace (Targets page modal; the onboarding page
// calls cloneTarget directly)
function openCloneTarget(id, name, namespace) {
  const form = document.getElementById('clone-target-form');
  form.reset();
  form.dataset.targetId = id;
  document.getElementById('clone-target-source').innerText = name + (namespace ? ` (namespace ${namespace})` : ' (root namespace)');
  form.elements['name'].value = name + '-';
  openModal('modal-clone-target');
}

async function cloneTarget(id, payload) {
  const resp = await apiFetch(`/api/v1/targets/${id}/clone`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!resp.ok) {
    const errData = await resp.json().catch(() => ({}));
    throw new Error(errData.error || 'Failed to clone target');
  }
  return resp.json();
}

async function submitCloneTargetForm(e) {
  e.preventDefault();
  const form = e.target;
  const fd = new FormData(form);
  try {
    const t = await cloneTarget(form.dataset.targetId, { name: fd.get('name'), namespace: fd.get('namespace') });
    showToast(`Target ${t.name} created`, 'success');
    closeModal('modal-clone-target');
    setTimeout(() => window.location.reload(), 800);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ---- Job form: the Jobs modal and the onboarding page share the field partials ----
// (partials/job_fields_*.html, job_schedule.html) and these helpers. Every helper
// takes the form element; the modal wrappers pass their own.

function jobForm() { return document.getElementById('job-form'); }

// lines splits a textarea into trimmed, non-empty lines
function formLines(fd, name) {
  return (fd.get(name) || '').split('\n').map(p => p.trim()).filter(p => p.length > 0);
}

// setJobTypeIn switches the form between the per-type fieldsets and, when the form
// has an agent select, limits it to agents that can run the type
function setJobTypeIn(form, type) {
  const isDB = type === 'database';
  const isPVE = type === 'pve';
  const isDocker = type === 'docker';
  const isM365 = type === 'm365';
  const isVCS = type === 'vcs';
  const isRemote = type === 'remote';
  const isK8s = type === 'kubernetes'; // cluster jobs: only the onboarding form carries that fieldset
  const show = (id, on) => {
    const el = form.querySelector('#' + id);
    if (el) { el.hidden = !on; el.disabled = !on; }
  };
  show('job-fs-fields', !isDB && !isPVE && !isDocker && !isK8s && !isM365 && !isVCS && !isRemote);
  show('job-db-fields', isDB);
  show('job-pve-fields', isPVE);
  show('job-docker-fields', isDocker);
  show('job-m365-fields', isM365);
  show('job-vcs-fields', isVCS);
  show('job-remote-fields', isRemote);
  show('job-k8s-fields', isK8s);
  show('job-backup-group', !isDB && !isM365 && !isVCS && !isRemote); // those carry the group in their own config
  if (isVCS) updateVCSProvider(form);
  if (isRemote) updateRemoteJob(form);
  filterJobAgents(form, type);
  if (form.elements['db_engine']) setDBEngine(form.elements['db_engine'].value, form);
  else updateDBTarget(form);
}

function setJobType(type) { setJobTypeIn(jobForm(), type); }

// filterJobAgents limits the agent select (when the form has one) to agents that can
// run the type; database jobs also go by the engine: a kubernetes agent dumps from a
// pod (everything but SQL Server), a filesystem agent offers the engines it reported
function filterJobAgents(form, type) {
  const sel = form.elements['agent_id'];
  if (!sel || sel.tagName !== 'SELECT') return;
  const engine = form.elements['db_engine'] ? form.elements['db_engine'].value : '';
  let keep = false;
  for (const opt of sel.options) {
    if (!opt.value) continue;
    const agentType = opt.dataset.agentType || 'filesystem';
    let match = agentType === type;
    if (type === 'database') {
      const engines = (opt.dataset.dbEngines || '').split(',').filter(Boolean);
      if (agentType === 'filesystem') match = engines.length ? engines.includes(engine) : (opt.dataset.db === 'true' && engine !== 'mssql');
      else match = (agentType === 'kubernetes' || agentType === 'database') && engine !== 'mssql';
    }
    if (type === 'pve') match = agentType === 'filesystem' && opt.dataset.pve === 'true';
    if (type === 'docker') match = agentType === 'filesystem' && opt.dataset.docker === 'true';
    if (type === 'm365') match = agentType === 'filesystem'; // any agent with internet access
    if (type === 'remote') match = agentType === 'filesystem' && agentRunsRemote((opt.dataset.remoteBackends || '').split(',').filter(Boolean), remoteJobBackend(form));
    if (type === 'vcs') match = agentType === 'filesystem' && agentRunsVCS(opt.dataset.vcs === 'true', opt.dataset.vcsProviders, vcsProvider(form));
    opt.hidden = !match; opt.disabled = !match;
    if (match && opt.selected) keep = true;
  }
  if (!keep) sel.value = '';
}

// ---- Remote storage jobs ----

// remoteJobRemote is the selected remote's option in a job form (null = none)
function remoteJobRemote(form) {
  const sel = form.elements['remote_id'];
  return sel && sel.value ? sel.selectedOptions[0] : null;
}
function remoteJobBackend(form) { const o = remoteJobRemote(form); return o ? o.dataset.backend : ''; }

// agentRunsRemote mirrors db.Agent.CanRunRemoteBackend ('' = any backend)
function agentRunsRemote(backends, backend) {
  return backends.length > 0 && (!backend || backends.includes(backend));
}

const REMOTE_ROOT_HINTS = {
  s3: ['Buckets (one per line, optional)', 'Bucket, optionally with a prefix: <code>bucket</code> or <code>bucket/prefix</code>. Empty backs up every bucket the credential can see, found again at every run.'],
  azureblob: ['Containers (one per line, optional)', 'Container, optionally with a prefix: <code>container</code> or <code>container/prefix</code>. Empty backs up every container the credential can see, found again at every run.'],
  azurefiles: ['Shares (one per line, optional)', 'Share, optionally with a path: <code>share</code> or <code>share/dir</code>. Empty backs up every share the credential can see, found again at every run.'],
  smb: ['Shares (one per line, optional)', 'Share, optionally with a path: <code>share</code> or <code>share/dir</code>. Empty backs up every share the user can see (except the ones ending in $), found again at every run.'],
  sftp: ['Paths (one per line, optional)', 'Absolute paths on the server, e.g. <code>srv/data</code> for /srv/data. Empty backs up from /.'],
  ftp: ['Paths (one per line, optional)', 'Absolute paths on the server, e.g. <code>pub/data</code> for /pub/data. Empty backs up from /.'],
  webdav: ['Paths (one per line, optional)', 'Paths below the remote\'s URL. Empty backs up everything below it.'],
};

// updateRemoteJob fits the roots and profile fields to the selected remote and
// limits the agents to those that can read its backend
function updateRemoteJob(form) {
  const opt = remoteJobRemote(form);
  const box = form.querySelector('#job-remote-fields');
  if (!box) return;
  const [label, hint] = REMOTE_ROOT_HINTS[opt ? opt.dataset.backend : 's3'];
  box.querySelector('.remote-roots-label').innerText = label;
  box.querySelector('.remote-roots-hint').innerHTML = hint;
  const agentAuth = opt && opt.dataset.auth === 'agent';
  box.querySelector('.remote-profile-label').innerText = 'Agent credential profile' + (agentAuth ? ' (required: the remote keeps its credential on the agents)' : ' (optional)');
  form.elements['remote_profile'].required = !!agentAuth;
  box.querySelector('.remote-profile-cmd').innerText = opt ? `fallbck-agent remote profile create --name <name> --backend ${opt.dataset.backend} --endpoint ${opt.dataset.identity} ...` : 'fallbck-agent remote profile create';
  const typeEl = form.elements['job_type'];
  if ((typeEl ? typeEl.value : form.dataset.jobType) === 'remote') filterJobAgents(form, 'remote');
  if (typeof obRemoteAgentNote === 'function') obRemoteAgentNote(form);
}

function loadRemoteIntoForm(form, rc) {
  form.elements['remote_id'].value = rc.remote_id || '';
  form.elements['remote_roots'].value = (rc.roots || []).join('\n');
  form.elements['remote_include'].value = (rc.include || []).join('\n');
  form.elements['remote_exclude'].value = (rc.exclude || []).join('\n');
  form.elements['remote_split'].value = rc.split || 'single';
  form.elements['remote_backup_id'].value = rc.backup_id || '';
  form.elements['remote_profile'].value = rc.profile || '';
  updateRemoteJob(form);
}

function buildRemoteConfig(form, fd) {
  return {
    remote_id: fd.get('remote_id') || '',
    roots: formLines(fd, 'remote_roots'),
    include: formLines(fd, 'remote_include'),
    exclude: formLines(fd, 'remote_exclude'),
    split: fd.get('remote_split') || 'single',
    backup_id: (fd.get('remote_backup_id') || '').trim(),
    profile: (fd.get('remote_profile') || '').trim()
  };
}

// ---- Git repository (VCS) jobs ----

// vcsProvider is the provider of the connection selected in a job form ('' = none)
function vcsProvider(form) {
  const sel = form.elements['vcs_connection_id'];
  const opt = sel && sel.selectedOptions[0];
  return opt && opt.value ? opt.dataset.provider || '' : '';
}

// agentRunsVCS mirrors db.Agent.CanRunVCSProvider: git jobs need a recent enough
// git, other providers an agent that reports them (older agents report none)
function agentRunsVCS(hasGit, providers, provider) {
  if (!hasGit) return false;
  if (!provider || provider === 'git') return true;
  const list = Array.isArray(providers) ? providers : (providers || '').split(',').filter(Boolean);
  return list.includes(provider);
}

// gitVersionOK mirrors vcs.GitVersionOK (2.31 or newer) for agents loaded from the API
function gitVersionOK(v) {
  const m = /^(\d+)\.(\d+)/.exec(v || '');
  if (!m) return false;
  const major = parseInt(m[1]), minor = parseInt(m[2]);
  return major > 2 || (major === 2 && minor >= 31);
}

// updateVCSProvider shows the fields of the selected connection's provider (elements
// list theirs in data-providers) and limits the agents to those that can run it
function updateVCSProvider(form) {
  const provider = vcsProvider(form) || 'gitlab';
  const box = form.querySelector('#job-vcs-fields') || form;
  box.querySelectorAll('[data-providers]').forEach(el => { el.hidden = !el.dataset.providers.split(' ').includes(provider); });
  // A GitHub App has no user: no stars, no gists (the API refuses them too)
  const sel = form.elements['vcs_connection_id'];
  const app = !!(sel && sel.selectedOptions[0] && sel.selectedOptions[0].dataset.auth === 'github_app');
  box.querySelectorAll('[data-user-only]').forEach(el => { if (app) el.hidden = true; });
  const typeEl = form.elements['job_type'];
  if ((typeEl ? typeEl.value : form.dataset.jobType) === 'vcs') filterJobAgents(form, 'vcs');
  if (typeof obVCSAgentNote === 'function') obVCSAgentNote(form);
}

function loadVCSIntoForm(form, vc) {
  const wl = vc.workloads || {};
  form.elements['vcs_connection_id'].value = vc.connection_id || '';
  form.elements['vcs_groups'].value = (vc.groups || []).join('\n');
  form.elements['vcs_exclude'].value = (vc.exclude || []).join('\n');
  form.elements['vcs_repositories'].value = (vc.repositories || []).join('\n');
  form.elements['vcs_include_subgroups'].checked = vc.include_subgroups !== false;
  form.elements['vcs_archived'].checked = vc.archived !== false;
  form.elements['vcs_forks'].checked = vc.forks !== false;
  form.elements['vcs_wl_lfs'].checked = wl.lfs !== false;
  form.elements['vcs_wl_wiki'].checked = wl.wiki !== false;
  form.elements['vcs_max_repo_size_gb'].value = vc.max_repo_size ? parseFloat((vc.max_repo_size / 2 ** 30).toFixed(2)) : '';
  form.elements['vcs_concurrency'].value = vc.concurrency || '';
  form.elements['vcs_profile'].value = vc.profile || '';
  form.elements['vcs_backup_id'].value = vc.backup_id || '';
  const gists = vc.gists || {};
  form.elements['vcs_starred'].checked = !!vc.starred;
  form.elements['vcs_wl_metadata'].checked = !!wl.metadata;
  form.elements['vcs_gists_own'].checked = !!gists.own;
  form.elements['vcs_gists_starred'].checked = !!gists.starred;
  form.elements['vcs_gist_users'].value = (gists.users || []).join('\n');
  form.elements['vcs_gist_ids'].value = (gists.ids || []).join('\n');
}

function buildVCSConfig(form, fd) {
  const on = (name) => fd.get(name) === 'on';
  const provider = vcsProvider(form);
  const gitlab = provider === 'gitlab' || provider === 'github';
  const github = provider === 'github';
  const gb = parseFloat(fd.get('vcs_max_repo_size_gb') || '0') || 0;
  const vc = {
    connection_id: fd.get('vcs_connection_id') || '',
    workloads: { lfs: on('vcs_wl_lfs'), wiki: gitlab && on('vcs_wl_wiki'), metadata: github && on('vcs_wl_metadata') },
    concurrency: parseInt(fd.get('vcs_concurrency') || '0') || 0,
    profile: (fd.get('vcs_profile') || '').trim(),
    backup_id: (fd.get('vcs_backup_id') || '').trim()
  };
  if (gitlab) {
    vc.groups = formLines(fd, 'vcs_groups');
    vc.exclude = formLines(fd, 'vcs_exclude');
    vc.include_subgroups = on('vcs_include_subgroups');
    vc.archived = on('vcs_archived');
    vc.forks = on('vcs_forks');
    vc.max_repo_size = Math.round(gb * 2 ** 30);
  }
  if (!gitlab || github) vc.repositories = formLines(fd, 'vcs_repositories');
  if (github) {
    delete vc.include_subgroups;
    vc.starred = on('vcs_starred');
    vc.gists = { own: on('vcs_gists_own'), starred: on('vcs_gists_starred'), users: formLines(fd, 'vcs_gist_users'), ids: formLines(fd, 'vcs_gist_ids') };
  }
  return vc;
}

// selectedAgentIsK8s: from the agent select, or from data-agent-type when the form
// has a fixed agent (onboarding)
function selectedAgentIsK8s(form = jobForm()) {
  const el = form.elements['agent_id'];
  if (el && el.tagName === 'SELECT') {
    const opt = el.options[el.selectedIndex];
    return !!(opt && opt.value && opt.dataset.agentType === 'kubernetes');
  }
  return form.dataset.agentType === 'kubernetes';
}

// A database job on a kubernetes agent needs the in-cluster target settings; the
// agent-side credential profile and TLS files do not apply there
function updateDBTarget(form = jobForm()) {
  const block = form.querySelector('#db-k8s-fields');
  if (!block) return;
  const typeEl = form.elements['job_type'];
  const type = typeEl ? typeEl.value : (form.dataset.jobType || 'filesystem');
  const k8s = selectedAgentIsK8s(form) && type === 'database';
  block.hidden = !k8s;
  block.querySelectorAll('input').forEach(c => { c.disabled = !k8s; });
  form.elements['db_k8s_namespace'].required = k8s;
  form.elements['db_profile'].disabled = k8s;
  form.elements['db_tls_ca_file'].disabled = k8s;
  const label = form.querySelector('#db-host-label');
  const mssql = form.elements['db_engine'] && form.elements['db_engine'].value === 'mssql';
  if (label) label.innerText = k8s ? 'Host (optional when a Service is given)' : mssql ? 'Host (host\\instance for a named instance)' : 'Host (or unix socket path)';
  updateDBProfiles(form);
}

// updateDBProfiles fills the credential-profile datalist with the names the selected
// agent reported in its inventory (names, engine, user and host only: the agent
// never sends passwords), narrowed to the chosen engine. The form's agent select
// carries them in data-db-profiles ("name:engine,..."); a fixed-agent form
// (onboarding) sets form.dataset.dbProfiles instead.
function updateDBProfiles(form = jobForm()) {
  const list = form.querySelector('#db-profile-list');
  const hint = form.querySelector('#db-profile-hint');
  if (!list) return;
  const sel = form.elements['agent_id'];
  let raw = form.dataset.dbProfiles || '';
  let host = form.dataset.hostname || '';
  let chosen = true;
  if (sel && sel.tagName === 'SELECT') {
    const opt = sel.options[sel.selectedIndex];
    chosen = !!(opt && opt.value);
    raw = chosen ? (opt.dataset.dbProfiles || '') : '';
    host = chosen ? (opt.dataset.hostname || '') : '';
  }
  const engine = form.elements['db_engine'] ? form.elements['db_engine'].value : '';
  const all = raw.split(',').filter(Boolean).map(p => { const i = p.indexOf(':'); return i < 0 ? { name: p, engine: '' } : { name: p.slice(0, i), engine: p.slice(i + 1) }; });
  const match = all.filter(p => !engine || !p.engine || p.engine === engine);
  list.innerHTML = '';
  match.forEach(p => { const o = document.createElement('option'); o.value = p.name; list.appendChild(o); });
  if (!hint) return;
  if (!chosen) hint.innerText = 'Choose an agent to see the profiles configured on it.';
  else if (match.length) hint.innerText = `Profiles on ${host || 'the agent'} for ${engine || 'this engine'}: ${match.map(p => p.name).join(', ')}`;
  else if (all.length) hint.innerText = `${host || 'The agent'} has no ${engine} profile (${all.map(p => p.name + ' [' + p.engine + ']').join(', ')}). Create one there: fallbck-agent database profile create --name <name> --engine ${engine} ...`;
  else hint.innerText = `No profiles reported by ${host || 'the agent'} yet. Create one on the host: fallbck-agent database profile create --name <name> --engine ${engine || '<engine>'} --user <user> --ask-password`;
  if (chosen && engine !== 'mssql') hint.innerText += ' With user, password and profile all blank, an agent running as root on the database host itself uses passwordless local access (PostgreSQL peer, MySQL/MariaDB socket, MongoDB without auth).';
}

function setDBEngine(engine, form = jobForm()) {
  form.querySelectorAll('.db-engine-opts').forEach(el => {
    const on = el.dataset.engine === engine;
    el.hidden = !on;
    el.querySelectorAll('input,select').forEach(c => { c.disabled = !on; });
  });
  const port = form.elements['db_port'];
  if (port) port.placeholder = { postgres: '5432', mysql: '3306', mongodb: '27017', mssql: '1433' }[engine] || '';
  // SQL Server: no gzip of the spool (native compression instead), user optional
  const mssql = engine === 'mssql';
  if (form.elements['db_compression']) form.elements['db_compression'].disabled = mssql;
  if (form.elements['db_user']) form.elements['db_user'].placeholder = mssql ? 'blank = Windows integrated authentication' : 'backup';
  const typeEl = form.elements['job_type'];
  filterJobAgents(form, typeEl ? typeEl.value : (form.dataset.jobType || 'filesystem'));
  updateDBTarget(form);
  updateDBProfiles(form);
}

// loadJobIntoForm fills every field of a job form from an API job record
function loadJobIntoForm(form, job) {
  form.reset();
  form.dataset.jobId = job.id;
  form.elements['name'].value = job.name || '';
  const jobType = job.job_type || 'filesystem';
  if (form.elements['job_type']) form.elements['job_type'].value = jobType;
  form.dataset.jobType = jobType;
  form.elements['agent_id'].value = job.agent_id || '';
  form.elements['target_id'].value = job.target_id || '';
  form.elements['backup_paths'].value = (job.backup_paths || []).join('\n');
  form.elements['exclude_paths'].value = (job.exclude_paths || []).join('\n');
  if (form.elements['one_file_system']) form.elements['one_file_system'].checked = !!job.one_file_system;
  setFormLabels(form, job.labels);
  const hint = form.querySelector('#db-password-hint');
  if (hint) hint.hidden = true;
  if (jobType === 'pve') {
    const pc = job.pve_config || {};
    form.elements['pve_data_paths'].value = (pc.data_paths || []).join('\n');
    form.elements['pve_exclude_paths'].value = (pc.exclude_paths || []).join('\n');
    form.elements['pve_include_root_home'].checked = pc.include_root_home !== false;
    form.elements['pve_include_guest_images'].checked = !!pc.include_guest_images;
  }
  if (jobType === 'docker') {
    const dc = job.docker_config || {};
    form.elements['docker_exclude_containers'].value = (dc.exclude_containers || []).join('\n');
    form.elements['docker_exclude_volumes'].value = (dc.exclude_volumes || []).join('\n');
    form.elements['docker_pause_containers'].value = (dc.pause_containers || []).join('\n');
    form.elements['docker_exclude_paths'].value = (dc.exclude_paths || []).join('\n');
    form.elements['docker_host_paths'].value = (dc.host_paths || []).join('\n');
    form.elements['docker_images'].value = dc.images || 'refs';
    form.elements['docker_include_unused_volumes'].checked = dc.include_unused_volumes !== false;
    form.elements['docker_include_stopped'].checked = dc.include_stopped !== false;
  }
  if (jobType === 'm365') {
    const mc = job.m365_config || {};
    const wl = mc.workloads || {};
    form.elements['m365_tenant_id'].value = mc.tenant_id || '';
    for (const k of ['mailboxes', 'onedrive', 'sites', 'teams', 'entra']) form.elements['m365_wl_' + k].checked = wl[k] !== false;
    const users = mc.users || {}, sites = mc.sites || {}, teams = mc.teams || {};
    form.elements['m365_user_groups'].value = (users.groups || []).join('\n');
    form.elements['m365_user_include'].value = (users.include || []).join('\n');
    form.elements['m365_user_exclude'].value = (users.exclude || []).join('\n');
    form.elements['m365_user_shared'].checked = users.shared !== false;
    form.elements['m365_user_unlicensed'].checked = !!users.unlicensed;
    form.elements['m365_site_include'].value = (sites.include || []).join('\n');
    form.elements['m365_site_exclude'].value = (sites.exclude || []).join('\n');
    form.elements['m365_team_include'].value = (teams.include || []).join('\n');
    form.elements['m365_team_exclude'].value = (teams.exclude || []).join('\n');
    form.elements['m365_mail_folder_excludes'].value = (mc.mail_folder_excludes || ['Deleted Items', 'Junk Email', 'Conversation History']).join('\n');
    form.elements['m365_exclude_types'].value = (mc.exclude_types || []).join('\n');
    form.elements['m365_exclude_paths'].value = (mc.exclude_paths || []).join('\n');
    form.elements['m365_concurrency'].value = mc.concurrency || '';
    form.elements['m365_backup_id'].value = mc.backup_id || '';
    form.elements['m365_profile'].value = mc.profile || '';
  }
  if (jobType === 'vcs') loadVCSIntoForm(form, job.vcs_config || {});
  if (jobType === 'remote') loadRemoteIntoForm(form, job.remote_config || {});
  if (jobType === 'database' && job.db_config) {
    const dc = job.db_config;
    form.elements['db_engine'].value = dc.engine || 'postgres';
    form.elements['db_host'].value = dc.host || '';
    form.elements['db_port'].value = dc.port || '';
    form.elements['db_user'].value = dc.user || '';
    form.elements['db_profile'].value = dc.profile || '';
    form.elements['db_databases'].value = (dc.databases || []).join('\n');
    form.elements['db_tls_mode'].value = (dc.tls && dc.tls.mode) || '';
    form.elements['db_tls_ca_file'].value = (dc.tls && dc.tls.ca_file) || '';
    form.elements['db_compression'].value = dc.compression || 'none';
    form.elements['db_backup_id'].value = dc.backup_id || '';
    if (hint) hint.hidden = !dc.has_password;
    const pg = dc.postgres || {}, my = dc.mysql || {}, mo = dc.mongodb || {};
    form.elements['pg_mode'].value = pg.mode || 'dump';
    form.elements['pg_format'].value = pg.format || 'custom';
    form.elements['pg_role_passwords'].value = pg.role_passwords || 'auto';
    form.elements['pg_globals'].checked = pg.globals !== false;
    form.elements['db_exclude_databases'].value = (dc.exclude_databases || []).join('\n');
    form.elements['db_extra_args'].value = (pg.extra_dump_args || my.extra_dump_args || mo.extra_args || []).join('\n');
    form.elements['my_single_transaction'].checked = my.single_transaction !== false;
    form.elements['my_include_binlogs'].checked = !!my.include_binlogs;
    form.elements['my_per_database'].checked = !!my.per_database;
    form.elements['mongo_read_preference'].value = mo.read_preference || '';
    form.elements['mongo_auth_source'].value = mo.auth_source || '';
    form.elements['mongo_auth_mechanism'].value = mo.auth_mechanism || '';
    form.elements['mongo_replica_set'].value = mo.replica_set || '';
    form.elements['mongo_oplog'].checked = mo.oplog !== false;
    const ms = dc.mssql || {};
    form.elements['ms_mode'].value = ms.mode || 'auto';
    form.elements['ms_full_every_days'].value = ms.full_every_days || 7;
    form.elements['ms_backup_dir'].value = ms.backup_dir || '';
    form.elements['ms_agent_dir'].value = ms.agent_dir || '';
    form.elements['ms_include_log'].checked = !!ms.include_log;
    form.elements['ms_compression'].checked = !!ms.compression;
    form.elements['ms_copy_only'].checked = !!ms.copy_only;
    const k8s = dc.kubernetes || {};
    form.elements['db_k8s_namespace'].value = k8s.namespace || '';
    form.elements['db_k8s_service'].value = k8s.service || '';
    form.elements['db_k8s_secret'].value = k8s.secret_name || '';
    form.elements['db_k8s_password_key'].value = k8s.password_key || '';
    form.elements['db_k8s_user_key'].value = k8s.user_key || '';
    form.elements['db_k8s_tools_image'].value = k8s.tools_image || '';
  }
  setJobTypeIn(form, jobType);
  form.elements['agent_id'].value = job.agent_id || '';
  updateDBTarget(form);
  form.elements['schedule_cron'].value = job.schedule_cron || '';
  form.elements['backup_id'].value = job.backup_id || '';
  form.elements['direct_pbs'].checked = !!job.direct_pbs;
  form.elements['enabled'].checked = !!job.enabled;
}

// buildJobPayload turns a job form into the API payload (filesystem, database,
// Proxmox VE and Docker types; kubernetes cluster jobs use buildK8sPayload)
function buildJobPayload(form) {
  const fd = new FormData(form);
  const typeEl = form.elements['job_type'];
  const payload = {
    name: fd.get('name'),
    agent_id: fd.get('agent_id'),
    target_id: fd.get('target_id'),
    schedule_cron: fd.get('schedule_cron') || '',
    labels: formLabels(form),
    backup_paths: formLines(fd, 'backup_paths'),
    exclude_paths: formLines(fd, 'exclude_paths'),
    one_file_system: fd.get('one_file_system') === 'on',
    enabled: fd.get('enabled') === 'on',
    direct_pbs: fd.get('direct_pbs') === 'on',
    backup_id: (fd.get('backup_id') || '').trim(),
    job_type: (typeEl ? typeEl.value : form.dataset.jobType) || 'filesystem'
  };

  if (payload.job_type === 'pve') {
    payload.backup_paths = [];
    payload.exclude_paths = [];
    payload.pve_config = {
      data_paths: formLines(fd, 'pve_data_paths'),
      exclude_paths: formLines(fd, 'pve_exclude_paths'),
      include_root_home: fd.get('pve_include_root_home') === 'on',
      include_guest_images: fd.get('pve_include_guest_images') === 'on'
    };
  }

  if (payload.job_type === 'docker') {
    payload.backup_paths = [];
    payload.exclude_paths = [];
    payload.docker_config = {
      exclude_containers: formLines(fd, 'docker_exclude_containers'),
      exclude_volumes: formLines(fd, 'docker_exclude_volumes'),
      pause_containers: formLines(fd, 'docker_pause_containers'),
      exclude_paths: formLines(fd, 'docker_exclude_paths'),
      host_paths: formLines(fd, 'docker_host_paths'),
      images: fd.get('docker_images') || 'refs',
      include_unused_volumes: fd.get('docker_include_unused_volumes') === 'on',
      include_stopped: fd.get('docker_include_stopped') === 'on'
    };
  }

  if (payload.job_type === 'm365') {
    payload.backup_paths = [];
    payload.exclude_paths = [];
    const on = (name) => fd.get(name) === 'on';
    payload.m365_config = {
      tenant_id: fd.get('m365_tenant_id') || '',
      workloads: { mailboxes: on('m365_wl_mailboxes'), onedrive: on('m365_wl_onedrive'), sites: on('m365_wl_sites'), teams: on('m365_wl_teams'), entra: on('m365_wl_entra') },
      users: { groups: formLines(fd, 'm365_user_groups'), include: formLines(fd, 'm365_user_include'), exclude: formLines(fd, 'm365_user_exclude'), shared: on('m365_user_shared'), unlicensed: on('m365_user_unlicensed') },
      sites: { include: formLines(fd, 'm365_site_include'), exclude: formLines(fd, 'm365_site_exclude') },
      teams: { include: formLines(fd, 'm365_team_include'), exclude: formLines(fd, 'm365_team_exclude') },
      mail_folder_excludes: formLines(fd, 'm365_mail_folder_excludes'),
      exclude_types: formLines(fd, 'm365_exclude_types'),
      exclude_paths: formLines(fd, 'm365_exclude_paths'),
      concurrency: parseInt(fd.get('m365_concurrency') || '0') || 0,
      backup_id: (fd.get('m365_backup_id') || '').trim(),
      profile: (fd.get('m365_profile') || '').trim()
    };
  }

  if (payload.job_type === 'vcs') {
    payload.backup_paths = [];
    payload.exclude_paths = [];
    payload.vcs_config = buildVCSConfig(form, fd);
  }

  if (payload.job_type === 'remote') {
    payload.backup_paths = [];
    payload.exclude_paths = [];
    payload.remote_config = buildRemoteConfig(form, fd);
  }

  if (payload.job_type === 'database') {
    payload.backup_paths = [];
    payload.exclude_paths = [];
    const engine = fd.get('db_engine');
    const dc = {
      engine: engine,
      host: (fd.get('db_host') || '').trim(),
      port: parseInt(fd.get('db_port') || '0') || 0,
      user: fd.get('db_user') || '',
      profile: fd.get('db_profile') || '',
      tls: { mode: fd.get('db_tls_mode') || '', ca_file: fd.get('db_tls_ca_file') || '' },
      databases: formLines(fd, 'db_databases'),
      exclude_databases: formLines(fd, 'db_exclude_databases'),
      compression: fd.get('db_compression') || 'none',
      backup_id: fd.get('db_backup_id') || ''
    };
    if (fd.get('db_password')) dc.password = fd.get('db_password');
    if (fd.get('db_clear_password') === 'on') dc.clear_password = true;
    if (selectedAgentIsK8s(form)) {
      dc.profile = '';
      dc.tls.ca_file = '';
      dc.kubernetes = {
        namespace: (fd.get('db_k8s_namespace') || '').trim(),
        service: (fd.get('db_k8s_service') || '').trim(),
        secret_name: (fd.get('db_k8s_secret') || '').trim(),
        password_key: (fd.get('db_k8s_password_key') || '').trim(),
        user_key: (fd.get('db_k8s_user_key') || '').trim(),
        tools_image: (fd.get('db_k8s_tools_image') || '').trim()
      };
    }
    if (engine === 'postgres') {
      dc.postgres = { mode: fd.get('pg_mode'), format: fd.get('pg_format'), role_passwords: fd.get('pg_role_passwords'), globals: fd.get('pg_globals') === 'on', extra_dump_args: formLines(fd, 'db_extra_args') };
    } else if (engine === 'mysql') {
      dc.mysql = { single_transaction: fd.get('my_single_transaction') === 'on', include_binlogs: fd.get('my_include_binlogs') === 'on', per_database: fd.get('my_per_database') === 'on', extra_dump_args: formLines(fd, 'db_extra_args') };
    } else if (engine === 'mssql') {
      dc.compression = 'none';
      dc.mssql = { mode: fd.get('ms_mode') || 'auto', full_every_days: parseInt(fd.get('ms_full_every_days') || '7') || 7, include_log: fd.get('ms_include_log') === 'on', compression: fd.get('ms_compression') === 'on', copy_only: fd.get('ms_copy_only') === 'on', backup_dir: (fd.get('ms_backup_dir') || '').trim(), agent_dir: (fd.get('ms_agent_dir') || '').trim() };
    } else if (engine === 'mongodb') {
      dc.mongodb = { oplog: fd.get('mongo_oplog') === 'on', read_preference: fd.get('mongo_read_preference') || '', auth_source: fd.get('mongo_auth_source') || '', auth_mechanism: fd.get('mongo_auth_mechanism') || '', replica_set: fd.get('mongo_replica_set') || '', extra_args: formLines(fd, 'db_extra_args') };
    }
    payload.db_config = dc;
  }
  return payload;
}

// saveJob creates (no id) or updates a job and returns the stored record
async function saveJob(payload, jobId) {
  const resp = await apiFetch(jobId ? `/api/v1/jobs/${jobId}` : '/api/v1/jobs', {
    method: jobId ? 'PUT' : 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!resp.ok) {
    const errData = await resp.json().catch(() => ({}));
    throw new Error(errData.error || 'Failed to save job');
  }
  return resp.json();
}

async function editJob(jobId) {
  try {
    const resp = await apiFetch(`/api/v1/jobs/${jobId}`);
    if (!resp.ok) throw new Error('Failed to load job');
    loadJobIntoForm(jobForm(), await resp.json());
    document.getElementById('job-modal-title').innerText = 'Edit Backup Job';
    document.getElementById('job-submit').innerText = 'Save Changes';
    openModal('modal-add-job');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function submitJobForm(e) {
  e.preventDefault();
  const form = e.target;
  const jobId = form.dataset.jobId || '';
  try {
    await saveJob(buildJobPayload(form), jobId);
    showToast(jobId ? 'Backup job updated' : 'Backup job created successfully!', 'success');
    closeModal('modal-add-job');
    setTimeout(() => window.location.reload(), 800);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// triggerJob starts a run and returns the run record ({id, status, ...}) as the API reports it
async function triggerJob(jobId) {
  const resp = await apiFetch(`/api/v1/jobs/${jobId}/run`, { method: 'POST' });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    throw new Error(err.error || 'Failed to trigger job');
  }
  return resp.json().catch(() => ({}));
}

async function triggerJobRun(jobId) {
  if (!confirm('Start an immediate backup execution for this job?')) return;
  try {
    const run = await triggerJob(jobId);
    showToast('Backup run initiated!', 'success');
    // Straight to the run's own page (live phase); the list is the fallback
    setTimeout(() => window.location.href = run.id ? `/runs/${run.id}` : '/runs', 600);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ---- Backup Jobs page filters ---------------------------------------------------
// Client-side over the rendered rows; the state lives in the URL, so links such as
// /jobs?type=kubernetes (the old Kubernetes page redirects there) open filtered.

const JOB_FILTERS = ['type', 'enabled', 'lastrun', 'agent', 'target', 'schedule'];

function initJobFilters() {
  const bar = document.getElementById('job-filters');
  if (!bar) return;
  const q = new URLSearchParams(window.location.search);
  JOB_FILTERS.forEach(k => {
    const el = bar.querySelector(`[name="f_${k}"]`);
    if (!el) return;
    if (q.get(k)) el.value = q.get(k);
    el.addEventListener('change', applyJobFilters);
  });
  const edit = q.get('edit'); // a link from the new UI
  applyJobFilters();
  if (edit) document.querySelector(`button[onclick$="Job('${CSS.escape(edit)}')"][data-perm="jobs:write"]`)?.click();
}

function applyJobFilters() {
  const bar = document.getElementById('job-filters');
  if (!bar) return;
  const want = {};
  JOB_FILTERS.forEach(k => { want[k] = (bar.querySelector(`[name="f_${k}"]`) || {}).value || ''; });
  let shown = 0;
  document.querySelectorAll('tr.job-row').forEach(row => {
    const d = row.dataset;
    // "running" covers every state of a run that has not ended yet
    const lastrun = RUN_ACTIVE.includes(d.lastrun) ? 'running' : d.lastrun;
    const ok = (!want.type || d.type === want.type) && (!want.enabled || d.enabled === want.enabled) &&
      (!want.lastrun || lastrun === want.lastrun) && (!want.agent || d.agent === want.agent) &&
      (!want.target || d.target === want.target) && (!want.schedule || d.schedule === want.schedule);
    row.hidden = !ok;
    if (ok) shown++;
  });
  const count = document.getElementById('job-count');
  if (count) count.innerText = shown;
  const none = document.getElementById('job-no-match');
  if (none) none.hidden = shown !== 0;
  const q = new URLSearchParams();
  JOB_FILTERS.forEach(k => { if (want[k]) q.set(k, want[k]); });
  const qs = q.toString();
  history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : ''));
}

function clearJobFilters() {
  const bar = document.getElementById('job-filters');
  if (!bar) return;
  JOB_FILTERS.forEach(k => { const el = bar.querySelector(`[name="f_${k}"]`); if (el) el.value = ''; });
  applyJobFilters();
}

document.addEventListener('DOMContentLoaded', initJobFilters);

// ---- Kubernetes cluster job form ------------------------------------------------

function k8sJobForm() { return document.getElementById('k8s-job-form'); }

const K8S_DEFAULT_NS_EXCLUDES = ['kube-system', 'kube-node-lease', 'kube-public'];

function loadK8sJobIntoForm(form, job) {
  form.reset();
  form.dataset.jobId = job.id;
  setFormLabels(form, job.labels);
  form.elements['name'].value = job.name || '';
  form.elements['agent_id'].value = job.agent_id || '';
  form.elements['target_id'].value = job.target_id || '';
  form.elements['schedule_cron'].value = job.schedule_cron || '';
  form.elements['backup_id'].value = job.backup_id || '';
  form.elements['direct_pbs'].checked = !!job.direct_pbs;
  form.elements['enabled'].checked = !!job.enabled;
  const kc = job.k8s_config || {};
  const ns = kc.namespaces || {};
  const res = kc.resources || {};
  const vols = kc.volumes || {};
  form.elements['k8s_ns_include'].value = (ns.include || []).join('\n');
  form.elements['k8s_ns_exclude'].value = (ns.exclude || []).join('\n');
  form.elements['k8s_label_selector'].value = kc.label_selector || '';
  form.elements['k8s_resources_exclude'].value = (res.exclude_extra || []).join('\n');
  form.elements['k8s_include_secrets'].checked = res.include_secrets !== false;
  form.elements['k8s_volumes_mode'].value = vols.mode || 'all';
  form.elements['k8s_volumes_selector'].value = vols.label_selector || '';
  form.elements['k8s_volumes_skip_selector'].value = vols.skip_label_selector || '';
  form.elements['k8s_parallelism'].value = vols.parallelism || 2;
  const vns = vols.namespaces || {};
  form.elements['k8s_vol_ns_include'].value = (vns.include || []).join('\n');
  form.elements['k8s_vol_ns_exclude'].value = (vns.exclude || []).join('\n');
  form.elements['k8s_storage_classes'].value = (vols.storage_classes || []).join('\n');
  form.elements['k8s_exclude_storage_classes'].value = (vols.exclude_storage_classes || []).join('\n');
  form.elements['k8s_snapshot_overrides'].value = Object.entries(vols.snapshot_class_overrides || {}).map(([k, v]) => `${k}=${v}`).join('\n');
  form.elements['k8s_snapshot_timeout'].value = vols.snapshot_timeout || '';
  form.elements['k8s_volume_timeout'].value = vols.volume_timeout || '';
  form.elements['k8s_live_fallback'].checked = vols.allow_live_fallback !== false;
  form.elements['k8s_continue'].checked = vols.continue_on_error !== false;
}

function buildK8sPayload(form) {
  const fd = new FormData(form);
  const overrides = {};
  formLines(fd, 'k8s_snapshot_overrides').forEach(l => {
    const idx = l.indexOf('=');
    if (idx > 0) overrides[l.slice(0, idx).trim()] = l.slice(idx + 1).trim();
  });
  return {
    name: fd.get('name'),
    agent_id: fd.get('agent_id'),
    target_id: fd.get('target_id'),
    job_type: 'kubernetes',
    labels: formLabels(form),
    schedule_cron: fd.get('schedule_cron') || '',
    backup_paths: [],
    exclude_paths: [],
    enabled: fd.get('enabled') === 'on',
    direct_pbs: fd.get('direct_pbs') === 'on',
    backup_id: (fd.get('backup_id') || '').trim(),
    k8s_config: {
      namespaces: { include: formLines(fd, 'k8s_ns_include'), exclude: formLines(fd, 'k8s_ns_exclude') },
      label_selector: fd.get('k8s_label_selector') || '',
      resources: {
        exclude_extra: formLines(fd, 'k8s_resources_exclude'),
        include_secrets: fd.get('k8s_include_secrets') === 'on',
      },
      volumes: {
        mode: fd.get('k8s_volumes_mode'),
        label_selector: fd.get('k8s_volumes_selector') || '',
        skip_label_selector: fd.get('k8s_volumes_skip_selector') || '',
        // A volume namespace filter replaces the top-level one for PVCs; omitted
        // (null) when both fields are blank, so volumes inherit the API resources filter
        namespaces: (formLines(fd, 'k8s_vol_ns_include').length || formLines(fd, 'k8s_vol_ns_exclude').length)
          ? { include: formLines(fd, 'k8s_vol_ns_include'), exclude: formLines(fd, 'k8s_vol_ns_exclude') } : null,
        storage_classes: formLines(fd, 'k8s_storage_classes'),
        exclude_storage_classes: formLines(fd, 'k8s_exclude_storage_classes'),
        snapshot_class_overrides: overrides,
        allow_live_fallback: fd.get('k8s_live_fallback') === 'on',
        continue_on_error: fd.get('k8s_continue') === 'on',
        parallelism: parseInt(fd.get('k8s_parallelism') || '2'),
        snapshot_timeout: fd.get('k8s_snapshot_timeout') || '',
        volume_timeout: fd.get('k8s_volume_timeout') || '',
      },
    },
  };
}

async function editK8sJob(jobId) {
  try {
    const resp = await apiFetch(`/api/v1/jobs/${jobId}`);
    if (!resp.ok) throw new Error('Failed to load job');
    loadK8sJobIntoForm(k8sJobForm(), await resp.json());
    document.getElementById('k8s-job-modal-title').innerText = 'Edit Cluster Backup Job';
    document.getElementById('k8s-job-submit').innerText = 'Save Changes';
    openModal('modal-add-k8s-job');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function submitK8sJobForm(e) {
  e.preventDefault();
  const form = e.target;
  const jobId = form.dataset.jobId || '';
  try {
    await saveJob(buildK8sPayload(form), jobId);
    showToast(jobId ? 'Cluster job updated' : 'Cluster job created', 'success');
    closeModal('modal-add-k8s-job');
    setTimeout(() => window.location.reload(), 800);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// Agent status page: both actions reach the agent through a Temporal activity on
// its task queue, so they need it online; the API answers 504 when it is not
async function refreshAgentInventory(agentId) {
  const btn = document.getElementById('agent-refresh-btn');
  if (btn) { btn.disabled = true; btn.innerText = 'Refreshing…'; }
  try {
    const resp = await apiFetch(`/api/v1/agents/${agentId}/inventory`, { method: 'POST' });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error || `Inventory refresh failed (${resp.status})`);
    }
    showToast('Inventory refreshed', 'success');
    setTimeout(() => window.location.reload(), 500);
  } catch (err) {
    showToast(err.message, 'error');
    if (btn) { btn.disabled = false; btn.innerText = 'Refresh inventory'; }
  }
}

async function loadAgentLogs(agentId) {
  const btn = document.getElementById('agent-logs-btn');
  const card = document.getElementById('agent-logs-card');
  const pre = document.getElementById('agent-logs-pre');
  const meta = document.getElementById('agent-logs-meta');
  if (btn) { btn.disabled = true; btn.innerText = 'Fetching…'; }
  try {
    const resp = await apiFetch(`/api/v1/agents/${agentId}/logs`, { method: 'POST' });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(body.error || `Log fetch failed (${resp.status})`);
    const text = (body.lines || '').replace(/\s+$/, '');
    const count = text ? text.split('\n').length : 0;
    if (pre) pre.innerText = text || '(the agent has no buffered log lines)';
    if (meta) meta.innerText = `${count} lines · level ${body.level || '?'} · ${body.at ? new Date(body.at).toLocaleString() : ''}`;
    if (card) { card.hidden = false; card.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    if (btn) { btn.disabled = false; btn.innerText = 'View logs'; }
  }
}

// Self-update: per-agent auto-update opt-in and a one-off "update now"
async function submitAgentLabels(e, agentId) {
  e.preventDefault();
  try {
    const resp = await apiFetch(`/api/v1/agents/${agentId}/labels`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ labels: formLabels(e.target) })
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to save labels');
    }
    showToast('Labels saved', 'success');
    setTimeout(() => window.location.reload(), 500);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function toggleAgentAutoUpdate(agentId, enable) {
  try {
    const resp = await apiFetch(`/api/v1/agents/${agentId}/auto-update`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled: enable })
    });
    if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).error || 'Failed to toggle auto-update');
    showToast(enable ? 'Auto-update enabled — the agent updates on its next heartbeat when the server is newer' : 'Auto-update disabled', 'success');
    setTimeout(() => window.location.reload(), 700);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function requestAgentUpdate(agentId) {
  try {
    const resp = await apiFetch(`/api/v1/agents/${agentId}/update`, { method: 'POST' });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || 'Failed to request the update');
    showToast(`Update to v${data.version} requested — applied on the agent's next heartbeat (~30s) once no backup is running`, 'success');
    setTimeout(() => window.location.reload(), 700);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function toggleAgentDebug(agentId, enable) {
  try {
    const resp = await apiFetch(`/api/v1/agents/${agentId}/debug`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: enable })
    });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.error || 'Failed to toggle debug logging');
    }
    showToast(enable ? 'Debug logging enabled — the agent applies it on its next heartbeat (~30s)' : 'Debug logging disabled', 'success');
    setTimeout(() => window.location.reload(), 700);
  } catch (err) {
    showToast(err.message, 'error');
  }
}


async function revokeToken(tokenId) {
  if (!confirm('Invalidate this enrollment token? Agents can no longer enroll with it.')) return;
  try {
    const resp = await apiFetch(`/api/v1/tokens/${tokenId}`, { method: 'DELETE' });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.error || 'Failed to revoke token');
    }
    showToast('Enrollment token invalidated', 'success');
    setTimeout(() => window.location.reload(), 600);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function cancelRun(runId) {
  if (!confirm('Cancel this backup run? The agent will stop uploading and the run is marked cancelled.')) return;

  try {
    const resp = await apiFetch(`/api/v1/runs/${runId}/cancel`, { method: 'POST' });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to cancel run');
    }
    const data = await resp.json();
    showToast(data.status === 'cancelled' ? 'Run cancelled' : 'Cancellation requested', 'success');
    setTimeout(() => window.location.reload(), 800);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function deleteResource(type, id) {
  if (!confirm(`Are you sure you want to delete this ${type}?`)) return;

  try {
    const resp = await apiFetch(`/api/v1/${type}/${id}`, { method: 'DELETE' });
    if (!resp.ok) throw new Error(`Failed to delete ${type}`);
    showToast(`${type} deleted`, 'success');
    setTimeout(() => window.location.reload(), 600);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ===== Run detail page =========================================================

let _runDetail = null;

function rdBytes(n) {
  if (n === undefined || n === null) return '-';
  n = Number(n);
  if (!isFinite(n)) return '-';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(2)) + ' ' + u[i];
}
function rdEsc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function rdStatus(s) {
  const m = {
    completed: ['badge-success', 'Completed'], running: ['badge-warning', 'Running'],
    failed: ['badge-danger', 'Failed'], partial: ['badge-warning', 'Partial'],
    cancelling: ['badge-warning', 'Cancelling'],
    cancelled: ['badge-neutral', 'Cancelled'], pending: ['badge-neutral', 'Pending'],
  };
  const [cls, label] = m[s] || ['badge-neutral', s || 'Unknown'];
  return `<span class="badge ${cls}"><span class="badge-dot"></span> ${rdEsc(label)}</span>`;
}
function rdCard(title, body, opts) {
  const o = opts || {};
  return `<div class="card" style="margin-bottom: 16px;">
    <div class="card-header"><h3 class="card-title">${rdEsc(title)}</h3>${o.actions || ''}</div>
    <div style="padding: ${o.pad || '16px'};">${body}</div></div>`;
}
function rdKV(pairs) {
  const cells = pairs.filter(p => p && p[1] !== undefined && p[1] !== null && p[1] !== '')
    .map(([k, v]) => `<div><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.03em;">${rdEsc(k)}</div><div style="font-size:14px;margin-top:2px;">${v}</div></div>`).join('');
  return `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;">${cells}</div>`;
}
function rdTable(headers, rows) {
  if (!rows.length) return '<p style="color:var(--text-muted);font-size:13px;">None.</p>';
  const th = headers.map(h => `<th>${rdEsc(h)}</th>`).join('');
  const tr = rows.map(r => `<tr>${r.map(c => `<td style="font-size:13px;">${c}</td>`).join('')}</tr>`).join('');
  return `<div class="table-container"><table><thead><tr>${th}</tr></thead><tbody>${tr}</tbody></table></div>`;
}
function rdChips(items) {
  if (!items || !items.length) return '<span style="color:var(--text-muted);font-size:13px;">None.</span>';
  return items.map(i => `<code style="display:inline-block;margin:2px 4px 2px 0;font-size:12px;">${rdEsc(i)}</code>`).join('');
}
function rdPre(text) {
  return `<pre style="background:var(--bg-subtle);padding:12px;border-radius:var(--radius-sm);font-size:12px;white-space:pre-wrap;word-break:break-word;max-height:420px;overflow:auto;margin:0;">${rdEsc(text)}</pre>`;
}
function rdMono(s) { return `<code style="font-family:var(--font-mono);font-size:12px;">${rdEsc(s)}</code>`; }
function rdShort(h) { return h ? String(h).slice(0, 12) : ''; }

let _runPollTimer = null;
const RUN_ACTIVE = ['pending', 'running', 'cancelling'];
async function loadRunDetail(runId) {
  const root = document.getElementById('run-detail-root');
  try {
    const resp = await apiFetch(`/api/v1/runs/${runId}`);
    if (!resp.ok) throw new Error(resp.status === 404 ? 'Run not found' : 'Failed to load run');
    const run = await resp.json();
    _runDetail = run;
    root.innerHTML = renderRun(run);
    if (_runPollTimer) clearTimeout(_runPollTimer);
    if (RUN_ACTIVE.includes(run.status)) {
      _runPollTimer = setTimeout(() => loadRunDetail(runId), 3500);
    }
  } catch (err) {
    if (!_runDetail) root.innerHTML = rdCard('Error', `<p style="color:var(--danger-text);">${rdEsc(err.message)}</p>`);
  }
}

function renderRun(run) {
  let duration = '-';
  if (run.start_time) {
    const end = run.end_time ? new Date(run.end_time) : new Date();
    const secs = Math.max(0, Math.round((end - new Date(run.start_time)) / 1000));
    duration = secs >= 3600 ? `${Math.floor(secs / 3600)}h ${Math.floor(secs % 3600 / 60)}m ${secs % 60}s`
      : secs >= 60 ? `${Math.floor(secs / 60)}m ${secs % 60}s` : `${secs}s`;
  }
  const d = run.details || {};
  const type = d.type || 'filesystem';
  const typeLabel = { filesystem: 'Filesystem', database: 'Database', kubernetes: 'Kubernetes', pve: 'Proxmox VE host', docker: 'Docker host', m365: 'Microsoft 365', vcs: 'Git repositories', remote: 'Remote storage' }[type] || type;

  const active = RUN_ACTIVE.includes(run.status);
  let html = '';
  if (active) html += `<div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;color:var(--text-muted);font-size:13px;"><span class="badge badge-warning"><span class="badge-dot"></span> Live</span> auto-refreshing every few seconds…</div>`;
  html += rdCard(run.job_name || 'Backup run', rdKV([
    ['Status', rdStatus(run.status)],
    ['Type', rdEsc(typeLabel)],
    ['Agent', rdEsc(run.agent_name || '-')],
    ['Started', run.start_time ? rdEsc(new Date(run.start_time).toLocaleString()) : '-'],
    ['Duration', rdEsc(duration)],
    ['PBS snapshot', run.pbs_snapshot_id ? rdMono(run.pbs_snapshot_id) : '-'],
    ['Encryption', run.key_fingerprint ? `AES-256-GCM, key ${rdMono(rdShort(run.key_fingerprint.replace(/:/g, '')))}` : 'none'],
  ]));

  html += rdCard('Transfer', rdKV([
    ['Protected data', rdBytes(run.bytes_scanned)],
    ['Uploaded to PBS', rdBytes(run.bytes_uploaded)],
    ['Deduplication', run.dedup_ratio ? run.dedup_ratio.toFixed(2) + 'x' : '-'],
    ['Chunks', run.chunk_count != null ? String(run.chunk_count) : '-'],
  ]));

  if (run.error_message) {
    html += rdCard(run.status === 'partial' ? 'Failed units' : 'Error', rdPre(run.error_message));
  }

  // Live progress while running; after a failed or cancelled run, the last reported
  // per-item statuses are what remains when the agent never produced a detail blob
  const m = d.manifest || {};
  const hasItemDetail = (m.volumes && m.volumes.length) || (m.databases && m.databases.length) || (m.units && m.units.length) || (m.repositories && m.repositories.length) || (m.roots && m.roots.length) || d.archives;
  const items = run.progress && run.progress.items ? Object.keys(run.progress.items).length : 0;
  if (active && run.progress) html += renderProgress(run.progress);
  else if (!active && items && !hasItemDetail) html += renderProgress(run.progress, true);

  if (type === 'database') html += renderDBDetail(d.manifest || {});
  else if (type === 'kubernetes') html += renderK8sDetail(d.manifest || {});
  else if (type === 'pve') html += renderPVEDetail(d.manifest || {});
  else if (type === 'docker') html += renderDockerDetail(d.manifest || {});
  else if (type === 'm365') html += renderM365Detail(d.manifest || {});
  else if (type === 'vcs') html += renderVCSDetail(d.manifest || {});
  else if (type === 'remote') html += renderRemoteDetail(d.manifest || {});
  else if (d.archives || d.paths) html += renderFsDetail(d);

  if (run.log_tail) html += rdCard('Agent log (captured at the run)', rdPre(run.log_tail));

  if (run.details && Object.keys(run.details).length) {
    html += `<details style="margin-bottom:16px;"><summary style="cursor:pointer;padding:12px 16px;background:var(--bg-subtle);border-radius:var(--radius-sm);font-weight:600;font-size:13px;">Raw details JSON</summary>${rdPre(JSON.stringify(run.details, null, 2))}</details>`;
  }
  return html;
}

function renderFsDetail(d) {
  let body = '';
  body += `<div style="margin-bottom:12px;"><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Paths</div>${rdChips(d.paths)}</div>`;
  if (d.exclude_paths && d.exclude_paths.length)
    body += `<div style="margin-bottom:12px;"><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Exclude patterns</div>${rdChips(d.exclude_paths)}</div>`;
  const rows = (d.archives || []).map(a => [
    rdMono(a.name), rdEsc(a.kind || ''), rdBytes(a.size_bytes),
    String(a.chunks || 0), String(a.new_chunks || 0), String(a.reused_chunks || 0),
    a.dedup ? a.dedup.toFixed(2) + 'x' : '-',
  ]);
  body += `<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-bottom:4px;">Archives</div>` +
    rdTable(['Archive', 'Kind', 'Size', 'Chunks', 'New', 'Reused', 'Dedup'], rows);
  if (d.reuse) {
    const r = d.reuse;
    body += `<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Change detection</div>` + rdKV([
      ['Files', String(r.files)], ['Unchanged (not re-read)', String(r.reused_files)],
      ['Reused content', rdBytes(r.reused_bytes)], ['Referenced previous chunks', rdBytes(r.injected_bytes)],
      ['Runs re-read (padding)', r.rejected_runs ? String(r.rejected_runs) : '0'],
    ]);
  }
  if (d.warnings && d.warnings.length) {
    body += `<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Warnings</div>` +
      rdTable(['Path', 'Message'], d.warnings.map(w => [rdMono(w.path || ''), rdEsc(w.message)]));
    if (d.warnings_omitted) body += `<p style="font-size:13px;color:var(--text-muted);margin-top:6px;">+${d.warnings_omitted} more warnings not listed.</p>`;
  }
  return rdCard('Filesystem archives (format ' + rdEsc(d.format || '-') + ')', body);
}

function renderDBDetail(m) {
  const srv = m.server || {};
  let html = rdCard('Database server', rdKV([
    ['Engine', rdEsc(m.engine)], ['Version', rdEsc(srv.version || '-')],
    ['Host', rdEsc((srv.host || '') + (srv.port ? ':' + srv.port : ''))],
    ['Flavor', rdEsc(srv.flavor || '')], ['Replica', srv.is_replica ? 'yes' : ''],
  ]));
  const dbRows = (m.databases || []).map(db => [
    rdEsc(db.name), rdEsc(db.format || ''), rdBytes(db.size_bytes),
    db.sha256 ? rdMono(rdShort(db.sha256)) : '-', db.duration_ms ? (db.duration_ms / 1000).toFixed(1) + 's' : '-',
  ]);
  html += rdCard('Databases', rdTable(['Database', 'Format', 'Size', 'SHA256', 'Duration'], dbRows));

  if (m.postgres && m.postgres.basebackup) {
    const b = m.postgres.basebackup;
    html += rdCard('PostgreSQL basebackup', rdKV([
      ['Mode', rdEsc(m.postgres.mode)], ['Timeline', b.timeline], ['Compression', rdEsc(b.compression)],
      ['WAL start', rdMono(b.wal_start_lsn || '')], ['WAL end', rdMono(b.wal_end_lsn || '')],
      ['WAL files', rdEsc([b.wal_start_file, b.wal_end_file].filter(Boolean).join(' … '))],
    ]));
  }
  if (m.mysql) {
    html += rdCard('MySQL dump', rdKV([
      ['Flavor', rdEsc(m.mysql.flavor || '')], ['Layout', m.mysql.per_database ? 'one file per database' : 'single --all-databases file'],
      ['Dump files', String((m.mysql.dump_files || []).length)], ['Single transaction', m.mysql.single_transaction ? 'yes' : 'no'],
    ]));
  }
  if (m.mysql && m.mysql.binlog) {
    const bl = m.mysql.binlog;
    html += rdCard('MySQL binary logs', rdKV([
      ['Enabled', bl.enabled ? 'yes' : 'no'], ['Position', rdEsc((bl.file || '') + ':' + (bl.position ?? ''))],
      ['GTID', rdMono(bl.gtid || '')], ['Covers from', bl.covers_from ? rdMono(bl.covers_from.file + ':' + bl.covers_from.position) : ''],
      ['Covers to', bl.covers_to ? rdMono(bl.covers_to.file + ':' + bl.covers_to.position) : ''],
      ['Binlog files', bl.files ? String(bl.files.length) : '0'],
      ['Chain gap', bl.chain_gap ? 'yes' : ''], ['Chain reset', bl.chain_reset ? 'yes' : ''],
    ]));
  }
  if (m.mssql) {
    const ms = m.mssql;
    html += rdCard('SQL Server', rdKV([
      ['Edition', rdEsc(ms.edition || '')], ['Mode', rdEsc(ms.mode || '')],
      ['Backup directory', rdMono(ms.backup_dir || '') + (ms.agent_dir ? ' (agent: ' + rdMono(ms.agent_dir) + ')' : '')],
      ['Compression', ms.compression ? 'native' : 'none'], ['Checksum', ms.checksum ? 'yes' : 'no'], ['Copy-only', ms.copy_only ? 'yes' : ''],
    ]));
    const sets = (ms.backup_sets || []).map(b => [rdEsc(b.database), rdEsc(b.type), rdEsc(b.recovery_model || ''), rdMono(b.first_lsn || ''), rdMono(b.last_lsn || ''),
      rdBytes(b.compressed_bytes || b.backup_bytes || 0), rdMono(rdShort(b.backup_set_uuid || '')), rdEsc(b.reason || '')]);
    html += rdCard('SQL Server backup sets', rdTable(['Database', 'Type', 'Recovery', 'First LSN', 'Last LSN', 'Size', 'Set', 'Why this type'], sets));
    if (ms.skipped && ms.skipped.length) html += rdCard('Skipped databases', rdTable(['Database', 'Reason'], ms.skipped.map(x => [rdEsc(x.database), rdEsc(x.reason)])));
  }
  if (m.mongodb) {
    html += rdCard('MongoDB', rdKV([
      ['Oplog', m.mongodb.oplog ? 'captured' : 'no'], ['Read preference', rdEsc(m.mongodb.read_preference || '')],
      ['Databases', rdEsc((m.mongodb.databases || []).join(', '))], ['Per-database', m.mongodb.per_database ? 'yes' : 'no'],
    ]));
  }
  if ((m.warnings && m.warnings.length) || (m.notes && m.notes.length)) {
    let b = '';
    if (m.notes && m.notes.length) b += '<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Notes</div><ul style="margin:4px 0 12px 18px;font-size:13px;">' + m.notes.map(n => `<li>${rdEsc(n)}</li>`).join('') + '</ul>';
    if (m.warnings && m.warnings.length) b += '<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Warnings</div><ul style="margin:4px 0 0 18px;font-size:13px;">' + m.warnings.map(n => `<li>${rdEsc(n)}</li>`).join('') + '</ul>';
    html += rdCard('Notes & warnings', b);
  }
  if (m.restore && m.restore.commands && m.restore.commands.length)
    html += rdCard('Restore', (m.restore.summary ? `<p style="font-size:13px;margin-bottom:8px;">${rdEsc(m.restore.summary)}</p>` : '') + rdPre(m.restore.commands.join('\n')));
  return html;
}

function renderPVEDetail(m) {
  const h = m.host || {};
  const p = m.packages || {};
  let html = rdCard('Proxmox VE host', rdKV([
    ['Host', rdEsc(h.hostname || '')], ['Node', rdEsc(h.node || '')],
    ['pve-manager', rdEsc(h.pve_version || '-')], ['Kernel', rdEsc(h.kernel || '-')], ['OS', rdEsc(h.os || '-')],
    ['Packages', `${p.installed || 0} installed, ${p.manual || 0} manual`],
  ]));
  const guests = (m.guests || []).map(g => [String(g.vmid), rdEsc(g.type), rdEsc(g.name || ''), rdMono(g.config_file)]);
  html += rdCard('Guests (configuration only)', rdTable(['VMID', 'Type', 'Name', 'Config'], guests));
  const storages = (m.storages || []).map(s => [rdEsc(s.id), rdEsc(s.type), rdEsc(s.path || s.pool || s.export || ''), rdEsc((s.content || []).join(', ')), s.shared ? 'yes' : '', s.disabled ? 'yes' : '']);
  html += rdCard('Storages', rdTable(['ID', 'Type', 'Path / pool', 'Content', 'Shared', 'Disabled'], storages));
  const disks = (m.disks || []).map(d => [rdMono(d.path), rdEsc(d.model || ''), rdEsc(d.serial || ''), rdBytes(d.size_bytes), d.partition_table ? 'saved' : '-']);
  html += rdCard('Disks', rdTable(['Device', 'Model', 'Serial', 'Size', 'Partition table'], disks));
  const entries = (m.entries || []).map(e => [rdMono(e.name), rdMono(e.source), rdEsc(e.kind)]);
  let layout = rdTable(['Archive entry', 'Source', 'Kind'], entries);
  if (m.excludes && m.excludes.length) layout += `<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Excludes</div>${rdChips(m.excludes)}`;
  html += rdCard('Archive layout (' + rdEsc((m.snapshot || {}).archive || 'pve.pxar') + ')', layout);
  const failed = (m.collected || []).filter(c => c.error);
  if (failed.length || (m.warnings && m.warnings.length)) {
    let b = '';
    if (failed.length) b += '<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Collectors that failed (best effort)</div>' +
      rdTable(['Collector', 'Command', 'Error'], failed.map(c => [rdEsc(c.name), rdMono(c.command || ''), rdEsc(c.error)]));
    if (m.warnings && m.warnings.length) b += '<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Warnings</div><ul style="margin:4px 0 0 18px;font-size:13px;">' + m.warnings.map(n => `<li>${rdEsc(n)}</li>`).join('') + '</ul>';
    html += rdCard('Warnings', b);
  }
  if (m.restore && m.restore.commands && m.restore.commands.length)
    html += rdCard('Restore', (m.restore.summary ? `<p style="font-size:13px;margin-bottom:8px;">${rdEsc(m.restore.summary)}</p>` : '') +
      (m.restore.script ? `<p style="font-size:13px;margin-bottom:8px;">The full runbook is stored in the archive as <code>${rdEsc(m.restore.script)}</code>.</p>` : '') +
      rdPre(m.restore.commands.join('\n')));
  return html;
}

function renderDockerDetail(m) {
  const h = m.host || {};
  let html = rdCard('Docker host', rdKV([
    ['Host', rdEsc((m.generator || {}).hostname || h.hostname || '')], ['Docker', rdEsc(h.docker_version || '-') + (h.api_version ? ` (API ${rdEsc(h.api_version)})` : '')],
    ['OS', rdEsc(h.os || '-')], ['Kernel', rdEsc(h.kernel || '-')], ['Storage driver', rdEsc(h.storage_driver || '-')],
    ['Root dir', rdMono(h.root_dir || '-')], ['Volume access', rdEsc(h.volume_access || '-')],
    ['Swarm', rdEsc(h.swarm || 'inactive') + (h.swarm_manager ? ' (manager)' : '')],
    ['Containers', `${h.containers || 0} (${h.containers_running || 0} running)`],
  ]));
  const containers = (m.containers || []).map(c => [rdEsc(c.name), rdEsc(c.state || ''), rdEsc(c.image || ''), rdEsc(c.compose_project ? `${c.compose_project} / ${c.compose_service || ''}` : ''),
    rdEsc((c.mounts || []).filter(x => x.type === 'volume').map(x => x.volume).join(', ')), c.paused_for_backup ? 'paused' : '', rdEsc(c.skipped || '')]);
  html += rdCard('Containers', rdTable(['Name', 'State', 'Image', 'Compose', 'Volumes', 'Consistency', 'Skipped'], containers));
  const volumes = (m.volumes || []).map(v => [rdEsc(v.name), rdEsc(v.driver || ''), rdEsc((v.used_by || []).join(', ')), v.entry ? rdMono(v.entry) : '-', rdEsc(v.access || ''), rdEsc((v.paused_containers || []).join(', ')), rdEsc(v.skipped || '')]);
  html += rdCard('Volumes', rdTable(['Name', 'Driver', 'Used by', 'Archive entry', 'Access', 'Paused', 'Skipped'], volumes));
  const nets = (m.networks || []).filter(n => !n.builtin).map(n => [rdEsc(n.name), rdEsc(n.driver || ''), rdEsc((n.subnets || []).map(s => s.subnet).filter(Boolean).join(', ')), n.internal ? 'yes' : '', rdEsc((n.containers || []).join(', '))]);
  if (nets.length) html += rdCard('Networks (user-defined)', rdTable(['Name', 'Driver', 'Subnets', 'Internal', 'Containers'], nets));
  const compose = (m.compose_projects || []).map(p => [rdEsc(p.name), rdMono(p.working_dir || ''), rdEsc((p.services || []).join(', ')), rdEsc((p.archived || []).map(f => f.source).join(', ')) || '<span style="color:var(--warning-text)">none archived</span>']);
  if (compose.length) html += rdCard('Compose projects', rdTable(['Project', 'Working dir', 'Services', 'Archived files'], compose));
  const images = (m.images || []).map(i => [rdEsc((i.repo_tags || [])[0] || rdShort((i.id || '').replace('sha256:', ''))), rdEsc(((i.repo_digests || [])[0] || '').split('@')[1] || '').slice(0, 19), rdBytes(i.size_bytes || 0), i.saved ? 'saved' : (i.local ? 'local, not saved' : 'reference'), rdEsc((i.used_by || []).join(', '))]);
  html += rdCard('Images', rdTable(['Image', 'Digest', 'Size', 'In backup', 'Used by'], images));
  const entries = (m.entries || []).map(e => [rdMono(e.name), rdMono(e.source), rdEsc(e.kind)]);
  let layout = rdTable(['Archive entry', 'Source', 'Kind'], entries);
  if (m.host_paths && m.host_paths.length) layout += `<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Host paths</div>` + rdTable(['Path', 'Archive entry', 'Access', 'Skipped'], m.host_paths.map(h => [rdMono(h.path), h.entry ? rdMono(h.entry) : '-', rdEsc(h.access || ''), rdEsc(h.skipped || '')]));
  if (m.excludes && m.excludes.length) layout += `<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Excludes</div>${rdChips(m.excludes)}`;
  if (m.bind_mounts && m.bind_mounts.length) layout += `<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Bind mounts (archived only when listed as a host path)</div>` + rdTable(['Host path', 'Containers'], m.bind_mounts.map(b => [rdMono(b.source), rdEsc((b.containers || []).join(', '))]));
  html += rdCard('Archive layout (' + rdEsc((m.snapshot || {}).archive || 'docker.pxar') + ')', layout);
  const failed = (m.collected || []).filter(c => c.error);
  if (failed.length || (m.warnings && m.warnings.length)) {
    let b = '';
    if (failed.length) b += '<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Collectors that failed (best effort)</div>' +
      rdTable(['Collector', 'Source', 'Error'], failed.map(c => [rdEsc(c.name), rdMono(c.endpoint || ''), rdEsc(c.error)]));
    if (m.warnings && m.warnings.length) b += '<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Warnings</div><ul style="margin:4px 0 0 18px;font-size:13px;">' + m.warnings.map(n => `<li>${rdEsc(n)}</li>`).join('') + '</ul>';
    html += rdCard('Warnings', b);
  }
  if (m.restore && m.restore.commands && m.restore.commands.length)
    html += rdCard('Restore', (m.restore.summary ? `<p style="font-size:13px;margin-bottom:8px;">${rdEsc(m.restore.summary)}</p>` : '') +
      (m.restore.script ? `<p style="font-size:13px;margin-bottom:8px;">The full runbook is stored in the archive as <code>${rdEsc(m.restore.script)}</code>.</p>` : '') +
      rdPre(m.restore.commands.join('\n')));
  return html;
}

// Microsoft 365: the tenant, one row per unit snapshot (user, site, team), warnings
// and the restore notes
function renderM365Detail(m) {
  let html = '';
  const t = m.tenant || {};
  const units = m.units || [];
  const counts = { completed: 0, failed: 0, skipped: 0, cancelled: 0 };
  let downloaded = 0, items = 0;
  units.forEach(u => { counts[u.status] = (counts[u.status] || 0) + 1; (u.archives || []).forEach(a => { downloaded += a.downloaded || 0; items += a.items || 0; }); });
  html += rdCard('Microsoft 365 tenant', rdKV([
    ['Tenant', rdEsc(t.display_name || '-') + (t.id ? ` <span style="color:var(--text-muted);font-size:12px;">${rdEsc(t.id)}</span>` : '')],
    ['Agent', rdEsc((m.generator || {}).hostname || '-')],
    ['Units', `${units.length} (${counts.completed} completed, ${counts.failed} failed, ${counts.skipped} skipped)`],
    ['Items', String(items)],
    ['Fetched from Graph', rdBytes(downloaded)],
    ['Directory group', rdMono((m.job || {}).group || '-')],
  ]));
  if (units.length) {
    const rows = units.map(u => {
      const arch = (u.archives || []).map(a => `${rdEsc(a.name)}: ${a.items || 0}`).join(', ');
      let snap = '-';
      if (u.snapshot_time) snap = rdMono(new Date(u.snapshot_time * 1000).toISOString().replace(/\.\d+Z$/, 'Z'));
      const note = [u.error, ...(u.warnings || [])].filter(Boolean).map(rdEsc).join('<br>');
      return [rdEsc(u.kind), rdEsc(u.name), rdMono(u.group), rdStatus(u.status), arch || '-', snap, note || '-'];
    });
    html += rdCard('Units', rdTable(['Kind', 'Name', 'Group', 'Status', 'Items', 'Snapshot', 'Notes'], rows));
  }
  if (m.warnings && m.warnings.length) html += rdCard('Warnings', rdPre(m.warnings.join('\n')));
  if (m.restore) {
    const pairs = Object.keys(m.restore).sort().map(k => [rdEsc(k), rdEsc(m.restore[k])]);
    html += rdCard('Restore', rdKV(pairs));
  }
  return html;
}

// Git repositories: the source, one row per repository, warnings and the restore
// notes
// Remote storage: the remote, one row per root (with its own snapshot when the job
// splits per root), warnings
function renderRemoteDetail(m) {
  let html = '';
  const r = m.remote || {}, t = m.totals || {}, spec = m.spec || {};
  const roots = m.roots || [];
  const perRoot = spec.split === 'per_root';
  const rows = [
    ['Remote', `${rdEsc(r.name || '-')} <span style="color:var(--text-muted);font-size:12px;">${rdEsc(r.backend || '')}</span>`],
    ['Endpoint', rdMono(r.identity || '-')],
    ['Credential', r.profile ? `agent credential profile ${rdMono(r.profile)}` : "the remote's"],
    ['Roots', `${t.roots || 0}` + (t.failed ? ` (${t.failed} failed)` : '') + (m.discovered ? ', found at the start of the run (the job lists none)' : '')],
    ['Objects', `${t.objects || 0} (${rdBytes(t.bytes)})`],
    ['Snapshots', perRoot ? 'one per root' : 'one, a directory per root'],
    ['Group', rdMono((m.job || {}).group || '-')],
  ];
  if ((spec.include || []).length) rows.push(['Include', rdChips(spec.include)]);
  if ((spec.exclude || []).length) rows.push(['Exclude', rdChips(spec.exclude)]);
  html += rdCard('Remote storage', rdKV(rows));
  if (roots.length) {
    const head = ['Root', 'Status', 'Objects', 'Size'];
    if (perRoot) head.push('Snapshot');
    head.push('Notes');
    html += rdCard(`Roots (${roots.length})`, rdTable(head, roots.map(x => {
      const row = [rdMono(x.root || '/'), rdStatus(x.status), String(x.objects || 0), rdBytes(x.bytes)];
      if (perRoot) row.push(x.snapshot_id ? rdMono(x.snapshot_id) : rdMono(x.group || '-'));
      row.push([x.error, x.note].filter(Boolean).map(n => rdEsc(n.split('\n')[0].slice(0, 200))).join('<br>') || '-');
      return row;
    })));
  }
  if (m.warnings && m.warnings.length) html += rdCard(`Warnings (${m.warnings.length})`, '<ul style="margin:0 0 0 18px;font-size:13px;">' + m.warnings.slice(0, 200).map(w => `<li>${rdEsc(w)}</li>`).join('') + '</ul>' + (m.warnings.length > 200 ? `<p style="font-size:13px;color:var(--text-muted);">and ${m.warnings.length - 200} more in the raw details</p>` : ''));
  return html;
}

function renderVCSDetail(m) {
  let html = '';
  const src = m.source || {}, gen = m.generator || {}, t = m.totals || {};
  const repos = m.repositories || [];
  const providerLabel = { gitlab: 'GitLab', github: 'GitHub' }[src.provider] || 'git';
  const sourceRows = [
    ['Source', `${rdEsc(providerLabel)} ${rdMono(src.base_url || '-')}` + (src.version ? ` <span style="color:var(--text-muted);font-size:12px;">${rdEsc(src.version)}</span>` : '')],
  ];
  if (src.username) sourceRows.push(['Token of', rdEsc(src.username) + (src.is_admin ? ' (administrator)' : '')]);
  sourceRows.push(
    ['Repositories', `${t.repositories || 0} (${t.completed || 0} completed, ${t.stale || 0} stale, ${t.failed || 0} failed, ${t.skipped || 0} skipped)`],
    ['Mirrors', rdBytes(t.bytes)],
    ['git on the agent', rdEsc([gen.git_version, gen.lfs_version ? gen.lfs_version.split(' ')[0] : 'no git-lfs'].filter(Boolean).join(', ') || '-')],
    ['Group', rdMono((m.job || {}).group || '-')],
  );
  html += rdCard('Git repositories', rdKV(sourceRows));
  if (repos.length) {
    const statusOf = s => s === 'stale' ? 'partial' : s === 'skipped' ? 'cancelled' : s;
    const rows = repos.map(r => {
      const meta = (r.issues || r.pulls || r.comments || r.releases) ? `${r.issues || 0} issues, ${r.pulls || 0} PRs, ${r.comments || 0} comments, ${r.releases || 0} releases` : '';
      const flags = [r.kind === 'gist' ? 'gist' : '', r.wiki ? 'wiki' : '', r.archived ? 'archived' : '', r.fork ? 'fork' : '', meta].filter(Boolean).join(', ');
      const label = r.status === 'stale' ? 'Stale' : r.status === 'skipped' ? 'Skipped' : '';
      const status = label ? `<span class="badge ${r.status === 'stale' ? 'badge-warning' : 'badge-neutral'}"><span class="badge-dot"></span> ${label}</span>` : rdStatus(statusOf(r.status));
      const notes = [r.error, ...(r.warnings || [])].filter(Boolean).map(n => rdEsc(n.split('\n')[0].slice(0, 200)));
      if (r.status === 'stale' && r.last_fetched) notes.unshift('last fetched ' + rdEsc(new Date(r.last_fetched).toLocaleString()));
      return [
        rdMono(r.path), status, r.changed ? 'changed' : 'unchanged', String(r.refs || 0),
        rdBytes(r.bytes) + (r.lfs_bytes ? ` <span style="color:var(--text-muted);font-size:12px;">+ ${rdBytes(r.lfs_bytes)} LFS</span>` : ''),
        rdEsc(flags) || '-', notes.join('<br>') || '-',
      ];
    });
    html += rdCard(`Repositories (${repos.length})`, rdTable(['Path', 'Status', 'Fetch', 'Refs', 'Size', 'Includes', 'Notes'], rows));
  }
  if (m.warnings && m.warnings.length) html += rdCard('Warnings', '<ul style="margin:0 0 0 18px;font-size:13px;">' + m.warnings.map(w => `<li>${rdEsc(w)}</li>`).join('') + '</ul>');
  if (m.restore) {
    const r = m.restore;
    const cmds = [r.restore, r.push].filter(Boolean);
    html += rdCard('Restore', (cmds.length ? rdPre(cmds.join('\n')) : '') + (r.readme ? `<p style="font-size:13px;margin-top:8px;">Full instructions: ${rdEsc(r.readme)}.</p>` : ''));
  }
  return html;
}

function renderK8sDetail(m) {
  const k = m.kubernetes || {};
  const res = m.resources || {};
  let html = '';
  if (m.partial) html += rdCard('Incomplete run', `<p style="font-size:13px;margin:0;">The run ended before the API resources and the manifest were uploaded, so there is no resources snapshot for it. The volumes below finished (or failed) on their own before that; each completed one is a normal PBS snapshot in its own group and can be restored.</p>`);
  else html += rdCard('Cluster', rdKV([
    ['Cluster', rdEsc((m.generator || {}).cluster || '')], ['Server version', rdEsc(k.server_version || '')],
    ['CSI snapshots', k.snapshot_crd ? 'available' : 'not available'],
    ['Secrets included', res.secrets_included ? 'yes' : 'no'],
  ]));

  const vols = m.volumes || [];
  const vrows = vols.map(v => [
    rdEsc(v.namespace + '/' + v.pvc), rdEsc(v.mode || ''), rdEsc(v.consistency || ''),
    rdStatus(v.status === 'completed' ? 'completed' : v.status === 'skipped' || v.status === 'cancelled' ? 'cancelled' : 'failed'),
    rdBytes(v.bytes_uploaded), v.snapshot_id ? rdMono(rdShort(v.snapshot_id.split('/').pop())) : '-',
    v.error ? `<span style="color:var(--danger-text);">${rdEsc(v.error.split('\n')[0].slice(0, 160))}</span>` : rdEsc(v.note || ''),
  ]);
  const okCount = vols.filter(v => v.status === 'completed').length;
  const failCount = vols.filter(v => v.status === 'failed').length;
  html += rdCard(`Persistent volumes (${okCount}/${vols.length} ok${failCount ? `, ${failCount} failed` : ''})`,
    rdTable(['PVC', 'Mode', 'Consistency', 'Status', 'Uploaded', 'Snapshot', 'Notes'], vrows));
  if (m.partial) return html;

  const counts = res.counts || {};
  const crows = Object.keys(counts).sort().map(k => [rdMono(k), String(counts[k])]);
  let resBody = `<div style="margin-bottom:12px;"><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Namespaces</div>${rdChips(res.namespaces)}</div>`;
  resBody += `<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-bottom:4px;">Resource counts</div>` + rdTable(['Group/Resource', 'Count'], crows);
  if (res.excluded && res.excluded.length) resBody += `<div style="margin-top:12px;font-size:11px;color:var(--text-muted);text-transform:uppercase;">Excluded types</div>${rdChips(res.excluded)}`;
  if (res.failed_groups && res.failed_groups.length) resBody += `<div style="margin-top:12px;font-size:11px;color:var(--danger-text);text-transform:uppercase;">Discovery-failed API groups</div>${rdChips(res.failed_groups)}`;
  html += rdCard('API resources', resBody);

  const warns = (m.warnings || []).concat(res.warnings || []);
  if (warns.length) html += rdCard('Warnings', '<ul style="margin:0 0 0 18px;font-size:13px;">' + warns.map(w => `<li>${rdEsc(w)}</li>`).join('') + '</ul>');
  if (m.restore && m.restore.commands && m.restore.commands.length)
    html += rdCard('Restore', (m.restore.summary ? `<p style="font-size:13px;margin-bottom:8px;">${rdEsc(m.restore.summary)}</p>` : '') + rdPre(m.restore.commands.join('\n')));
  return html;
}

// renderProgress shows the live per-item table; final=true renders the same data
// for a finished run as its last reported state (items still "running" or "pending"
// when the run ended never completed)
function renderProgress(p, final = false) {
  let body = '';
  if (final) body += `<p style="font-size:13px;margin:0 0 12px;color:var(--text-muted);">Last state the agent reported before the run ended. Items marked completed were uploaded to PBS and can be restored; running or pending items did not finish.</p>`;
  else if (p.phase) body += `<div style="margin-bottom:12px;"><span style="font-size:11px;color:var(--text-muted);text-transform:uppercase;">Current step</span><div style="font-size:14px;margin-top:2px;">${rdEsc(p.phase)}</div></div>`;
  const items = p.items || {};
  const keys = Object.keys(items).sort((a, b) => (items[a].name || a).localeCompare(items[b].name || b));
  if (keys.length) {
    const done = keys.filter(k => ['completed', 'skipped'].includes(items[k].status)).length;
    const rows = keys.map(k => {
      const it = items[k];
      const st = it.status === 'completed' ? 'completed' : it.status === 'failed' ? 'failed' : it.status === 'skipped' ? 'cancelled' : it.status === 'running' ? 'running' : 'pending';
      return [
        rdEsc(it.name || k), rdStatus(st), rdEsc(it.mode || ''),
        it.bytes_uploaded ? rdBytes(it.bytes_uploaded) : '-',
        it.error ? `<span style="color:var(--danger-text);">${rdEsc(it.error.split('\n')[0].slice(0, 140))}</span>` : rdEsc(it.note || ''),
      ];
    });
    body += `<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-bottom:4px;">Items (${done}/${keys.length} done)</div>` +
      rdTable(['Item', 'Status', 'Mode', 'Uploaded', 'Detail'], rows);
  }
  if (!body) body = '<p style="color:var(--text-muted);font-size:13px;">Starting…</p>';
  return rdCard(final ? 'Per-item outcome' : 'Live progress', body);
}

function downloadRunDetails() {
  if (!_runDetail) return;
  const blob = new Blob([JSON.stringify(_runDetail, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `run-${_runDetail.id || 'details'}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}


// ===== Microsoft 365 tenants ===================================================
// The tenant fields live in the Tenants page modal form (class tenant-fields); every
// helper takes that container.

function tenantField(box, name) { return box.querySelector(`[name="${name}"]`); }

function updateTenantAuth(box) {
  if (!box) return;
  const method = tenantField(box, 'tenant_auth_method').value;
  box.querySelector('.tenant-secret-opts').hidden = method !== 'secret';
  box.querySelector('.tenant-certificate-opts').hidden = method !== 'certificate';
  box.querySelector('.tenant-agent-opts').hidden = method !== 'agent';
}

function buildTenantPayload(box) {
  const v = (name) => (tenantField(box, name).value || '').trim();
  const payload = {
    name: v('tenant_name'), tenant_id: v('tenant_tenant_id'), client_id: v('tenant_client_id'),
    auth_method: v('tenant_auth_method') || 'secret',
    secret: tenantField(box, 'tenant_secret').value || '',
    certificate_pem: v('tenant_certificate_pem'), key_pem: v('tenant_key_pem'),
    labels: formLabels(box, 'tenant_labels')
  };
  const exp = v('tenant_secret_expires');
  if (exp && payload.auth_method === 'secret') payload.secret_expires = new Date(exp + 'T00:00:00Z').toISOString();
  return payload;
}

function resetTenantFields(box) {
  for (const el of box.querySelectorAll('[name^="tenant_"]')) {
    if (el.type === 'checkbox') el.checked = false; else el.value = el.tagName === 'SELECT' ? 'secret' : '';
  }
  tenantField(box, 'tenant_secret').placeholder = '';
  updateTenantAuth(box);
}

function loadTenantIntoFields(box, t) {
  resetTenantFields(box);
  tenantField(box, 'tenant_name').value = t.name || '';
  setFormLabels(box, t.labels, 'tenant_labels');
  tenantField(box, 'tenant_tenant_id').value = t.tenant_id || '';
  tenantField(box, 'tenant_client_id').value = t.client_id || '';
  tenantField(box, 'tenant_auth_method').value = t.auth_method || 'secret';
  tenantField(box, 'tenant_secret').placeholder = t.has_secret ? 'leave blank to keep the stored secret' : '';
  tenantField(box, 'tenant_certificate_pem').placeholder = t.has_certificate ? 'leave blank to keep the stored certificate' : '-----BEGIN CERTIFICATE-----';
  if (t.secret_expires) tenantField(box, 'tenant_secret_expires').value = t.secret_expires.slice(0, 10);
  updateTenantAuth(box);
}

async function saveTenant(payload, id) {
  const resp = await apiFetch(id ? `/api/v1/m365/tenants/${id}` : '/api/v1/m365/tenants', {
    method: id ? 'PUT' : 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
  });
  if (!resp.ok) {
    const errData = await resp.json().catch(() => ({}));
    throw new Error(errData.error || 'Failed to save tenant');
  }
  return resp.json();
}

function tenantForm() { return document.getElementById('tenant-form'); }

function newTenant() {
  const form = tenantForm();
  form.dataset.tenantId = '';
  resetTenantFields(form);
  document.getElementById('tenant-modal-title').innerText = 'Add Microsoft 365 Tenant';
  openModal('modal-tenant');
}

async function editTenant(id) {
  try {
    const resp = await apiFetch(`/api/v1/m365/tenants/${id}`);
    if (!resp.ok) throw new Error('Failed to load tenant');
    const form = tenantForm();
    loadTenantIntoFields(form, await resp.json());
    form.dataset.tenantId = id;
    document.getElementById('tenant-modal-title').innerText = 'Edit Microsoft 365 Tenant';
    openModal('modal-tenant');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function submitTenantForm(e) {
  e.preventDefault();
  const form = e.target;
  try {
    const t = await saveTenant(buildTenantPayload(form), form.dataset.tenantId || '');
    showToast(`Tenant ${t.name} saved`, 'success');
    closeModal('modal-tenant');
    setTimeout(() => window.location.reload(), 600);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// testTenant asks the server to acquire a token and read the organization
async function testTenant(id, btn) {
  if (btn) { btn.disabled = true; btn.innerText = 'Testing…'; }
  try {
    const resp = await apiFetch(`/api/v1/m365/tenants/${id}/test`, { method: 'POST' });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || 'Test failed');
    if (data.ok) showToast(`Connected: ${data.organization.display_name} (${(data.organization.domains || []).join(', ')})`, 'success');
    else showToast(data.error || 'Test failed', 'error');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    if (btn) { btn.disabled = false; btn.innerText = 'Test'; }
  }
}


// ===== Remotes ================================================================
// The remote fields live in the Remotes page modal (form#remote-form). Elements
// with data-backends show for those backends only.

function remoteForm() { return document.getElementById('remote-form'); }
function remoteField(form, name) { return form.querySelector(`[name="remote_${name}"]`); }

function updateRemoteFields(form) {
  const backend = remoteField(form, 'backend').value;
  form.querySelectorAll('[data-backends]').forEach(el => { el.hidden = !el.dataset.backends.split(' ').includes(backend); });
  const agent = remoteField(form, 'auth_method').value === 'agent';
  form.querySelector('.remote-secret-opts').hidden = agent;
  form.querySelector('.remote-agent-opts').hidden = !agent;
}

function buildRemotePayload(form) {
  const v = (name) => (remoteField(form, name).value || '').trim();
  const backend = v('backend');
  // only the backend's own fields: the server clears the rest anyway
  const r = { name: v('name'), backend, auth_method: v('auth_method'), labels: formLabels(form, 'remote_labels') };
  const secrets = {};
  const take = (names, into) => names.forEach(n => { const x = v(n); if (x) into[n] = x; });
  switch (backend) {
    case 's3':
      take(['provider', 'region', 'endpoint'], r);
      r.path_style = remoteField(form, 'path_style').checked;
      take(['access_key_id', 'secret_access_key'], secrets);
      break;
    case 'azureblob':
    case 'azurefiles':
      take(['account', 'endpoint'], r);
      take(['account_key', 'sas_url'], secrets);
      break;
    case 'sftp':
    case 'smb':
    case 'ftp':
      take(['host', 'user'], r);
      if (v('port')) r.port = Number(v('port'));
      if (backend === 'smb') take(['domain'], r);
      else if (backend === 'ftp') take(['tls'], r);
      else r.known_hosts = v('known_hosts').split('\n').map(l => l.trim()).filter(Boolean);
      take(backend === 'sftp' ? ['password', 'key_pem'] : ['password'], secrets);
      break;
    case 'webdav':
      take(['url', 'vendor', 'user'], r);
      take(['password', 'bearer_token'], secrets);
      break;
  }
  // no credential fields filled in keeps the stored one on update
  if (r.auth_method !== 'agent' && Object.keys(secrets).length) r.secrets = secrets;
  return r;
}

function resetRemoteFields(form) {
  form.reset();
  form.dataset.remoteId = '';
  form.querySelectorAll('.remote-secret').forEach(el => { el.placeholder = el.tagName === 'TEXTAREA' ? '-----BEGIN OPENSSH PRIVATE KEY-----' : ''; });
  updateRemoteFields(form);
}

function loadRemoteIntoFields(form, r) {
  resetRemoteFields(form);
  for (const k of ['name', 'backend', 'auth_method', 'provider', 'region', 'endpoint', 'account', 'host', 'user', 'domain', 'tls', 'url', 'vendor']) {
    if (r[k] !== undefined && r[k] !== null) remoteField(form, k).value = r[k];
  }
  if (r.port) remoteField(form, 'port').value = r.port;
  remoteField(form, 'path_style').checked = !!r.path_style;
  remoteField(form, 'known_hosts').value = (r.known_hosts || []).join('\n');
  setFormLabels(form, r.labels, 'remote_labels');
  if (r.has_secret) form.querySelectorAll('.remote-secret').forEach(el => { el.placeholder = 'leave blank to keep the stored credential'; });
  updateRemoteFields(form);
}

// hetznerPreset fills in a Hetzner Storage Box: SFTP on port 23 at
// <main account>.your-storagebox.de (a sub-account logs in on its main account's host)
function hetznerPreset(form) {
  const user = remoteField(form, 'user');
  const main = (user.value || '').trim().replace(/-sub\d+$/, '');
  if (!/^u\d+$/.test(main)) {
    showToast('Enter the Storage Box user first (u123456 or u123456-sub1)', 'error');
    user.focus();
    return;
  }
  remoteField(form, 'host').value = `${main}.your-storagebox.de`;
  remoteField(form, 'port').value = 23;
}

function newRemote() {
  const form = remoteForm();
  resetRemoteFields(form);
  document.getElementById('remote-modal-title').innerText = 'Add Remote';
  openModal('modal-remote');
}

async function getRemote(id) {
  const resp = await apiFetch(`/api/v1/remotes/${id}`);
  if (!resp.ok) throw new Error('Failed to load remote');
  return resp.json();
}

async function editRemote(id) {
  try {
    const form = remoteForm();
    loadRemoteIntoFields(form, await getRemote(id));
    form.dataset.remoteId = id;
    document.getElementById('remote-modal-title').innerText = 'Edit Remote';
    openModal('modal-remote');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function submitRemoteForm(e) {
  e.preventDefault();
  const form = e.target;
  const id = form.dataset.remoteId || '';
  try {
    const resp = await apiFetch(id ? `/api/v1/remotes/${id}` : '/api/v1/remotes', {
      method: id ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildRemotePayload(form))
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || 'Failed to save remote');
    showToast(`Remote ${data.name} saved`, 'success');
    closeModal('modal-remote');
    setTimeout(() => window.location.reload(), 600);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// remoteTestCommand is the agent command that checks a remote: the server never
// connects to one (see testRemote)
function remoteTestCommand(r) {
  const q = (s) => /^[A-Za-z0-9_.:\/@=+-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'\\''`)}'`;
  const name = r.auth_method === 'agent' ? '<profile>' : 'test';
  let endpoint, root, cred = '--ask-secret';
  const test = [];
  switch (r.backend) {
    case 's3':
      endpoint = r.endpoint || 'aws'; root = '<bucket>';
      cred = '--access-key-id <access key id> --ask-secret';
      if (r.region) test.push(`--region ${q(r.region)}`);
      break;
    case 'azureblob':
    case 'azurefiles':
      endpoint = r.endpoint || r.account; root = r.backend === 'azurefiles' ? '<share>' : '<container>';
      if (r.endpoint) test.push(`--user ${q(r.account)}`);
      break;
    case 'sftp':
    case 'smb':
    case 'ftp':
      // an implicit-TLS FTP remote without a port is on 990, which the profile names
      endpoint = r.host + (r.port ? ':' + r.port : (r.tls === 'implicit' ? ':990' : '')); root = r.backend === 'smb' ? '<share>' : '<path>';
      if (r.tls && r.tls !== 'explicit') test.push(`--tls ${r.tls}`);
      if (r.user) test.push(`--user ${q(r.user)}`);
      if (r.domain) test.push(`--domain ${q(r.domain)}`);
      if (r.known_hosts && r.known_hosts.length) test.push(`--host-key ${q(r.known_hosts[0])}`);
      break;
    case 'webdav':
      endpoint = r.url; root = '<path>';
      if (r.user) test.push(`--user ${q(r.user)}`);
      break;
  }
  const lines = [];
  if (r.auth_method !== 'agent') lines.push(`fallbck-agent remote profile create --name ${name} --backend ${r.backend} --endpoint ${q(endpoint)} ${cred}`);
  lines.push(`fallbck-agent remote profile test --name ${name} --root ${root}${test.length ? ' ' + test.join(' ') : ''}`);
  return lines.join('\n');
}

async function testRemote(id) {
  try {
    const r = await getRemote(id);
    document.getElementById('remote-test-cmd').textContent = remoteTestCommand(r);
    document.querySelector('#modal-remote-test .remote-test-stored').hidden = r.auth_method === 'agent';
    openModal('modal-remote-test');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ===== Git (VCS) connections ===================================================
// The connection fields live in the Git Connections page modal (class
// connection-fields).

function connectionForm() { return document.getElementById('connection-form'); }
function connField(form, name) { return form.querySelector(`[name="${name}"]`); }

function updateConnectionProvider(form) {
  const provider = connField(form, 'conn_provider').value;
  const app = provider === 'github' && connField(form, 'conn_auth_type').value === 'github_app';
  form.querySelectorAll('.conn-gitlab-opts').forEach(el => { el.hidden = provider !== 'gitlab'; });
  form.querySelectorAll('.conn-git-opts').forEach(el => { el.hidden = provider !== 'git'; });
  form.querySelectorAll('.conn-github-opts').forEach(el => { el.hidden = provider !== 'github'; });
  // a GitHub App replaces the token fields (the GitHub token note included)
  form.querySelectorAll('.conn-token-opts').forEach(el => { if (app) el.hidden = true; else if (!el.classList.contains('conn-github-opts')) el.hidden = false; });
  form.querySelectorAll('.conn-app-opts').forEach(el => { el.hidden = !app; });
  connField(form, 'conn_base_url').placeholder = { git: 'https://git.example.com/team', github: 'https://github.com' }[provider] || 'https://gitlab.example.com';
}

function resetConnectionFields(form) {
  form.reset();
  form.dataset.connectionId = '';
  connField(form, 'conn_token').placeholder = '';
  connField(form, 'conn_app_key').placeholder = '-----BEGIN RSA PRIVATE KEY-----';
  form.querySelector('.conn-clear-token').hidden = true;
  connField(form, 'conn_provider').disabled = false;
  updateConnectionProvider(form);
}

function newConnection() {
  const form = connectionForm();
  resetConnectionFields(form);
  document.getElementById('connection-modal-title').innerText = 'Add Git Connection';
  openModal('modal-connection');
}

async function editConnection(id) {
  try {
    const resp = await apiFetch(`/api/v1/vcs/connections/${id}`);
    if (!resp.ok) throw new Error('Failed to load connection');
    const c = await resp.json();
    const form = connectionForm();
    resetConnectionFields(form);
    form.dataset.connectionId = id;
    connField(form, 'conn_name').value = c.name || '';
    connField(form, 'conn_provider').value = c.provider || 'gitlab';
    // The API refuses a provider change while jobs use the connection
    connField(form, 'conn_provider').disabled = (c.jobs || 0) > 0;
    connField(form, 'conn_base_url').value = c.base_url || '';
    connField(form, 'conn_ca_pem').value = c.ca_pem || '';
    if (c.token_expires) connField(form, 'conn_token_expires').value = c.token_expires.slice(0, 10);
    connField(form, 'conn_auth_type').value = c.auth_type === 'github_app' ? 'github_app' : 'token';
    if (c.app_id) connField(form, 'conn_app_id').value = c.app_id;
    if (c.installation_id) connField(form, 'conn_installation_id').value = c.installation_id;
    if (c.auth_type === 'github_app' && c.has_token) {
      connField(form, 'conn_app_key').placeholder = 'leave blank to keep the stored key';
    } else if (c.has_token) {
      connField(form, 'conn_token').placeholder = 'leave blank to keep the stored token';
      form.querySelector('.conn-clear-token').hidden = false;
    }
    setFormLabels(form, c.labels, 'conn_labels');
    updateConnectionProvider(form);
    document.getElementById('connection-modal-title').innerText = 'Edit Git Connection';
    openModal('modal-connection');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function buildConnectionPayload(form) {
  const v = (name) => (connField(form, name).value || '').trim();
  const provider = connField(form, 'conn_provider').value;
  const app = provider === 'github' && connField(form, 'conn_auth_type').value === 'github_app';
  const p = {
    name: v('conn_name'), provider, base_url: v('conn_base_url'),
    auth_type: app ? 'github_app' : 'token',
    token: app ? '' : (connField(form, 'conn_token').value || ''), ca_pem: v('conn_ca_pem'),
    clear_token: !app && connField(form, 'conn_clear_token').checked,
    labels: formLabels(form, 'conn_labels')
  };
  if (app) {
    p.app_id = parseInt(v('conn_app_id'), 10) || 0;
    p.installation_id = parseInt(v('conn_installation_id'), 10) || 0;
    p.app_key = v('conn_app_key');
  }
  const exp = v('conn_token_expires');
  if (exp) p.token_expires = new Date(exp + 'T00:00:00Z').toISOString();
  return p;
}

async function submitConnectionForm(e) {
  e.preventDefault();
  const form = e.target;
  const id = form.dataset.connectionId || '';
  try {
    const resp = await apiFetch(id ? `/api/v1/vcs/connections/${id}` : '/api/v1/vcs/connections', {
      method: id ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildConnectionPayload(form))
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || 'Failed to save connection');
    showToast(`Connection ${data.name || ''} saved`, 'success');
    closeModal('modal-connection');
    setTimeout(() => window.location.reload(), 600);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// testConnection asks the server to check a GitLab token: version, user, scopes and
// expiry (stored, so the list shows it after the reload)
async function testConnection(id, btn) {
  if (btn) { btn.disabled = true; btn.innerText = 'Testing…'; }
  try {
    const resp = await apiFetch(`/api/v1/vcs/connections/${id}/test`, { method: 'POST' });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || 'Test failed');
    const inst = data.instance || {};
    if (!data.ok) {
      showToast(data.error || 'Test failed', 'error');
    } else if (!data.tested) {
      showToast(data.message || 'Nothing to test', 'info');
    } else {
      const who = !inst.username ? '' : inst.username.startsWith('app ') ? `, GitHub ${inst.username}` : `, token of ${inst.username}${inst.is_admin ? ' (administrator)' : ''}`;
      const scopes = (inst.scopes || []).length ? `; scopes ${inst.scopes.join(', ')}` : '';
      showToast(inst.version ? `Connected: GitLab ${inst.version}${who}${scopes}` : `Connected${who}${scopes}`, 'success');
    }
    (inst.warnings || []).forEach(w => showToast(w, 'warning'));
    if (data.tested && inst.token_expires) setTimeout(() => window.location.reload(), 2500);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    if (btn) { btn.disabled = false; btn.innerText = 'Test'; }
  }
}
