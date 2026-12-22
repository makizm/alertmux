import { $, $$, api, fill, fillForm, h, layout, readForm, refreshListener, showError, toast } from './app.js';

layout();

const form = $('#settings');

function updateHints() {
  const v = readForm(form);
  $('#fixed-box').classList.toggle('hidden', v.sender.mode !== 'fixed');
  const nets = v.smtp.allowedNetworks.map((n) => n.trim());
  $('#empty-warn').classList.toggle('hidden', nets.length > 0);
  // A /0 prefix (0.0.0.0/0, ::/0 or any address written with /0) matches everyone.
  $('#open-warn').classList.toggle('hidden', !nets.some((n) => /\/0+$/.test(n)));
  $('#smtp-none').classList.toggle('hidden', v.smtp.relayEnabled || v.smtp.submissionEnabled || v.smtp.smtpsEnabled);
}

// ---- certificates ----

let tls = null; // GET /api/tls
const fmtDate = (ms) => new Date(ms).toLocaleDateString(undefined, { dateStyle: 'medium' });
const daysLeft = (ms) => Math.floor((ms - Date.now()) / 86400000);
const usable = (c) => c.kind === 'server' && !c.error;

function typeBadge(c) {
  if (c.error) return h('span', { class: 'badge error' }, 'Error');
  if (c.kind === 'csr') return h('span', { class: 'badge warn' }, 'CSR pending');
  if (c.kind === 'ca') return h('span', { class: 'badge' }, 'Trusted CA');
  if (c.builtin) return h('span', { class: 'badge' }, 'Self-signed');
  return h('span', { class: `badge ${c.trust === 'unknown-ca' ? 'warn' : 'info'}`, title: c.trustNote || '' },
    c.selfSigned ? 'Self-signed' : c.trust === 'trusted' ? 'Server' : 'Server · unknown CA');
}

function expires(c) {
  if (!c.notAfter) return '—';
  const d = daysLeft(c.notAfter);
  return h('span', { class: d < 14 ? 'err-text' : '', title: new Date(c.notAfter).toLocaleString() },
    d < 0 ? `Expired ${fmtDate(c.notAfter)}` : [h('span', { class: 'nowrap' }, fmtDate(c.notAfter)), h('div', { class: 'hint' }, `${d} days left`)]);
}

const usedBy = (c) => (c.usedBy.length ? c.usedBy.map((u) => h('span', { class: 'badge ok' }, u)) : '—');

const lines = (el) => el.value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

function validUntil(c) {
  const d = daysLeft(c.notAfter);
  return h('span', { class: d < 14 ? 'err-text' : '' }, `${new Date(c.notAfter).toLocaleString()} (${d < 0 ? 'expired' : `${d} day${d === 1 ? '' : 's'} left`})`);
}

function download(id, part) {
  const a = h('a', { href: `/api/certs/${encodeURIComponent(id)}/${part}`, download: '' });
  document.body.append(a);
  a.click();
  a.remove();
}

function details(c) {
  const rows = [
    ['Type', typeBadge(c)],
    c.error && ['Problem', h('span', { class: 'err-text' }, c.error)],
    ['Subject', c.subject],
    c.kind !== 'csr' && ['Issuer', c.issuer],
    ['Host names', c.names.join(', ') || '—'],
    ['Key', c.keyType],
    c.notBefore && ['Valid from', new Date(c.notBefore).toLocaleString()],
    c.notAfter && ['Valid until', validUntil(c)],
    c.chain && ['Chain served', `${c.chain} certificate${c.chain > 1 ? 's' : ''}${c.trust === 'trusted' ? ', reaches a trusted CA' : c.trust === 'unknown-ca' ? ', doesn’t reach a trusted CA' : ''}`],
    c.trustNote && ['Note', h('span', { class: 'err-text' }, c.trustNote)],
    c.fingerprint && ['SHA-256', h('span', { class: 'mono' }, c.fingerprint)],
    ['Added', new Date(c.created).toLocaleString()],
    ['Used by', usedBy(c)],
  ].filter(Boolean);
  fill($('#cert-title'), c.name);
  fill($('#cert-body'), h('dl', { class: 'kv' }, rows.map(([k, v]) => [h('dt', {}, k), h('dd', {}, v ?? '—')])));
  $('#cert-dlg').showModal();
}

async function remove(c) {
  const msg = c.kind === 'csr'
    ? `Delete the request “${c.name}” and its private key? A certificate the CA issues for it can't be used afterwards.`
    : c.kind === 'ca' ? `Stop trusting “${c.name}”?` : `Delete “${c.name}” and its private key?`;
  if (!confirm(msg)) return;
  try {
    renderTLS(await api('DELETE', `/api/certs/${encodeURIComponent(c.id)}`));
    toast(`Deleted ${c.name}`);
  } catch (err) {
    toast(err.message, 'err');
  }
}

function renderRows() {
  const rows = tls.certificates.map((c) => h('tr', {},
    h('td', {}, h('button', { type: 'button', class: 'linkish', onclick: () => details(c) }, c.name)),
    h('td', {}, typeBadge(c)),
    h('td', { class: 'names', title: c.names.join(', ') }, c.error ? h('span', { class: 'err-text' }, c.error) : c.names.join(', ') || '—'),
    h('td', {}, expires(c)),
    h('td', {}, usedBy(c)),
    h('td', { class: 'acts' },
      c.kind === 'csr' && !c.error && [
        h('button', { type: 'button', class: 'small', onclick: () => download(c.id, 'csr') }, 'Download CSR'), ' ',
        h('button', { type: 'button', class: 'small primary', onclick: () => openUpload('signed', c.id) }, 'Upload signed'), ' ',
      ],
      c.kind !== 'csr' && !c.error && [h('button', { type: 'button', class: 'small', title: 'Download the certificate and its chain (PEM)', onclick: () => download(c.id, 'cert') }, 'Download'), ' '],
      !c.builtin && h('button', { type: 'button', class: 'small danger', disabled: c.usedBy.length > 0,
        title: c.usedBy.length ? 'Assigned under TLS / SSL: choose another certificate there first' : '', onclick: () => remove(c) }, 'Delete'),
    ),
  ));
  fill($('#cert-rows'), rows);
}

function renderSelects(keep = true) {
  for (const sel of $$('.cert-select')) {
    const svc = sel.dataset.service;
    const current = keep && !sel.disabled && sel.value ? sel.value : tls[svc];
    const opts = tls.certificates.filter(usable).map((c) => {
      const exp = c.notAfter ? ` · until ${fmtDate(c.notAfter)}` : '';
      return h('option', { value: c.id }, `${c.name}${c.builtin ? '' : ` (${c.names.join(', ') || c.subject})`}${exp}`);
    });
    fill(sel, opts, h('option', { value: '__upload' }, 'Upload a certificate'));
    sel.value = tls.certificates.some((c) => c.id === current && usable(c)) ? current : tls[svc];
    sel.dataset.last = sel.value;
  }
}

function renderTLS(st, { keepSelection = true } = {}) {
  tls = st;
  renderRows();
  renderSelects(keepSelection);
  $('#pinned-self').classList.toggle('hidden', st.pinned !== 'self-signed');
  $('#pinned-off').classList.toggle('hidden', st.pinned !== 'off');
}

function showWarnings(list, title) {
  const box = $('#tls-warnings');
  box.classList.toggle('hidden', !list.length);
  if (list.length) fill(box, h('strong', {}, title), h('ul', { class: 'errors' }, list.map((w) => h('li', {}, w))));
}

// The selects are locked until Edit is clicked, so a stray click or scroll can't change what a service serves.
function lockSelect(sel, locked) {
  sel.disabled = locked;
  if (locked) { sel.value = tls[sel.dataset.service]; sel.dataset.last = sel.value; }
  $(`[data-edit="${sel.id}"]`).textContent = locked ? 'Edit' : 'Cancel';
}
for (const btn of $$('[data-edit]')) {
  btn.addEventListener('click', () => {
    const sel = document.getElementById(btn.dataset.edit);
    lockSelect(sel, !sel.disabled);
    if (!sel.disabled) sel.focus();
  });
}

// Choosing “Upload a certificate” in a select opens the upload dialog; the new certificate is then chosen there.
let uploadFor = null;
for (const sel of $$('.cert-select')) {
  sel.addEventListener('change', () => {
    if (sel.value !== '__upload') { sel.dataset.last = sel.value; return; }
    sel.value = sel.dataset.last;
    uploadFor = sel;
    openUpload('pair');
  });
}

// ---- upload dialog ----

const upDlg = $('#upload-dlg');
const upForm = $('#upload-form');

function updateUpload() {
  const type = readForm(upForm).type;
  for (const el of $$('[data-for]', upForm)) el.classList.toggle('hidden', !el.dataset.for.split(' ').includes(type));
  $('#up-cert-label').textContent = type === 'ca' ? 'CA certificate file' : type === 'signed' ? 'Signed certificate file' : 'Certificate file';
  $('#up-cert-hint').textContent = {
    pair: 'PEM, DER or PKCS#7 (.p7b). Include intermediate CA certificates after the server certificate, or upload them as trusted CAs.',
    signed: 'As the CA returned it: PEM, DER or PKCS#7 (.p7b), with or without its chain.',
    ca: 'PEM, DER or PKCS#7 (.p7b). Each CA certificate in the file is added.',
  }[type] || '';
  const pending = tls.certificates.filter((c) => c.kind === 'csr' && !c.error);
  const csrSel = $('#up-csr');
  const want = csrSel.value;
  fill(csrSel, h('option', { value: '' }, 'Find it by its key'), pending.map((c) => h('option', { value: c.id }, `${c.name} (${c.names.join(', ')})`)));
  csrSel.value = pending.some((c) => c.id === want) ? want : '';
}

function openUpload(type, csr = '') {
  upForm.reset();
  $('#up-error').className = 'hidden';
  fillForm(upForm, { type });
  updateUpload();
  $('#up-csr').value = csr;
  upDlg.showModal();
}

upDlg.addEventListener('close', () => { uploadFor = null; });

const readFile = (input) => new Promise((resolve, reject) => {
  const f = input.files[0];
  if (!f) { resolve(''); return; }
  if (f.size > 256 * 1024) { reject(new Error(`${f.name} is too large`)); return; }
  const r = new FileReader();
  r.onload = () => {
    const bytes = new Uint8Array(r.result);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    resolve(btoa(bin));
  };
  r.onerror = () => reject(new Error(`${f.name} couldn't be read`));
  r.readAsArrayBuffer(f);
});

upForm.addEventListener('input', (e) => { if (e.target.name === 'type') updateUpload(); });
upForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#up-error').className = 'hidden';
  const v = readForm(upForm);
  const btn = $('#up-submit');
  btn.disabled = true;
  try {
    const cert = await readFile($('#up-cert'));
    if (!cert) throw new Error('Choose the certificate file');
    const key = v.type === 'pair' ? await readFile($('#up-key')) : '';
    const out = await api('POST', '/api/certs', { type: v.type, name: v.label, csr: v.csr, password: v.password, cert, key });
    const target = uploadFor;
    upDlg.close();
    renderTLS(out.status);
    if (target && out.ids.length && v.type !== 'ca') {
      target.value = out.ids[0];
      target.dataset.last = target.value;
    }
    showWarnings(out.warnings, 'Uploaded, with warnings');
    toast(v.type === 'ca' ? `Added ${out.ids.length} trusted CA${out.ids.length > 1 ? 's' : ''}`
      : target ? 'Uploaded. Save settings to use it.' : 'Certificate uploaded. Choose it under TLS / SSL to use it.');
  } catch (err) {
    showError($('#up-error'), err);
  } finally {
    btn.disabled = false;
  }
});

$('#upload-btn').addEventListener('click', () => openUpload('pair'));

// ---- CSR dialog ----

const csrDlg = $('#csr-dlg');
const csrForm = $('#csr-form');

$('#csr-btn').addEventListener('click', () => {
  csrForm.reset();
  $('#csr-error').className = 'hidden';
  const host = $('#s-host').value.trim();
  const names = [...new Set([...(host === 'alertmux.local' ? [] : [host]), ...lines($('#smtp-names'))])].filter(Boolean);
  fillForm(csrForm, { commonName: names[0] || '', names: names.slice(1) });
  updateCSR();
  csrDlg.showModal();
});

function updateCSR() {
  $('#pq-warn').classList.toggle('hidden', !readForm(csrForm).keyType.startsWith('mldsa'));
}
csrForm.addEventListener('input', updateCSR);

csrForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#csr-error').className = 'hidden';
  const btn = $('#csr-submit');
  btn.disabled = true;
  try {
    const { label, ...req } = readForm(csrForm);
    const out = await api('POST', '/api/certs/csr', { ...req, name: label });
    csrDlg.close();
    renderTLS(out.status);
    download(out.id, 'csr');
    toast('Request created and downloaded. Its key stays here until you upload the signed certificate.');
  } catch (err) {
    showError($('#csr-error'), err);
  } finally {
    btn.disabled = false;
  }
});

$$('[data-close]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));

// ---- save ----

form.addEventListener('input', updateHints);
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#error').className = 'hidden';
  showWarnings([], '');
  try {
    const saved = await api('PUT', '/api/settings', readForm(form));
    refreshListener();
    fillForm(form, saved);
    updateHints();
    const out = await api('PUT', '/api/tls', {
      https: $('#t-https').value,
      smtp: $('#t-smtp').value,
      smtpNames: lines($('#smtp-names')),
    });
    renderTLS(out.status, { keepSelection: false });
    $$('.cert-select').forEach((sel) => lockSelect(sel, true));
    $('#smtp-names').value = out.status.smtpNames.join('\n');
    showWarnings(out.warnings, 'Saved, with warnings');
    toast('Settings saved');
  } catch (err) {
    showError($('#error'), err);
  }
});

const [settings, status] = await Promise.all([api('GET', '/api/settings'), api('GET', '/api/tls')]);
fillForm(form, settings);
updateHints();
renderTLS(status, { keepSelection: false });
$('#smtp-names').value = status.smtpNames.join('\n');
if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
