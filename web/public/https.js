import { $, api, fill, fillForm, h, layout, readForm, showError, toast } from './app.js';

layout();

const form = $('#tls');
const fmtDate = (ms) => new Date(ms).toLocaleDateString(undefined, { dateStyle: 'medium' });

function certDetails(c) {
  const days = Math.floor((c.notAfter - Date.now()) / 86400000);
  return h('dl', { class: 'kv' },
    h('dt', {}, 'Source'), h('dd', {}, c.source),
    h('dt', {}, 'Names'), h('dd', {}, c.names.join(', ') || '—'),
    h('dt', {}, 'Issuer'), h('dd', {}, c.selfSigned ? 'Self-signed' : c.issuer),
    h('dt', {}, 'Key'), h('dd', {}, c.keyType),
    h('dt', {}, 'Valid until'), h('dd', { class: days < 14 ? 'err-text' : '' }, `${fmtDate(c.notAfter)} (${days} days)`),
  );
}

function render(st) {
  // mode is the admin UI's effective mode; certMode is the certificate chosen here, which SMTP uses also while
  // HTTPS=off.
  fillForm(form, { mode: st.certMode, names: st.names, certPem: '', keyPem: '' });
  const off = st.mode === 'off';
  const pinnedSelf = st.pinnedBy && !off;
  $('#pinned').classList.toggle('hidden', !pinnedSelf);
  $('#pinned-off').classList.toggle('hidden', !off);
  for (const el of form.elements) el.disabled = !!pinnedSelf;
  const cert = st.certificate || st.smtpCertificate;
  fill($('#current'), cert ? certDetails(cert) : 'None yet.');
  fill($('#uploaded'), st.uploaded
    ? `Stored: ${st.uploaded.names.join(', ') || st.uploaded.subject}, valid until ${fmtDate(st.uploaded.notAfter)}.`
    : 'No certificate stored yet.');
  update();
}

function update() {
  const mode = readForm(form).mode;
  $('#self-hint').classList.toggle('hidden', mode !== 'self-signed');
  $('#custom-box').classList.toggle('hidden', mode !== 'custom');
  $('#names-hint').textContent = mode === 'custom'
    ? 'One per line. Used to check that your certificate covers them.'
    : 'One per line. The self-signed certificate covers them; with none, it covers only localhost.';
}

form.addEventListener('input', update);
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#error').className = 'hidden';
  $('#warnings').className = 'callout warn hidden';
  try {
    const { status, warnings } = await api('PUT', '/api/tls', readForm(form));
    render(status);
    if (warnings.length) {
      fill($('#warnings'), h('strong', {}, 'Saved, with warnings'), h('ul', { class: 'errors' }, warnings.map((w) => h('li', {}, w))));
      $('#warnings').className = 'callout warn';
    }
    toast('Certificate saved');
  } catch (err) {
    showError($('#error'), err);
  }
});

render(await api('GET', '/api/tls'));
