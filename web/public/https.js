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
  fillForm(form, { ...st, certPem: '', keyPem: '', acceptTerms: st.mode === 'acme' });
  $('#pinned').classList.toggle('hidden', !st.pinnedBy);
  for (const el of form.elements) el.disabled = !!st.pinnedBy;
  fill($('#current'), st.certificate ? certDetails(st.certificate) : 'None: the admin UI is served over plain HTTP.');
  fill($('#uploaded'), st.uploaded
    ? `Stored: ${st.uploaded.names.join(', ') || st.uploaded.subject}, valid until ${fmtDate(st.uploaded.notAfter)}.`
    : 'No certificate stored yet.');
  update();
}

function update() {
  const mode = readForm(form).mode;
  $('#off-warn').classList.toggle('hidden', mode !== 'off');
  $('#self-hint').classList.toggle('hidden', mode !== 'self-signed');
  $('#names-box').classList.toggle('hidden', mode === 'off');
  $('#custom-box').classList.toggle('hidden', mode !== 'custom');
  $('#acme-box').classList.toggle('hidden', mode !== 'acme');
  $('#names-hint').textContent = mode === 'acme'
    ? 'Public DNS names that point at this server, one per line. A certificate is requested for each.'
    : mode === 'custom'
      ? 'One per line. Used to check that your certificate covers them.'
      : 'One per line. The self-signed certificate covers them; with none, it covers only localhost.';
}

form.addEventListener('input', update);
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#error').className = 'hidden';
  $('#warnings').className = 'callout warn hidden';
  const body = readForm(form);
  try {
    const { status, warnings } = await api('PUT', '/api/tls', body);
    render(status);
    if (warnings.length) {
      fill($('#warnings'), h('strong', {}, 'Saved, with warnings'), h('ul', { class: 'errors' }, warnings.map((w) => h('li', {}, w))));
      $('#warnings').className = 'callout warn';
    }
    // The port now speaks the other protocol: reopen this page with it.
    const scheme = status.mode === 'off' ? 'http:' : 'https:';
    if (location.protocol !== scheme) {
      toast(`Saved. Reopening over ${scheme.slice(0, -1).toUpperCase()}…`);
      setTimeout(() => { location.href = `${scheme}//${location.host}/https`; }, warnings.length ? 4000 : 1200);
    } else {
      toast('HTTPS settings saved');
    }
  } catch (err) {
    showError($('#error'), err);
  }
});

render(await api('GET', '/api/tls'));
