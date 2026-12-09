import { $, api, fillForm, layout, readForm, showError, toast } from './app.js';

layout();

const form = $('#settings');
let tlsOn = false;

// authWarning describes what happens to SMTP AUTH passwords with these settings, or '' when they are safe.
function authWarning(smtp) {
  if (!tlsOn && smtp.requireTlsForAuth) {
    return { cls: 'err', text: 'HTTPS is off, so SMTP has no certificate and offers no STARTTLS: with AUTH accepted only over TLS, no device can log in. Turn HTTPS on, or untick that option.' };
  }
  if (!tlsOn) {
    return { cls: 'warn', text: 'HTTPS is off, so SMTP offers no STARTTLS and AUTH passwords are sent in clear text. Turn HTTPS on to offer STARTTLS with its certificate.' };
  }
  if (!smtp.requireTlsForAuth) {
    return { cls: 'warn', text: 'STARTTLS is offered, but AUTH is still accepted on plain connections, where passwords are sent in clear text. Once your devices use STARTTLS, accept AUTH only over TLS.' };
  }
  return null;
}

function updateHints() {
  const v = readForm(form);
  $('#fixed-box').classList.toggle('hidden', v.sender.mode !== 'fixed');
  const w = (v.smtp.requireAuth || v.smtp.requireTlsForAuth) ? authWarning(v.smtp) : null;
  $('#auth-warn').className = w ? `callout ${w.cls}` : 'callout warn hidden';
  $('#auth-warn').textContent = w ? w.text : '';
  $('#open-warn').classList.toggle('hidden', v.smtp.allowedNetworks.length > 0 || v.smtp.requireAuth);
}

form.addEventListener('input', updateHints);
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#error').className = 'hidden';
  try {
    const saved = await api('PUT', '/api/settings', readForm(form));
    fillForm(form, saved);
    updateHints();
    toast('Settings saved');
  } catch (err) {
    showError($('#error'), err);
  }
});

const [current, tls] = await Promise.all([api('GET', '/api/settings'), api('GET', '/api/tls')]);
tlsOn = tls.mode !== 'off';
fillForm(form, current);
updateHints();
