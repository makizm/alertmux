import { $, api, fillForm, layout, readForm, showError, toast } from './app.js';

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

const settings = await api('GET', '/api/settings');
fillForm(form, settings);
updateHints();
