const [status, code, action] = ['#status', '#code', '#action'].map(s => document.querySelector(s));
const TEXTS = {
  'host-missing': 'Firefox could not reach KeeForge. In KeeForge, open Preferences → Browsers, turn on Firefox, then restart Firefox.',
  'not-running': 'KeeForge is not running.',
  closed: 'KeeForge is not running.',
  'pairing-declined': 'The pairing was not allowed.',
  'pairing-busy': 'KeeForge is busy with another pairing. Wait a moment and try again.',
  disabled: 'Browsers are turned off in KeeForge. Turn on Firefox in Preferences → Browsers.',
  old: 'This version of KeeForge cannot use passkeys yet. Update it to 1.2 or later.'
};
const ask = message => chrome.runtime.sendMessage(message);

function show(text, button, run) {
  status.textContent = text;
  code.hidden = true;
  action.hidden = !button;
  action.textContent = button ?? '';
  action.disabled = false;
  action.onclick = () => { action.disabled = true; run().catch(() => failed()); };
}
function failed(reason) {
  const launch = ['not-running', 'closed'].includes(reason);
  show(TEXTS[reason] ?? 'Something went wrong while talking to KeeForge.', launch ? 'Open KeeForge' : 'Try Again', async () => {
    if (launch) await ask({ type: 'launch' });
    await check();
  });
}
async function check() {
  const state = await ask({ type: 'getState', reconnect: true });
  if (state.state === 'ready') return state.passkeys ? show('Connected. Websites can now use the passkeys in KeeForge, which asks you each time.') : failed('old');
  if (state.state === 'unpaired') return show(TEXTS[state.reason] ?? 'Pair Firefox with KeeForge to use the passkeys in your database.', 'Pair With KeeForge', pair);
  failed(state.reason);
}
async function pair() {
  const started = await ask({ type: 'pair' });
  if (!started.ok) return failed(started.error);
  show('Check that KeeForge shows the same code, then click Allow there.');
  code.textContent = `${started.code.slice(0, 3)} ${started.code.slice(3)}`;
  code.hidden = false;
  let state;
  do {
    await new Promise(done => setTimeout(done, 500));
    state = await ask({ type: 'getState' });
  } while (state.state === 'pairing');
  if (state.state === 'ready') await check(); else failed(state.reason);
}
check().catch(() => failed());
