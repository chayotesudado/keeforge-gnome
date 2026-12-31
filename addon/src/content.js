// Carries requests between page.js and the background. It adds only what the browser says about
// the page: whether it is in front, and whether the user has just acted in it.
(() => {
  const REQUEST = 'keeforge-passkeys-request', REPLY = 'keeforge-passkeys-reply';
  const LIMIT = 40000;
  const ports = new Map();
  const reply = (id, result) => dispatchEvent(new CustomEvent(REPLY, { detail: JSON.stringify({ id, result }) }));

  function start(id, message) {
    // Only a tab the user is looking at may ask.
    if (document.visibilityState !== 'visible' || !document.hasFocus() || ports.has(id)) return reply(id, { ok: false, error: 'denied' });
    const port = chrome.runtime.connect({ name: 'passkey' });
    // Firefox stops an idle background page, and waiting for the user counts as idle.
    const alive = setInterval(() => port.postMessage({ type: 'wait' }), 10000);
    const finish = result => {
      if (ports.get(id) !== port) return;
      clearInterval(alive);
      ports.delete(id);
      port.disconnect();
      if (result) reply(id, result);
    };
    port.finish = finish;
    ports.set(id, port);
    port.onMessage.addListener(finish);
    port.onDisconnect.addListener(() => finish({ ok: false, error: 'unavailable' }));
    port.postMessage({ ...message, active: navigator.userActivation.isActive });
  }

  addEventListener(REQUEST, event => {
    event.preventDefault(); // tells page.js that someone is here
    if (typeof event.detail !== 'string') return;
    let message;
    try { message = JSON.parse(event.detail); } catch { return; }
    const id = message?.id;
    if (!Number.isSafeInteger(id)) return;
    if (message.type === 'cancel') return ports.get(id)?.finish();
    try {
      if (event.detail.length > LIMIT) reply(id, { ok: false, error: 'unavailable' });
      else if (message.type === 'available') chrome.runtime.sendMessage({ type: 'available' }).then(ok => reply(id, { ok: ok === true }), () => reply(id, { ok: false }));
      else start(id, message);
    } catch { ports.delete(id); reply(id, { ok: false, error: 'unavailable' }); } // The add-on was updated or removed.
  });
  // A page kept for going back must not leave a question open.
  addEventListener('pagehide', () => { for (const [id, port] of [...ports]) { port.finish(); reply(id, { ok: false, error: 'declined' }); } });
})();
