// Passes a page's passkey requests on to KeeForge, under the origin that the browser reports.
import { Connection } from './connection.js';
import { ProtocolError, origin, requireThat } from './protocol.js';

const IDLE_MS = 60000;
const connection = new Connection();
const home = chrome.runtime.getURL('pair.html');
/** The one request being answered: KeeForge asks one question at a time. */
let current = null;
let busy = 0, idle;

async function use(operation) {
  ++busy; clearTimeout(idle);
  try { return await operation(); } finally {
    if (!--busy) idle = setTimeout(() => connection.close(), IDLE_MS);
  }
}
const failure = error => ({ ok: false, error: error instanceof ProtocolError ? error.code : 'unavailable' });

// The top page of a tab only: a frame would need the page around it to be shown and checked too.
function originOf(sender) {
  requireThat(sender.id === chrome.runtime.id && sender.frameId === 0 && sender.tab?.active === true, 'bad-origin');
  const url = new URL(sender.url);
  // A sandboxed page has the origin "null", whatever its address.
  requireThat((sender.origin ?? url.origin) === url.origin, 'bad-origin');
  return origin(url.origin);
}

async function ready() {
  // KeeForge was not running when it was last tried.
  if (connection.phase === 'unavailable') await connection.hostCommand('connect'); else await connection.open();
  requireThat(connection.state === 'ready' && connection.features.includes('passkeys'), 'unavailable');
}

async function passkey(message, sender, job) {
  const common = { origin: originOf(sender), rpId: message.rpId, challenge: message.challenge, active: message.active };
  const [type, fields] = message.type === 'get' ? ['passkey-get', { ...common, allow: message.allow }]
    : message.type === 'create' ? ['passkey-create', { ...common, username: message.username, user: message.user, algorithms: message.algorithms, exclude: message.exclude }]
    : [];
  requireThat(type && JSON.stringify(fields).length <= 45000);
  // Whoever has not paired never starts the native program.
  requireThat(await connection.isPaired(), 'unpaired');
  requireThat(!current, 'rate-limited');
  current = job;
  try {
    await ready();
    requireThat(!job.gone, 'declined');
    job.sent = true;
    return await connection.request(type, fields);
  } finally { if (current === job) current = null; }
}

chrome.runtime.onConnect.addListener(port => {
  if (port.name !== 'passkey') return port.disconnect();
  const job = { gone: false, sent: false, started: false };
  port.onMessage.addListener(message => {
    if (message?.type === 'wait' || job.started) return;
    job.started = true;
    use(() => passkey(message, port.sender, job)).catch(failure).then(result => { if (!job.gone) { job.done = true; port.postMessage(result); } });
  });
  // The page gave up, went elsewhere or was closed.
  port.onDisconnect.addListener(() => {
    job.gone = true;
    if (current !== job) return;
    current = null;
    if (job.sent) use(() => connection.request('passkey-cancel')).catch(() => {});
  });
});

async function fromPairPage(message) {
  switch (message.type) {
    case 'getState':
      if (message.reconnect && connection.phase === 'unavailable') await connection.hostCommand('connect'); else if (message.reconnect) await connection.open();
      return { ...connection.getState(), passkeys: connection.features.includes('passkeys') };
    case 'launch':
      await connection.open();
      return ['app-unavailable', 'unpaired', 'ready'].includes(connection.state) ? connection.hostCommand('launch') : connection.getState();
    case 'pair': {
      const { code, result } = await connection.startPairing('Firefox (Passkeys)');
      void use(() => result).catch(() => {});
      return { ok: true, code };
    }
    default: throw new ProtocolError();
  }
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id) return false;
  const operation = message?.type === 'available' ? () => connection.isPaired() : sender.url === home ? () => use(() => fromPairPage(message)) : null;
  if (!operation) return false;
  operation().then(respond, error => respond(failure(error)));
  return true;
});

const openPage = () => chrome.tabs.create({ url: home });
chrome.action.onClicked.addListener(openPage);
chrome.runtime.onInstalled.addListener(({ reason }) => { if (reason === 'install') openPage(); });
