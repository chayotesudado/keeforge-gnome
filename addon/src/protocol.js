// From KeeForge's browser extension (BrowserExtension/src/protocol.js, commit 30e18ff5), with the requests replaced by those for passkeys. GPL-3.0-only.
export const VERSION = 1;
export const HOST = 'com.keevault.browser';
export const OUTER_ERRORS = Object.freeze(['unsupported-version', 'bad-request', 'unpaired', 'bad-handshake', 'pairing-declined', 'pairing-busy', 'disabled']);
export const INNER_ERRORS = Object.freeze(['bad-request', 'bad-origin', 'locked', 'not-offered', 'no-match', 'denied', 'unavailable', 'rate-limited', 'exists', 'declined', 'save-failed', 'elsewhere']);
export class ProtocolError extends Error {
  constructor(code = 'bad-request') { super(code); this.code = code; }
}
export function requireThat(condition, code = 'bad-request') {
  if (!condition) throw new ProtocolError(code);
}
export const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
export const integer = x => Number.isSafeInteger(x) && x >= 0;
const string = x => typeof x === 'string';
const base64url = x => string(x) && /^[A-Za-z0-9_-]+$/.test(x);
// A site may list an empty ID. It matches nothing, but must not spoil the others.
const idList = x => Array.isArray(x) && x.every(id => id === '' || base64url(id));
export function base64(value, length) {
  requireThat(string(value) && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value));
  const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  requireThat(length === undefined || bytes.length === length);
  // Reject noncanonical padding bits as well as unpadded input.
  let encoded = '';
  for (const byte of bytes) encoded += String.fromCharCode(byte);
  requireThat(btoa(encoded) === value);
  return bytes;
}
export function envelope(t, fields = {}) { return { ...fields, v: VERSION, t }; }
export function validateEnvelope(frame, direction = 'app') {
  requireThat(object(frame));
  requireThat(typeof frame.v === 'number');
  requireThat(frame.v === VERSION, 'unsupported-version');
  requireThat(string(frame.t));
  switch (frame.t) {
    case 'host':
      if (direction === 'client') requireThat(['launch', 'connect'].includes(frame.cmd));
      else {
        requireThat(['connected', 'unavailable'].includes(frame.event));
        if (frame.event === 'unavailable') requireThat(['not-running', 'closed'].includes(frame.reason));
      }
      break;
    case 'error': requireThat(OUTER_ERRORS.includes(frame.code)); break;
    case 'pair-commit':
      base64(frame.commit, 32);
      requireThat(string(frame.name) && [...frame.name].length <= 64); break;
    case 'pair-key': base64(frame.pub, 32); base64(frame.eph, 32); break;
    case 'pair-reveal': base64(frame.pub, 32); base64(frame.eph, 32); base64(frame.nonce, 32); break;
    case 'pair-result': requireThat(frame.ok === true); break;
    case 'hello':
      base64(frame.eph, 32);
      if (direction === 'client') requireThat(string(frame.client) && /^[0-9a-f]{32}$/.test(frame.client));
      else {
        requireThat(string(frame.app));
        // An older app sends no feature list.
        requireThat(frame.features === undefined || (Array.isArray(frame.features) && frame.features.length <= 16 && frame.features.every(string)));
      }
      break;
    case 'msg': requireThat(integer(frame.n)); requireThat(base64(frame.c).length >= 16); break;
    default: throw new ProtocolError();
  }
  return frame;
}
export function origin(value) {
  requireThat(string(value), 'bad-origin');
  let url;
  try { url = new URL(value); } catch { throw new ProtocolError('bad-origin'); }
  requireThat(url.origin !== 'null' && value === url.origin && (
    url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
  ), 'bad-origin');
  return url.origin;
}
export function validateRequest(request) {
  requireThat(object(request) && integer(request.id));
  switch (request.type) {
    case 'passkey-cancel': break;
    case 'passkey-get':
      passkeyRequest(request);
      requireThat(idList(request.allow)); break;
    case 'passkey-create':
      passkeyRequest(request);
      requireThat(string(request.username) && base64url(request.user));
      requireThat(Array.isArray(request.algorithms) && request.algorithms.every(Number.isSafeInteger));
      requireThat(idList(request.exclude)); break;
    default: throw new ProtocolError();
  }
  return request;
}
function passkeyRequest(request) {
  origin(request.origin);
  requireThat(request.rpId === null || string(request.rpId));
  requireThat(base64url(request.challenge) && typeof request.active === 'boolean');
}
export function request(id, type, fields = {}) { return validateRequest({ ...fields, id, type }); }
export function validateReply(reply, request) {
  requireThat(object(reply) && integer(reply.id) && reply.id === request.id && typeof reply.ok === 'boolean');
  if (!reply.ok) { requireThat(INNER_ERRORS.includes(reply.error)); return { id: reply.id, ok: false, error: reply.error }; }
  const result = { id: reply.id, ok: true };
  const take = names => { for (const name of names) { requireThat(base64url(reply[name])); result[name] = reply[name]; } };
  switch (request.type) {
    case 'passkey-cancel': return result;
    case 'passkey-get':
      take(['credential', 'clientData', 'authenticatorData', 'signature']);
      requireThat(reply.user === null || base64url(reply.user));
      return { ...result, user: reply.user };
    case 'passkey-create':
      take(['credential', 'clientData', 'authenticatorData', 'attestation', 'publicKey']);
      requireThat(Number.isSafeInteger(reply.algorithm));
      return { ...result, algorithm: reply.algorithm };
    default: throw new ProtocolError();
  }
}
