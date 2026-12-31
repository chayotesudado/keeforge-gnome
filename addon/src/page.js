// Runs in the page itself, before its own scripts, and puts KeeForge in front of the browser's
// passkey functions. Nothing here is trusted: the page can change all of it, and can only ask for
// what it could ask the browser for. The origin comes from the browser, in background.js.
(() => {
  const container = globalThis.CredentialsContainer?.prototype, credential = globalThis.PublicKeyCredential;
  if (!container || !credential) return;
  const { get: nativeGet, create: nativeCreate } = container;
  const REQUEST = 'keeforge-passkeys-request', REPLY = 'keeforge-passkeys-reply';
  const waiting = new Map();
  let next = 0;

  addEventListener(REPLY, event => {
    let reply;
    try { reply = JSON.parse(event.detail); } catch { return; }
    waiting.get(reply?.id)?.(reply.result);
    waiting.delete(reply?.id);
  });
  // The content script takes a request at once. Nobody does after the add-on was removed.
  const send = message => !dispatchEvent(new CustomEvent(REQUEST, { detail: JSON.stringify(message), cancelable: true }));
  function ask(message, signal) {
    const id = ++next;
    return new Promise((resolve, reject) => {
      const abort = () => { waiting.delete(id); send({ id, type: 'cancel' }); reject(signal.reason); };
      signal?.addEventListener('abort', abort, { once: true });
      waiting.set(id, result => { signal?.removeEventListener('abort', abort); resolve(result); });
      if (!send({ ...message, id })) { waiting.get(id)?.({ ok: false, error: 'unavailable' }); waiting.delete(id); }
    });
  }

  function encode(source) {
    const bytes = ArrayBuffer.isView(source) ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength) : new Uint8Array(source);
    // `new Uint8Array` also takes numbers and lists, which the browser refuses.
    if (!ArrayBuffer.isView(source) && Object.prototype.toString.call(source) !== '[object ArrayBuffer]') throw new TypeError();
    let text = '';
    for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  }
  const decode = text => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)).buffer;
  const ids = list => [...(list ?? [])].filter(d => d.type === 'public-key').map(d => encode(d.id));

  // What the browser handles itself: autofill, other kinds of credential, and requests for a security key or phone.
  const ours = options => options?.publicKey && !['conditional', 'silent'].includes(options.mediation) && !options.signal?.aborted
    && !['security-key', 'hybrid'].includes([...(options.publicKey.hints ?? [])][0]);

  // Objects that look like the browser's own, whose properties live on the prototype.
  function build(prototype, values) {
    const properties = {};
    for (const [name, value] of Object.entries(values)) properties[name] = { value, enumerable: true, configurable: true };
    return Object.create(prototype, properties);
  }
  function result(reply, prototype, response, json, extensions) {
    const attachment = { authenticatorAttachment: 'platform', type: 'public-key', id: reply.credential };
    return build(credential.prototype, {
      ...attachment, rawId: decode(reply.credential), response: build(prototype, response),
      getClientExtensionResults: () => ({ ...extensions }),
      toJSON: () => ({ ...attachment, rawId: reply.credential, response: { ...json }, clientExtensionResults: { ...extensions } })
    });
  }

  // Otherwise nothing tells why the browser asks for a security key. The page knows all of this already.
  const { info } = console;
  const left = why => info(`KeeForge Passkeys: left to the browser (${why})`);

  const size = text => Math.floor(text.length * 3 / 4);
  const sizes = ({ challenge, allow, exclude }) => `challenge: ${size(challenge)} bytes, passkeys the site lists: ${(allow ?? exclude).length} (${(allow ?? exclude).map(size).join(', ')} bytes)`;

  // Gives the credential, throws what the page should see, or gives null to let the browser do it.
  async function run(message, signal, finish) {
    const reply = await ask(message, signal);
    if (reply?.ok) return finish(reply);
    switch (reply?.error) {
      case 'declined': case 'save-failed': case 'timeout':
        throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');
      case 'exists':
        throw new DOMException('The authenticator already holds a credential for this account.', 'InvalidStateError');
      // KeeForge is in front now, and the browser refuses requests of a window that is not.
      case 'elsewhere': await focused(signal); return null;
      default: left(`${reply?.error}, ${sizes(message)}`); return null;
    }
  }
  const focused = signal => new Promise((resolve, reject) => {
    if (document.hasFocus()) return resolve();
    const abort = () => reject(signal.reason);
    addEventListener('focus', () => { signal?.removeEventListener('abort', abort); resolve(); }, { once: true });
    signal?.addEventListener('abort', abort, { once: true });
  });

  function getRequest({ publicKey }) {
    return { type: 'get', rpId: publicKey.rpId === undefined ? null : String(publicKey.rpId), challenge: encode(publicKey.challenge), allow: ids(publicKey.allowCredentials) };
  }
  function createRequest({ publicKey }) {
    const algorithms = [...publicKey.pubKeyCredParams].filter(p => p.type === 'public-key').map(p => Number(p.alg));
    if (publicKey.authenticatorSelection?.authenticatorAttachment === 'cross-platform') return null;
    // Without a name for the site the browser reports an error, as it should.
    if (publicKey.rp.name === undefined || publicKey.user.displayName === undefined || publicKey.user.name === undefined) return null;
    return {
      type: 'create', rpId: publicKey.rp.id === undefined ? null : String(publicKey.rp.id), challenge: encode(publicKey.challenge),
      username: String(publicKey.user.name), user: encode(publicKey.user.id),
      algorithms: publicKey.pubKeyCredParams.length ? algorithms : [-7, -257], exclude: ids(publicKey.excludeCredentials)
    };
  }
  // A request that cannot be read goes to the browser, which knows the right error for it.
  const read = (options, reader) => {
    if (!options?.publicKey) return null;
    let message = null;
    try { if (ours(options)) message = reader(options); } catch { /* the browser's to report */ }
    if (!message) try { left(`not for KeeForge, mediation: ${options.mediation ?? 'none'}, hints: ${[...(options.publicKey.hints ?? [])].join(' ') || 'none'}`); } catch { /* the same */ }
    return message;
  };

  const replacements = {
    async get(options) {
      const message = read(options, getRequest);
      return (message && await run(message, options.signal, reply => {
        const json = { clientDataJSON: reply.clientData, authenticatorData: reply.authenticatorData, signature: reply.signature, ...(reply.user ? { userHandle: reply.user } : {}) };
        return result(reply, AuthenticatorAssertionResponse.prototype, {
          clientDataJSON: decode(reply.clientData), authenticatorData: decode(reply.authenticatorData),
          signature: decode(reply.signature), userHandle: reply.user ? decode(reply.user) : null
        }, json, {});
      })) ?? Reflect.apply(nativeGet, this, arguments);
    },
    async create(options) {
      const message = read(options, createRequest);
      return (message && await run(message, options.signal, reply => {
        const transports = ['internal'];
        const json = {
          clientDataJSON: reply.clientData, authenticatorData: reply.authenticatorData, attestationObject: reply.attestation,
          transports, publicKey: reply.publicKey, publicKeyAlgorithm: reply.algorithm
        };
        return result(reply, AuthenticatorAttestationResponse.prototype, {
          clientDataJSON: decode(reply.clientData), attestationObject: decode(reply.attestation),
          getAuthenticatorData: () => decode(reply.authenticatorData), getPublicKey: () => decode(reply.publicKey),
          getPublicKeyAlgorithm: () => reply.algorithm, getTransports: () => [...transports]
        }, json, options.publicKey.extensions?.credProps ? { credProps: { rk: true } } : {});
      })) ?? Reflect.apply(nativeCreate, this, arguments);
    }
  };
  const replace = (target, name, value) => Object.defineProperty(target, name, { ...Object.getOwnPropertyDescriptor(target, name), value });
  replace(container, 'get', replacements.get);
  replace(container, 'create', replacements.create);

  // Firefox on Linux has no passkey store of its own, and sites that ask hide their passkey buttons.
  const available = async () => (await ask({ type: 'available' }))?.ok === true;
  const { isUserVerifyingPlatformAuthenticatorAvailable: nativeAvailable, getClientCapabilities: nativeCapabilities } = credential;
  if (nativeAvailable) replace(credential, 'isUserVerifyingPlatformAuthenticatorAvailable', async function isUserVerifyingPlatformAuthenticatorAvailable() {
    return await available() || Reflect.apply(nativeAvailable, credential, []);
  });
  if (nativeCapabilities) replace(credential, 'getClientCapabilities', async function getClientCapabilities() {
    const native = await Reflect.apply(nativeCapabilities, credential, []);
    return await available() ? { ...native, passkeyPlatformAuthenticator: true, userVerifyingPlatformAuthenticator: true } : native;
  });
})();
