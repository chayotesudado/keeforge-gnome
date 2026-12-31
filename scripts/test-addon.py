#!/usr/bin/env python3
"""Tests the passkey add-on in a real Firefox: the Flatpak, headless, with a profile and home of its own.

    cargo build -p keeforge-core --example passkey_bridge -p keeforge-browser-host && scripts/test-addon.py

The website below checks signatures with the browser's own cryptography."""
import http.server, json, pathlib, queue, re, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
ADDON, UUID = "keeforge-passkeys@chayotesudado.github.io", "6f1c9a52-3f0e-4d53-9a55-0f7f3f5f7a11"

PAGE = r"""<!doctype html><title>site</title><button id=go>go</button><iframe id=frame src="/frame"></iframe><script>
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const bytes = s => Uint8Array.from(s, c => c.charCodeAt(0));
let made, out;
const createOptions = more => ({ publicKey: { rp: { name: 'Site' }, user: { id: bytes('user-1'), name: 'ada', displayName: 'Ada' }, challenge: bytes('first challenge'),
  pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }], extensions: { credProps: true }, ...more } });
const getOptions = more => ({ publicKey: { challenge: bytes('second challenge'), ...more } });
// DER to the plain form WebCrypto takes.
function plain(der) {
  const d = new Uint8Array(der); let at = 2; const parts = [];
  for (let i = 0; i < 2; i++) { const n = d[at + 1]; let v = [...d.slice(at + 2, at + 2 + n)]; at += 2 + n; while (v.length > 32) v.shift(); while (v.length < 32) v.unshift(0); parts.push(...v); }
  return new Uint8Array(parts);
}
const actions = {
  async create() {
    const c = await navigator.credentials.create(createOptions());
    made = { id: c.id, key: await crypto.subtle.importKey('spki', c.response.getPublicKey(), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']) };
    const client = JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)), json = c.toJSON();
    const native = PublicKeyCredential.parseCreationOptionsFromJSON ? 'yes' : 'no';
    return { real: c instanceof PublicKeyCredential && c.response instanceof AuthenticatorAttestationResponse, raw: b64(c.rawId) === c.id, client, type: c.type, native,
      size: c.response.getAuthenticatorData().byteLength, alg: c.response.getPublicKeyAlgorithm(), transports: c.response.getTransports(), ext: c.getClientExtensionResults(),
      json: json.response.attestationObject === b64(c.response.attestationObject) && json.id === c.id && JSON.parse(JSON.stringify(c)).id === c.id };
  },
  async get(more) {
    const c = await navigator.credentials.get(getOptions(more));
    const hash = await crypto.subtle.digest('SHA-256', c.response.clientDataJSON);
    const signed = new Uint8Array([...new Uint8Array(c.response.authenticatorData), ...new Uint8Array(hash)]);
    const site = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes('localhost')));
    return { real: c instanceof PublicKeyCredential && c.response instanceof AuthenticatorAssertionResponse, id: c.id === made.id, user: new TextDecoder().decode(c.response.userHandle),
      verified: await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, made.key, plain(c.response.signature), signed),
      site: site.every((b, i) => b === signed[i]), client: JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)) };
  },
  // A long challenge and an empty ID are unusual, but fine for browsers.
  known: () => actions.get({ challenge: new Uint8Array(20000).fill(7), allowCredentials: [{ type: 'public-key', id: new Uint8Array(0) }, { type: 'public-key', id: Uint8Array.from(atob(made.id.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)) }] }),
  exclude: () => navigator.credentials.create(createOptions({ excludeCredentials: [{ type: 'public-key', id: Uint8Array.from(atob(made.id.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)) }] })),
  otherSite: () => navigator.credentials.get(getOptions({ rpId: 'example.com' })),
  bad: () => navigator.credentials.get({ publicKey: { challenge: 5 } }),
  // These end up at the browser, which has nothing to offer and waits; giving up shows who had them.
  async native(options) { const stop = new AbortController(); setTimeout(() => stop.abort(), 700); return navigator.credentials.get({ ...options, signal: stop.signal }); },
  conditional: () => actions.native({ ...getOptions(), mediation: 'conditional' }),
  hint: () => actions.native(getOptions({ hints: ['security-key'] })),
  unknown: () => actions.native(getOptions({ allowCredentials: [{ type: 'public-key', id: bytes('nobody') }] })),
  elsewhere: () => actions.native(getOptions()),
  // Longer, since windows change meanwhile. Firefox reports a refusal at once.
  async elsewhereLater() { const stop = new AbortController(); setTimeout(() => stop.abort(), 5000); return navigator.credentials.get({ ...getOptions(), signal: stop.signal }); },
  async abort() { const stop = new AbortController(); setTimeout(() => stop.abort(new Error('mine')), 1500); return navigator.credentials.get({ ...getOptions(), signal: stop.signal }); },
  leave: () => { setTimeout(() => location.href = '/frame', 1500); return navigator.credentials.get(getOptions()); },
  async available() { return [await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), (await PublicKeyCredential.getClientCapabilities?.())?.passkeyPlatformAuthenticator]; },
  async frame() { const f = document.querySelector('#frame').contentWindow; return [String(f.navigator.credentials.get).includes('[native code]'), String(navigator.credentials.get).includes('[native code]')]; },
  // A page may write to the add-on's channel itself. It gets no further than through the functions.
  async forged() {
    return new Promise(done => {
      addEventListener('keeforge-passkeys-reply', e => done(JSON.parse(e.detail).result));
      const send = m => dispatchEvent(new CustomEvent('keeforge-passkeys-request', { detail: JSON.stringify(m) }));
      dispatchEvent(new CustomEvent('keeforge-passkeys-request', { detail: '{' }));
      dispatchEvent(new CustomEvent('keeforge-passkeys-request', { detail: { id: 1 } }));
      send({ id: 900, type: 'get', origin: 'https://example.com', rpId: 'example.com', challenge: 'AAAA', allow: [], active: true });
    });
  }
};
let action;
document.querySelector('#go').onclick = async () => {
  out = null;
  try { out = { ok: await actions[action]() ?? null }; } catch (e) { out = { error: e.name, message: e.message }; }
};
</script>"""


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGE if self.path == "/" else "<!doctype html><title>frame</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_):
        pass


class Firefox:
    """Just enough of the Marionette protocol."""

    def __init__(self, port):
        end = time.time() + 40
        while True:
            try:
                self.s = socket.create_connection(("127.0.0.1", port), 45)
                break
            except OSError:
                if time.time() > end:
                    raise
                time.sleep(0.2)
        self.n = 0
        self.read()
        self("WebDriver:NewSession", capabilities={})

    def read(self):
        size = b""
        while not size.endswith(b":"):
            c = self.s.recv(1)
            assert c, "Firefox went away"
            size += c
        size, data = int(size[:-1]), b""
        while len(data) < size:
            data += self.s.recv(size - len(data))
        return json.loads(data)

    def __call__(self, command, **params):
        self.n += 1
        data = json.dumps([0, self.n, command, params])
        self.s.sendall(f"{len(data)}:{data}".encode())
        _, _, error, value = self.read()
        if error:
            raise RuntimeError(f"{command}: {error['error']}: {error['message']}")
        return value.get("value", value) if isinstance(value, dict) else value

    def quit(self):
        # Ending `flatpak run` can leave the browser itself behind.
        self("Marionette:Quit", flags=["eForceQuit"])

    def js(self, script):
        return self("WebDriver:ExecuteScript", script=script, args=[])

    def click(self, selector):
        element = self("WebDriver:FindElement", using="css selector", value=selector)
        self("WebDriver:ElementClick", id=next(iter(element.values())))

    def in_addon(self, script):
        """Runs in the add-on's page in front, which the usual commands do not reach."""
        self("Marionette:SetContext", value="chrome")
        try:
            return self("WebDriver:ExecuteAsyncScript", args=[f"sendAsyncMessage('test', (() => {{ const document = content.document; {script} }})())"], script="""
                const [code, done] = arguments, manager = gBrowser.selectedBrowser.messageManager;
                manager.addMessageListener("test", function got(m) { manager.removeMessageListener("test", got); done(m.data ?? null); });
                manager.loadFrameScript("data:," + encodeURIComponent(code), false);""")
        finally:
            self("Marionette:SetContext", value="content")

    def until(self, script, seconds=20, run=None):
        end = time.time() + seconds
        while time.time() < end:
            if (v := (run or self.js)(script)) is not None:
                return v
            time.sleep(0.1)
        raise AssertionError(f"never happened: {script}")


def main():
    base = pathlib.Path(tempfile.mkdtemp(prefix="addon-test.", dir=ROOT / "target"))
    children, f = [], None
    try:
        hosts, profile = base / ".mozilla/native-messaging-hosts", base / "profile"
        hosts.mkdir(parents=True)
        profile.mkdir()
        host = hosts / "keeforge-browser-host"
        shutil.copy(ROOT / "target/debug/keeforge-browser-host", host)
        (hosts / "com.keevault.browser.json").write_text(json.dumps({
            "name": "com.keevault.browser", "description": "test", "path": str(host), "type": "stdio", "allowed_extensions": [ADDON]}))
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        prefs = {
            "marionette.port": port, "extensions.webextensions.uuids": json.dumps({ADDON: UUID}), "app.update.enabled": False,
            "browser.shell.checkDefaultBrowser": False, "datareporting.policy.dataSubmissionEnabled": False, "toolkit.telemetry.enabled": False,
            # Shorter than one wait below, so that the wait shows whether the background page is kept.
            "extensions.background.idle.timeout": 12000,
        }
        (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
        addon = subprocess.check_output([ROOT / "scripts/addon.sh"], text=True).strip()
        shutil.copy(addon, base / "addon.xpi")

        bridge = subprocess.Popen([ROOT / "target/debug/examples/passkey_bridge", hosts], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        children.append(bridge)
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(l.strip()) for l in bridge.stdout], daemon=True).start()
        line = lambda: lines.get(timeout=8)
        assert line() == "listening"
        answer = lambda text: bridge.stdin.write(text + "\n")

        site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=site.serve_forever, daemon=True).start()
        url = f"http://localhost:{site.server_port}"

        env = [f"--env={k}={v}" for k, v in {
            "HOME": base, "XDG_CONFIG_HOME": base / "config", "XDG_CACHE_HOME": base / "cache", "XDG_DATA_HOME": base / "data", "MOZ_HEADLESS": 1, "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": 1}.items()]
        log = open(base / "firefox.log", "w")
        firefox = subprocess.Popen(["flatpak", "run", "--die-with-parent", f"--filesystem={base}", *env, "--command=firefox", "org.mozilla.firefox",
            "--headless", "--no-remote", "--marionette", "--profile", profile], stdout=log, stderr=log)
        children.append(firefox)
        f = Firefox(port)
        f("WebDriver:SetTimeouts", script=30000)
        tab = f("WebDriver:GetWindowHandle")
        f("Addon:Install", path=str(base / "addon.xpi"), temporary=True)

        def do(name):
            f.js(f"window.eval({json.dumps(f'action = {json.dumps(name)}; out = null')})")
            f.click("#go")
        result = lambda seconds=20: f.until("return window.eval('JSON.stringify(out)') === 'null' ? null : window.eval('JSON.stringify(out)')", seconds)
        def run(name, reply=None, seconds=20):
            do(name)
            asked = None
            if reply is not None:
                asked = line()
                assert asked.startswith("question"), asked
                answer(reply)
            return json.loads(result(seconds)), asked
        def ok(name, condition, detail=""):
            print(("ok    " if condition else "FAIL  ") + name, "" if condition else detail, flush=True)
            failures.append(name) if not condition else None
        failures = []

        f("WebDriver:Navigate", url=url)
        r, _ = run("available")
        ok("not paired: the browser's own answer", r == {"ok": [False, False]} or r["ok"][0] is False, r)
        # The add-on opened its page when it was installed.
        other = lambda: [h for h in f("WebDriver:GetWindowHandles") if h != tab]
        end = time.time() + 10
        while not other() and time.time() < end:
            time.sleep(0.1)
        ok("the pairing page opens after installing", len(other()) == 1)
        pairing = other()[0]
        f("WebDriver:SwitchToWindow", handle=tab)
        r, _ = run("elsewhere")
        ok("not paired: the browser handles requests", r.get("error") == "AbortError" and lines.empty(), r)
        f("WebDriver:SwitchToWindow", handle=pairing)
        f.until("return document.querySelector('#action')?.textContent.includes('Pair') || null", run=f.in_addon)
        f.in_addon("document.querySelector('#action').click()")
        shown = line()
        f.until("return document.querySelector('#status').textContent.startsWith('Connected') || null", run=f.in_addon)
        ok("pairing", re.fullmatch(r"pairing \d{6}", shown), shown)
        f("WebDriver:CloseWindow")
        f("WebDriver:SwitchToWindow", handle=tab)

        r, _ = run("available")
        ok("paired: passkeys are available", r["ok"][0] is True and r["ok"][1] in (True, None), r)
        r, q = run("create", "0")
        c = r.get("ok") or {}
        ok("create", c.get("real") and c["raw"] and c["json"] and c["size"] == 164 and c["alg"] == -7 and c["ext"] == {"credProps": {"rk": True}}
           and c["client"] == {"type": "webauthn.create", "challenge": "Zmlyc3QgY2hhbGxlbmdl", "origin": url, "crossOrigin": False}, r)
        ok("the question names the site and user", 'host: "localhost"' in q and 'username: "ada"' in q, q)
        r, _ = run("get", "0")
        c = r.get("ok") or {}
        ok("sign in, verified by the site", c.get("real") and c["id"] and c["verified"] and c["site"] and c["user"] == "user-1" and c["client"]["type"] == "webauthn.get", r)
        r, _ = run("known", "0")
        ok("sign in with a listed passkey", (r.get("ok") or {}).get("verified"), r)
        r, _ = run("exclude", "0")
        ok("an excluded passkey", r.get("error") == "InvalidStateError", r)
        # This also gives the app's rate limit time to recover.
        do("get")
        line()
        time.sleep(16)
        answer("0")
        r = json.loads(result())
        ok("a slow answer still arrives", (r.get("ok") or {}).get("verified"), r)
        r, _ = run("get", "cancel")
        ok("declined", r.get("error") == "NotAllowedError", r)
        r, _ = run("elsewhere", "elsewhere")
        ok("another device goes to the browser", r.get("error") == "AbortError" and lines.empty(), r)
        for name, error in [("otherSite", "SecurityError"), ("bad", "TypeError"), ("conditional", "AbortError"), ("hint", "AbortError"), ("unknown", "AbortError")]:
            r, _ = run(name)
            ok(f"left to the browser: {name}", r.get("error") == error and lines.empty(), r)
        r, _ = run("frame")
        ok("frames are left alone", r == {"ok": [True, False]}, r)
        r, _ = run("forged")
        ok("a forged request for another site", (r.get("ok") or {}).get("error") == "bad-origin", r)

        do("abort")
        line()
        r = json.loads(result())
        ok("aborted by the page", r.get("message") == "mine" and line() == "withdrawn", r)
        # KeeForge is in front while it asks, and the browser refuses requests while its window is not.
        time.sleep(4)  # the rate limit again
        do("elsewhereLater")
        line()
        front = f("WebDriver:NewWindow", type="window", focus=True)["handle"]
        time.sleep(0.5)
        answer("elsewhere")
        time.sleep(0.5)
        f("WebDriver:SwitchToWindow", handle=front)
        f("WebDriver:CloseWindow")
        f("WebDriver:SwitchToWindow", handle=tab)
        r = json.loads(result())
        ok("another device, once the browser is in front again", r.get("error") == "AbortError", r)
        time.sleep(3)
        do("leave")
        line()
        ok("leaving the page withdraws the question", line() == "withdrawn")

        bridge.stdin.close()
        bridge.wait(10)
        f("WebDriver:Navigate", url=url)
        r, _ = run("elsewhere")
        ok("without the app, the browser handles requests", r.get("error") == "AbortError", r)
        f("Addon:Uninstall", id=ADDON)
        r, _ = run("elsewhere")
        ok("with the add-on removed, the browser handles requests", r.get("error") == "AbortError", r)
        sys.exit(f"{len(failures)} failed" if failures else 0)
    except Exception:
        print((base / "firefox.log").read_text()[-3000:] if (base / "firefox.log").exists() else "", file=sys.stderr)
        raise
    finally:
        if f:
            try:
                f.quit()
            except (OSError, AssertionError, RuntimeError):
                pass
        for c in reversed(children):
            c.terminate()
            try:
                c.wait(10)
            except subprocess.TimeoutExpired:
                c.kill()
        # Firefox writes to its profile until the very end.
        for _ in range(20):
            shutil.rmtree(base, ignore_errors=True)
            time.sleep(0.25)
            if not base.exists():
                break


if __name__ == "__main__":
    main()
