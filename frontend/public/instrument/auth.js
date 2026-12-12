/* auth.js: the sign-in screen and the browser half of passkeys. Load after kit.js. One global, Auth.
   The server contract (endpoints, replies, error codes) is in references/auth.md. The browser never decides
   that someone is signed in: it shows what the server answered, and the session lives in an HttpOnly cookie.

   Auth.mountLogin(el, { appName, profile, api?, onSuccess })
     profile "critical": password, then a required second step (authenticator code or passkey).
     profile "standard": the same, plus "Sign in with a passkey" in place of the password for people who enabled it. */
(function () {
  'use strict';
  const { esc, icon } = Kit;

  /* ---------- Passkeys (WebAuthn). The browser and the device own the prompt; the app only starts it. ---------- */
  const b64 = {
    dec(s) { const b = atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')); return Uint8Array.from(b, (c) => c.charCodeAt(0)).buffer; },
    enc(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); },
  };
  const out = (cred) => {
    if (cred.toJSON) return cred.toJSON();
    const r = cred.response, j = { id: cred.id, rawId: b64.enc(cred.rawId), type: cred.type, response: { clientDataJSON: b64.enc(r.clientDataJSON) } };
    if (r.attestationObject) j.response.attestationObject = b64.enc(r.attestationObject);
    if (r.authenticatorData) { j.response.authenticatorData = b64.enc(r.authenticatorData); j.response.signature = b64.enc(r.signature); if (r.userHandle) j.response.userHandle = b64.enc(r.userHandle); }
    return j;
  };
  const passkey = {
    supported: () => !!(window.PublicKeyCredential && navigator.credentials),
    /* options: the publicKey request options the server sent, as JSON (base64url strings). */
    async get(options) {
      const PKC = window.PublicKeyCredential;
      const publicKey = PKC.parseRequestOptionsFromJSON ? PKC.parseRequestOptionsFromJSON(options) : Object.assign({}, options, { challenge: b64.dec(options.challenge), allowCredentials: (options.allowCredentials || []).map((c) => Object.assign({}, c, { id: b64.dec(c.id) })) });
      return out(await navigator.credentials.get({ publicKey }));
    },
    /* options: the publicKey creation options the server sent, as JSON. Used when enrolling a passkey in account settings. */
    async create(options) {
      const PKC = window.PublicKeyCredential;
      const publicKey = PKC.parseCreationOptionsFromJSON ? PKC.parseCreationOptionsFromJSON(options) : Object.assign({}, options, { challenge: b64.dec(options.challenge), user: Object.assign({}, options.user, { id: b64.dec(options.user.id) }), excludeCredentials: (options.excludeCredentials || []).map((c) => Object.assign({}, c, { id: b64.dec(c.id) })) });
      return out(await navigator.credentials.create({ publicKey }));
    },
    /* Turns a browser passkey error into a sentence. A closed or timed-out prompt is not a failure of the person. */
    explain(e) { return e && (e.name === 'NotAllowedError' || e.name === 'AbortError') ? 'The passkey prompt was closed or timed out. Nothing was sent. Try again when you are ready.' : e && e.name === 'InvalidStateError' ? 'This passkey is already registered for your account.' : e && e.name === 'SecurityError' ? 'Passkeys only work on the address this app was set up for.' : (e && e.message) || 'The passkey could not be used.'; },
  };

  /* ---------- The server contract, as calls. Replace `base` or pass your own object with the same methods. ---------- */
  const client = (base = '/api/auth') => {
    const post = (path, body) => Kit.request(base + path, { method: 'POST', body: body || {}, auth: true });
    return {
      login: (username, password) => post('/login', { username, password }),
      totp: (code) => post('/totp', { code }),
      recovery: (code) => post('/recovery', { code }),
      passkeyOptions: (purpose) => post('/passkey/options', { purpose }),   // purpose: "signin" | "second_step"
      passkeyVerify: (purpose, credential) => post('/passkey/verify', { purpose, credential }),
      cancel: () => post('/cancel'),
      session: () => Kit.request(base + '/session', { auth: true }),
      logout: () => post('/logout'),
    };
  };

  const MESSAGES = {
    invalid_credentials: 'The username or password is not right.',
    invalid_code: 'That code is not right, or it has already been used. Enter the current code.',
    locked: 'Too many attempts. Wait a few minutes, then try again.',
    challenge_expired: 'This sign-in took too long. Start again.',
    passkey_rejected: 'The server did not accept that passkey.',
    network: 'The server could not be reached. Check the connection and try again.',
  };
  const METHOD = { totp: 'Authenticator code', passkey: 'Passkey', recovery: 'Recovery code' };

  const mountLogin = (el, o) => {
    const api = o.api || client(), standard = o.profile === 'standard';
    let step = 'identify', pending = null, method = null, busy = false, error = '', username = '';

    const brand = `<a class="brand" href="./" style="padding:0">${o.logo || ''}<span><b>${esc(o.appName)}</b>${o.tagline ? `<span>${esc(o.tagline)}</span>` : ''}</span></a>`;
    const err = () => error ? `<p class="notice bad" role="alert" id="auth-error">${esc(error)}</p>` : '';
    const identify = () => `
      <h1>Sign in</h1>${err()}
      ${standard && passkey.supported() ? `<button type="button" class="btn primary block" data-auth="passkey-signin"${busy ? ' disabled' : ''}>${icon('key')}Sign in with a passkey</button><p class="cap" style="text-align:center">or use your password</p>` : ''}
      <form data-auth="login" aria-busy="${busy}" novalidate>
        <label class="field">Username<input class="input" id="auth-user" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required value="${esc(username)}"></label>
        <label class="field">Password<span class="inputwrap"><input class="input" id="auth-pass" name="password" type="password" autocomplete="current-password" required><button type="button" class="linkbtn" data-reveal="auth-pass" aria-controls="auth-pass" aria-pressed="false">Show</button></span></label>
        <button class="btn ${standard && passkey.supported() ? '' : 'primary'} block" type="submit"${busy ? ' disabled' : ''}>${busy ? '<span class="spin"></span>Signing in…' : 'Sign in'}</button>
      </form>`;
    const second = () => {
      const others = pending.methods.filter((m) => m !== method);
      const body = method === 'passkey'
        ? `<button type="button" class="btn primary block" data-auth="passkey-second"${busy ? ' disabled' : ''}>${busy ? '<span class="spin"></span>Waiting for your device…' : icon('key') + 'Verify with a passkey'}</button>`
        : `<form data-auth="${method}" aria-busy="${busy}" novalidate><label class="field">${method === 'totp' ? 'Six-digit code from your authenticator app' : 'One of your recovery codes'}<input class="input ${method === 'totp' ? 'otp' : 'mono'}" id="auth-code" name="code" autocomplete="one-time-code" ${method === 'totp' ? 'inputmode="numeric" maxlength="6" pattern="[0-9]{6}"' : 'autocapitalize="none" spellcheck="false"'} required aria-describedby="${error ? 'auth-error' : ''}"></label><button class="btn primary block" type="submit"${busy ? ' disabled' : ''}>${busy ? '<span class="spin"></span>Checking…' : 'Verify and sign in'}</button></form>`;
      return `
        <ol class="stepper" aria-label="Sign-in progress"><li class="done">Password</li><li aria-current="step">Verify it is you</li></ol>
        <h1>Verify it is you</h1>
        <div class="who"><span class="avatar">${esc(pending.user.slice(0, 2).toUpperCase())}</span><span>Signing in as <b>${esc(pending.user)}</b></span></div>
        ${err()}${body}
        <div class="alt">${others.map((m) => `<button type="button" class="linkbtn" data-auth="use" data-val="${m}">Use ${m === 'recovery' ? 'a recovery code' : m === 'totp' ? 'an authenticator code' : 'a passkey'} instead</button>`).join('')}<button type="button" class="linkbtn" data-auth="back">Back to sign in</button></div>`;
    };
    const draw = (focus) => {
      el.innerHTML = `<div class="login"><div class="stack" style="--g:18px;align-items:center;width:100%">${brand}<section class="panel authcard" aria-label="Sign in to ${esc(o.appName)}">${step === 'identify' ? identify() : second()}</section></div></div>`;
      const target = focus && el.querySelector(focus); if (target) target.focus();
    };
    const fail = (e, focus) => { busy = false; error = e.code === 'locked' && e.data && e.data.retry_after ? `Too many attempts. Try again in ${Math.ceil(e.data.retry_after / 60)} min.` : MESSAGES[e.code] || e.message; if (e.code === 'challenge_expired') { step = 'identify'; pending = null; } draw(focus); };
    const done = (reply) => { busy = false; if (reply.status === 'second_step') { step = 'second'; pending = reply; method = reply.preferred && reply.methods.includes(reply.preferred) ? reply.preferred : reply.methods[0]; error = ''; draw(method === 'passkey' ? '[data-auth="passkey-second"]' : '#auth-code'); } else o.onSuccess(reply); };
    const run = async (work, focus) => { busy = true; error = ''; draw(); try { done(await work()); } catch (e) { fail(e instanceof DOMException ? { code: 'passkey', message: passkey.explain(e) } : e, focus); } };

    el.addEventListener('submit', (e) => {
      const f = e.target.closest('form[data-auth]'); if (!f) return; e.preventDefault(); if (busy) return;
      const kind = f.dataset.auth, data = new FormData(f);
      if (kind === 'login') { username = String(data.get('username')).trim(); const password = String(data.get('password')); if (!username || !password) { error = 'Enter your username and password.'; draw(username ? '#auth-pass' : '#auth-user'); return; } run(() => api.login(username, password), '#auth-pass'); }
      else { const code = String(data.get('code')).trim(); if (!code) { error = 'Enter the code.'; draw('#auth-code'); return; } run(() => (kind === 'totp' ? api.totp(code) : api.recovery(code)), '#auth-code'); }
    });
    el.addEventListener('click', (e) => {
      const b = e.target.closest('[data-auth]'); if (!b || b.tagName === 'FORM' || busy) return;
      const a = b.dataset.auth;
      if (a === 'passkey-signin') run(async () => api.passkeyVerify('signin', await passkey.get(await api.passkeyOptions('signin'))), '[data-auth="passkey-signin"]');
      else if (a === 'passkey-second') run(async () => api.passkeyVerify('second_step', await passkey.get(await api.passkeyOptions('second_step'))), '[data-auth="passkey-second"]');
      else if (a === 'use') { method = b.dataset.val; error = ''; draw(method === 'passkey' ? '[data-auth="passkey-second"]' : '#auth-code'); }
      else if (a === 'back') { if (api.cancel) api.cancel().catch(() => {}); step = 'identify'; pending = null; error = ''; draw('#auth-user'); }
    });
    draw('#auth-user');
  };

  window.Auth = { passkey, client, mountLogin, MESSAGES, METHOD };
})();
