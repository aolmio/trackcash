// Ledger auth Worker
// Keeps the long-lived Google refresh token server-side (encrypted in KV).
// The browser only ever holds an opaque session id and short-lived access tokens.
//
// Routes
//   GET  /auth/login?return=<origin-page-url>   -> redirect to Google consent
//   GET  /auth/callback                          -> exchange code, store refresh token, redirect back with #sid=...
//   POST /auth/token    (Authorization: Bearer <sid>) -> { access_token, expires_in, user }
//   POST /auth/logout   (Authorization: Bearer <sid>) -> revokes at Google, deletes session

const SCOPES = [
  'openid',
  'email',
  'profile',
  // Private per-app folder in the user's Drive. Not visible in the Drive UI,
  // and the app cannot see any of the user's other files.
  'https://www.googleapis.com/auth/drive.appdata',
].join(' ');

const SESSION_TTL = 60 * 60 * 24 * 180; // 180 days, sliding (refreshed on every use)

// ---------- helpers ----------
const enc = new TextEncoder();
const dec = new TextDecoder();

const b64e = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (buf) => b64e(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64urlDecode = (s) => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  return b64d(t + '='.repeat((4 - (t.length % 4)) % 4));
};

function allowedOrigins(env) {
  return env.ALLOWED_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean);
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  const h = { Vary: 'Origin' };
  if (origin && allowedOrigins(env).includes(origin)) {
    h['Access-Control-Allow-Origin'] = origin;
    h['Access-Control-Allow-Headers'] = 'Authorization, Content-Type';
    h['Access-Control-Allow-Methods'] = 'POST, OPTIONS';
    h['Access-Control-Max-Age'] = '86400';
  }
  return h;
}

function json(body, status, request, env, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ...corsHeaders(request, env),
      ...extra,
    },
  });
}

async function aesKey(env) {
  return crypto.subtle.importKey('raw', b64d(env.ENCRYPTION_KEY), 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encrypt(env, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), enc.encode(plaintext));
  return b64e(iv) + '.' + b64e(ct);
}

async function decrypt(env, packed) {
  const [iv, ct] = packed.split('.');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(iv) }, await aesKey(env), b64d(ct));
  return dec.decode(pt);
}

async function hmac(env, data) {
  const key = await crypto.subtle.importKey('raw', enc.encode(env.STATE_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return b64url(await crypto.subtle.sign('HMAC', key, enc.encode(data)));
}

// Constant-time-ish string compare
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function bearer(request) {
  const m = (request.headers.get('Authorization') || '').match(/^Bearer ([A-Za-z0-9_-]{20,})$/);
  return m ? m[1] : null;
}

function decodeJwtPayload(jwt) {
  return JSON.parse(dec.decode(b64urlDecode(jwt.split('.')[1])));
}

// A session id is 32 random bytes; KV key is its SHA-256 so a KV leak does not expose usable ids.
async function kvKey(sid) {
  const h = await crypto.subtle.digest('SHA-256', enc.encode(sid));
  return 's:' + b64url(h);
}

// ---------- routes ----------
async function login(request, env) {
  const url = new URL(request.url);
  const ret = url.searchParams.get('return') || '';
  let retOrigin;
  try { retOrigin = new URL(ret).origin; } catch { return new Response('Bad return URL', { status: 400 }); }
  if (!allowedOrigins(env).includes(retOrigin)) return new Response('Origin not allowed', { status: 400 });

  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const payload = b64url(enc.encode(JSON.stringify({ r: ret, n: nonce, t: Date.now() })));
  const state = payload + '.' + (await hmac(env, payload));

  const g = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  g.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: url.origin + '/auth/callback',
    response_type: 'code',
    scope: SCOPES,
    access_type: 'offline', // required to receive a refresh token
    prompt: 'consent',      // forces a refresh token even on re-login
    include_granted_scopes: 'true',
    state,
  }).toString();

  // Bind the state to this browser with a short-lived cookie (login CSRF protection).
  return new Response(null, {
    status: 302,
    headers: {
      Location: g.toString(),
      'Set-Cookie': `lc_n=${nonce}; Max-Age=600; Path=/auth; HttpOnly; Secure; SameSite=Lax`,
    },
  });
}

async function callback(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get('state') || '';
  const code = url.searchParams.get('code');
  const [payload, sig] = state.split('.');
  if (!payload || !sig || !safeEqual(sig, await hmac(env, payload))) return new Response('Bad state', { status: 400 });

  let st;
  try { st = JSON.parse(dec.decode(b64urlDecode(payload))); }
  catch { return new Response('Bad state', { status: 400 }); }

  const cookieNonce = (request.headers.get('Cookie') || '').match(/(?:^|; )lc_n=([^;]+)/)?.[1];
  if (!cookieNonce || !safeEqual(cookieNonce, st.n)) return new Response('Login session mismatch, please try again', { status: 400 });
  if (Date.now() - st.t > 10 * 60 * 1000) return new Response('Login expired, please try again', { status: 400 });

  const back = new URL(st.r);
  if (!allowedOrigins(env).includes(back.origin)) return new Response('Origin not allowed', { status: 400 });
  const fail = (msg) => { back.hash = 'auth_error=' + encodeURIComponent(msg); return Response.redirect(back.toString(), 302); };

  if (url.searchParams.get('error')) return fail(url.searchParams.get('error'));
  if (!code) return fail('missing_code');

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: url.origin + '/auth/callback',
      grant_type: 'authorization_code',
    }),
  });
  const tok = await res.json();
  if (!res.ok || !tok.refresh_token) return fail(tok.error || 'no_refresh_token');
  if (!(tok.scope || '').includes('drive.appdata')) return fail('drive_permission_not_granted');

  const claims = tok.id_token ? decodeJwtPayload(tok.id_token) : {};
  const sid = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const record = {
    rt: await encrypt(env, tok.refresh_token),
    user: { email: claims.email || '', name: claims.name || '', picture: claims.picture || '' },
    created: Date.now(),
  };
  await env.SESSIONS.put(await kvKey(sid), JSON.stringify(record), { expirationTtl: SESSION_TTL });

  // sid goes in the URL *fragment* so it never reaches server logs or Referer headers.
  back.hash = 'sid=' + sid;
  return new Response(null, {
    status: 302,
    headers: { Location: back.toString(), 'Set-Cookie': 'lc_n=; Max-Age=0; Path=/auth; HttpOnly; Secure; SameSite=Lax' },
  });
}

async function token(request, env) {
  const sid = bearer(request);
  if (!sid) return json({ error: 'unauthorized' }, 401, request, env);
  const key = await kvKey(sid);
  const raw = await env.SESSIONS.get(key);
  if (!raw) return json({ error: 'unauthorized' }, 401, request, env);
  const rec = JSON.parse(raw);

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      refresh_token: await decrypt(env, rec.rt),
      grant_type: 'refresh_token',
    }),
  });
  const tok = await res.json();
  if (!res.ok) {
    // invalid_grant = user revoked access or token expired; the session is dead.
    if (tok.error === 'invalid_grant') {
      await env.SESSIONS.delete(key);
      return json({ error: 'reauth_required' }, 401, request, env);
    }
    return json({ error: 'upstream_error' }, 502, request, env);
  }

  // sliding expiry
  await env.SESSIONS.put(key, raw, { expirationTtl: SESSION_TTL });
  return json({ access_token: tok.access_token, expires_in: tok.expires_in, user: rec.user }, 200, request, env);
}

async function logout(request, env) {
  const sid = bearer(request);
  if (sid) {
    const key = await kvKey(sid);
    const raw = await env.SESSIONS.get(key);
    if (raw) {
      try {
        const rt = await decrypt(env, JSON.parse(raw).rt);
        await fetch('https://oauth2.googleapis.com/revoke', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ token: rt }),
        });
      } catch {}
      await env.SESSIONS.delete(key);
    }
  }
  return json({ ok: true }, 200, request, env);
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(request, env) });

    // POST endpoints are only callable from allowed origins (browser CORS + explicit check).
    if (request.method === 'POST') {
      const origin = request.headers.get('Origin');
      if (!origin || !allowedOrigins(env).includes(origin)) return json({ error: 'forbidden_origin' }, 403, request, env);
    }

    try {
      if (pathname === '/auth/login' && request.method === 'GET') return await login(request, env);
      if (pathname === '/auth/callback' && request.method === 'GET') return await callback(request, env);
      if (pathname === '/auth/token' && request.method === 'POST') return await token(request, env);
      if (pathname === '/auth/logout' && request.method === 'POST') return await logout(request, env);
    } catch (e) {
      return json({ error: 'server_error' }, 500, request, env);
    }
    return new Response('Not found', { status: 404 });
  },
};
