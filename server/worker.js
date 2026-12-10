// Earshot class server: a small Cloudflare Worker that holds the two API keys so that classmates only need a passcode.
//
// It does these things and nothing else:
//   POST /v1/check     is the passcode right?
//   POST /v1/messages  forwards a question to Anthropic (only the models and sizes allowed below) and streams the answer back
//   GET  /v1/course-pubkey  the public key used to lock a course file for this server (it opens nothing)
//   POST /v1/course-key  unlocks the key of the encrypted course file published with the site
//   POST /v1/ticket    hands out a one-minute ticket for listening
//   GET  /v1/listen    (WebSocket) forwards the microphone audio to Deepgram for transcription, given a valid ticket
//
// Settings (Worker > Settings > Variables and Secrets):
//   ANTHROPIC_KEY   secret   your Anthropic API key
//   DEEPGRAM_KEY    secret   your Deepgram API key
//   PASSCODE        secret   the passcode you give your classmates (change it to cut everyone off)
//   ALLOWED_ORIGIN  text     the address of the site, for example https://yourname.github.io  (several: separate with commas)
//   MATERIAL_KEY    secret   optional; any long random text. Sets this server's course-file key apart from the API keys,
//                            so that changing an API key later does not lock the published course file
//   MODELS          text     optional; models people may use, comma separated. Default: claude-haiku-5-5

const MAX_BODY_BYTES = 120000;      // a searched question is about 25 KB; this stops the whole-course mode and abuse
const MAX_OUTPUT_TOKENS = 1500;
const TICKET_SECONDS = 60;
const MESSAGE_FIELDS = ['model', 'max_tokens', 'system', 'messages', 'stream', 'thinking', 'output_config', 'temperature'];
const LISTEN_PARAMS = ['model', 'language', 'encoding', 'sample_rate', 'channels', 'interim_results', 'endpointing',
  'utterance_end_ms', 'smart_format', 'punctuate', 'vad_events', 'keyterm', 'keywords'];

function fail(status, type, message, cors) {
  return new Response(JSON.stringify({ type: 'error', error: { type, message } }),
    { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors } });
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}
// Compares digests, so the time taken does not depend on how much of the passcode matched.
async function same(a, b) {
  const [x, y] = await Promise.all([sha256(String(a)), sha256(String(b))]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
// The page sends the passcode percent-encoded, so that a passcode in any language fits in a header.
function sentPasscode(request) {
  const raw = request.headers.get('x-earshot-pass') || '';
  try { return decodeURIComponent(raw); } catch (e) { return raw; }
}
const COURSE_WRAP_INFO = 'earshot course wrap v1';
const b64 = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
function unb64(text) {
  try { return Uint8Array.from(atob(String(text).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)); } catch (e) { return null; }
}
// This server's private key for course files. It is never stored: it is worked out from secrets the server already holds
// (MATERIAL_KEY if set, otherwise the two API keys), so it stays the same for as long as those do.
const P256_PKCS8 = Uint8Array.from('3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420'.match(/../g), (h) => parseInt(h, 16));
async function coursePrivateKey(env) {
  const secret = env.MATERIAL_KEY ? String(env.MATERIAL_KEY) : env.ANTHROPIC_KEY + '\n' + env.DEEPGRAM_KEY;
  const mac = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  for (let n = 1; n <= 4; n++) {   // a 32-byte value is a valid key except with negligible odds; if not, take the next
    const d = new Uint8Array(await crypto.subtle.sign('HMAC', mac, new TextEncoder().encode('earshot course key ' + n)));
    const der = new Uint8Array(P256_PKCS8.length + 32);
    der.set(P256_PKCS8); der.set(d, P256_PKCS8.length);
    try { return await crypto.subtle.importKey('pkcs8', der, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']); } catch (e) { /* try the next */ }
  }
  throw new Error('no course key');
}
async function sign(env, expires) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('ticket:' + env.PASSCODE), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(String(expires))));
  return Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('');
}
async function ticketValid(env, ticket) {
  const m = /^(\d{10,})\.([0-9a-f]{64})$/.exec(String(ticket || ''));
  if (!m || +m[1] < Date.now()) return false;
  return same(m[2], await sign(env, m[1]));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin') || '';
    const allowed = String(env.ALLOWED_ORIGIN || '').split(',').map((s) => s.trim().replace(/\/+$/, '')).filter(Boolean);
    const originOk = !allowed.length || allowed.includes(origin);
    const cors = {
      'Access-Control-Allow-Origin': originOk && origin ? origin : (allowed[0] || '*'),
      'Access-Control-Allow-Headers': 'content-type, x-earshot-pass, anthropic-version',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin'
    };

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (url.pathname === '/' || url.pathname === '/health') {
      const ready = !!(env.ANTHROPIC_KEY && env.DEEPGRAM_KEY && env.PASSCODE);
      return new Response(JSON.stringify({ service: 'earshot', ready }), { headers: { 'content-type': 'application/json', ...cors } });
    }
    if (!env.ANTHROPIC_KEY || !env.DEEPGRAM_KEY || !env.PASSCODE) return fail(503, 'not_configured', 'The class server is missing its keys or passcode.', cors);
    if (!originOk) return fail(403, 'origin_not_allowed', 'This site is not allowed to use the class server.', cors);

    /* ---- listening: a WebSocket straight through to Deepgram ---- */
    if (url.pathname === '/v1/listen') {
      if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return fail(426, 'upgrade_required', 'Expected a WebSocket.', cors);
      if (!(await ticketValid(env, url.searchParams.get('ticket')))) return fail(401, 'bad_ticket', 'The listening ticket is missing or has expired.', cors);
      const target = new URL('/v1/listen', env.DEEPGRAM_BASE || 'https://api.deepgram.com');
      for (const [k, v] of url.searchParams) if (LISTEN_PARAMS.includes(k)) target.searchParams.append(k, v);
      const headers = new Headers(request.headers);
      for (const h of ['cookie', 'origin', 'x-earshot-pass', 'sec-websocket-protocol']) headers.delete(h);
      headers.set('Authorization', 'Token ' + env.DEEPGRAM_KEY);
      return fetch(target.toString(), { headers });      // the runtime carries the socket; this Worker never sees the audio
    }

    // The public half of the course lock. Whoever publishes a course file locks its key with this; it opens nothing.
    if (url.pathname === '/v1/course-pubkey' && request.method === 'GET') {
      const jwk = await crypto.subtle.exportKey('jwk', await coursePrivateKey(env));
      return new Response(JSON.stringify({ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors } });
    }

    if (request.method !== 'POST') return fail(404, 'not_found', 'Nothing here.', cors);
    if (!(await same(sentPasscode(request), env.PASSCODE))) return fail(401, 'bad_passcode', 'The passcode was not accepted.', cors);

    if (url.pathname === '/v1/check') {
      return new Response(JSON.stringify({ ok: true }), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors } });
    }

    // The course material sits beside the site as an encrypted file. The key that opens it is itself locked to this
    // server (see coursePrivateKey), so only this server can release it, and it does so only for the passcode.
    if (url.pathname === '/v1/course-key') {
      let lock;
      try { lock = JSON.parse(await request.text()); } catch (e) { lock = null; }
      const eph = lock && unb64(lock.eph), iv = lock && unb64(lock.iv), wrapped = lock && unb64(lock.wrapped);
      if (!eph || eph.length !== 65 || !iv || iv.length !== 12 || !wrapped || wrapped.length !== 48) return fail(400, 'invalid_request_error', 'The course file header is missing or malformed.', cors);
      try {
        const mine = await coursePrivateKey(env);
        const theirs = await crypto.subtle.importKey('raw', eph, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
        const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: theirs }, mine, 256);
        const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
        const wrapKey = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode(COURSE_WRAP_INFO) },
          hk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
        const key = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, wrapKey, wrapped));
        return new Response(JSON.stringify({ key: b64(key) }), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors } });
      } catch (e) {
        return fail(422, 'wrong_key', 'This course file was not locked for this class server.', cors);
      }
    }

    if (url.pathname === '/v1/ticket') {
      const expires = Date.now() + TICKET_SECONDS * 1000;
      return new Response(JSON.stringify({ ticket: expires + '.' + (await sign(env, expires)) }),
        { headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors } });
    }

    /* ---- answers: one Anthropic Messages call, limited to what the app needs ---- */
    if (url.pathname === '/v1/messages') {
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) return fail(413, 'request_too_large', 'That question carries too much text for the class server.', cors);
      let body;
      try { body = JSON.parse(raw); } catch (e) { return fail(400, 'invalid_request_error', 'The request was not valid JSON.', cors); }
      const models = String(env.MODELS || 'claude-haiku-5-5').split(',').map((s) => s.trim()).filter(Boolean);
      if (!models.includes(body.model)) return fail(400, 'model_not_allowed', 'The class server only allows: ' + models.join(', ') + '.', cors);
      const clean = {};
      for (const k of MESSAGE_FIELDS) if (body[k] !== undefined) clean[k] = body[k];
      clean.max_tokens = Math.min(Number(clean.max_tokens) || MAX_OUTPUT_TOKENS, MAX_OUTPUT_TOKENS);
      let upstream;
      try {
        upstream = await fetch((env.ANTHROPIC_BASE || 'https://api.anthropic.com') + '/v1/messages', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-api-key': env.ANTHROPIC_KEY,
            'anthropic-version': /^\d{4}-\d{2}-\d{2}$/.test(request.headers.get('anthropic-version') || '') ? request.headers.get('anthropic-version') : '2023-06-01'
          },
          body: JSON.stringify(clean)
        });
      } catch (e) {
        return fail(502, 'upstream_unreachable', 'The class server could not reach Anthropic.', cors);
      }
      return new Response(upstream.body, {
        status: upstream.status,
        headers: { 'content-type': upstream.headers.get('content-type') || 'application/json', 'cache-control': 'no-store', ...cors }
      });
    }

    return fail(404, 'not_found', 'Nothing here.', cors);
  }
};
