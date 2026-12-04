// Aware Mode API: voice notes -> task changes (Whisper + Llama on Workers AI),
// and Google Calendar events with a reminder before each timed task.
// Only the owner's Google account (ALLOWED_EMAIL) can use it.

const WHISPER = '@cf/openai/whisper-large-v3-turbo';
const LLAMA = '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
const CAL_SCOPE = 'https://www.googleapis.com/auth/calendar.app.created';
const GCAL = 'https://www.googleapis.com/calendar/v3';

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const cors = corsHeaders(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    try {
      if (url.pathname === '/cal/callback' && req.method === 'GET') return await calCallback(url, env);
      const user = await authUser(req, env);
      if (!user) return json({ error: 'Not signed in as the owner' }, 401, cors);
      const body = req.method === 'POST' ? await req.json().catch(() => ({})) : {};
      switch (url.pathname) {
        case '/voice': return json(await voice(body, env), 200, cors);
        case '/cal/start': return json({ url: await calStartUrl(user, body, env, url) }, 200, cors);
        case '/cal/status': return json({ connected: !!(await env.KV.get('cal:' + user.uid)) }, 200, cors);
        case '/cal/sync': return json(await calSync(user, body, env), 200, cors);
        case '/cal/disconnect': await env.KV.delete('cal:' + user.uid); return json({ ok: true }, 200, cors);
      }
      return json({ error: 'Not found' }, 404, cors);
    } catch (e) {
      console.error(e);
      return json({ error: e.message || 'Server error' }, 500, cors);
    }
  },
};

const json = (o, status, headers) => new Response(JSON.stringify(o), { status, headers: { ...headers, 'content-type': 'application/json' } });

function corsHeaders(req, env) {
  const origin = req.headers.get('origin') || '';
  const allowed = [env.APP_ORIGIN, ...(env.DEV_BYPASS === '1' ? [origin] : [])];
  return allowed.includes(origin) ? {
    'access-control-allow-origin': origin, 'vary': 'origin',
    'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'authorization, content-type', 'access-control-max-age': '86400',
  } : {};
}

/* ---------- auth: verify the Firebase ID token the app already has ---------- */
let jwkCache = { at: 0, keys: [] };
async function firebaseKeys() {
  if (Date.now() - jwkCache.at < 3600e3 && jwkCache.keys.length) return jwkCache.keys;
  const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
  jwkCache = { at: Date.now(), keys: (await r.json()).keys || [] };
  return jwkCache.keys;
}
const b64url = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
async function authUser(req, env) {
  try { return await verifyUser(req, env); } catch { return null; }
}
async function verifyUser(req, env) {
  if (env.DEV_BYPASS === '1') return { uid: 'dev', email: env.ALLOWED_EMAIL };
  const m = /^Bearer (.+)$/.exec(req.headers.get('authorization') || '');
  if (!m) return null;
  const [h, p, s] = m[1].split('.');
  if (!s) return null;
  const head = JSON.parse(new TextDecoder().decode(b64url(h)));
  const pay = JSON.parse(new TextDecoder().decode(b64url(p)));
  const jwk = (await firebaseKeys()).find(k => k.kid === head.kid);
  if (!jwk || head.alg !== 'RS256') return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64url(s), new TextEncoder().encode(h + '.' + p));
  const now = Date.now() / 1000;
  if (!ok || pay.aud !== env.FIREBASE_PROJECT || pay.iss !== 'https://securetoken.google.com/' + env.FIREBASE_PROJECT || pay.exp < now || pay.iat > now + 300) return null;
  if (!pay.email_verified || String(pay.email).toLowerCase() !== String(env.ALLOWED_EMAIL).toLowerCase()) return null;
  return { uid: pay.sub, email: pay.email };
}

/* ---------- voice ---------- */
async function voice(body, env) {
  const ctx = body.context || {};
  let transcript = String(body.text || '').slice(0, 4000);
  if (!transcript && body.audio) {
    if (body.audio.length > 6e6) throw new Error('Recording too long');
    const vocab = (ctx.vocab || []).filter(x => typeof x === 'string').join(', ').slice(0, 600);
    const r = await env.AI.run(WHISPER, { audio: body.audio, language: 'en', ...(vocab ? { initial_prompt: 'Tasks: ' + vocab + '.' } : {}) });
    transcript = String(r.text || '').trim();
  }
  if (!transcript) return { transcript: '', actions: [] };
  const { refs, prompt } = buildPrompt(ctx);
  const msgs = [{ role: 'system', content: prompt }, { role: 'user', content: transcript }];
  let raw;
  try {
    raw = (await env.AI.run(LLAMA, { messages: msgs, max_tokens: 1200, temperature: 0, response_format: { type: 'json_schema', json_schema: SCHEMA } })).response;
  } catch (e) {
    raw = (await env.AI.run(LLAMA, { messages: msgs, max_tokens: 1200, temperature: 0 })).response;
  }
  let out = raw;
  if (typeof raw === 'string') { const m = raw.match(/\{[\s\S]*\}/); out = m ? JSON.parse(m[0]) : {}; }
  return { transcript, actions: clean(out, ctx, refs), ...(env.DEV_BYPASS === '1' ? { raw: out } : {}) };
}

const S_ = t => ({ type: t });
const SCHEMA = {
  type: 'object',
  properties: {
    add: { type: 'array', items: { type: 'object', properties: { day: S_('string'), what: S_('string'), detail: S_('string'), qty: S_('number'), unit: S_('string'), from: S_('string'), to: S_('string'), where: S_('string'), predicted: S_('integer') }, required: ['what'] } },
    update: { type: 'array', items: { type: 'object', properties: { ref: S_('string'), status: { type: 'string', enum: ['done', 'half', 'not_done'] }, actual: S_('integer'), predicted: S_('integer'), note: S_('string'), from: S_('string'), to: S_('string'), where: S_('string'), what: S_('string'), detail: S_('string') }, required: ['ref'] } },
    factors: { type: 'array', items: { type: 'object', properties: { day: S_('string'), id: S_('string'), value: S_('string') }, required: ['id', 'value'] } },
    journal: { type: 'array', items: { type: 'object', properties: { day: S_('string'), ref: S_('string'), text: S_('string') }, required: ['ref', 'text'] } },
  },
  required: ['add', 'update', 'factors', 'journal'],
};

function buildPrompt(ctx) {
  const refs = {};
  const lines = [];
  for (const [day, tasks] of Object.entries(ctx.tasks || {})) {
    lines.push(`${day}${day === ctx.today ? ' (today)' : day === ctx.tomorrow ? ' (tomorrow)' : ''}:`);
    (tasks || []).forEach(t => {
      const ref = 'T' + (Object.keys(refs).length + 1);
      refs[ref] = { day, id: t.id };
      const st = t.done ? 'done' : t.half ? 'half done' : 'open';
      lines.push(`  ${ref}: "${t.what || 'Untitled'}"${t.from ? ` ${t.from}${t.to ? '-' + t.to : ''}` : ''}${t.pd ? ` predicted ${t.pd}/10` : ''}${t.ad ? ` actual ${t.ad}/10` : ''}, ${st}`);
    });
    if (!(tasks || []).length) lines.push('  (no tasks)');
  }
  const factors = (ctx.factors || []).map(f => `  ${f.id}: ${f.name} (${f.type === 'scale' ? `scale ${f.min || 1}-${f.max || 5}` : f.type === 'number' ? `number${f.unit ? ' in ' + f.unit : ''}` : f.type === 'yesno' ? 'yes or no' : 'text'})`).join('\n');
  const journal = (ctx.journal || []).map((q, i) => `  J${i + 1}: ${q}`).join('\n');
  const prompt = `You turn a spoken note into changes for a personal task planner. Reply with JSON only: {"add":[],"update":[],"factors":[],"journal":[]}.
Now: ${ctx.now} (${ctx.weekday}). Today is ${ctx.today}, tomorrow is ${ctx.tomorrow}. If no day is said, use ${ctx.defaultDay}.

Existing tasks:
${lines.join('\n') || '  (none)'}

"add": new tasks. Fields: day (YYYY-MM-DD), what (short name), detail, qty (number), unit, from (HH:MM), to (HH:MM), where, predicted (1-10).
"update": changes to existing tasks. Fields: ref (like T1), status (done, half or not_done), actual (1-10), predicted (1-10), note, from, to, where, what, detail.
"factors": how the day went. Fields: day, id, value. Factor ids:
${factors}
"journal": answers to journal questions. Fields: day, ref (like J1), text. Questions:
${journal}

Rules:
- Only include fields the person actually said. Leave out the rest.
- Times are 24-hour HH:MM. "6 to 7 pm" means from 18:00 to 19:00. "for an hour" sets "to" one hour after "from".
- "expected", "it'll be a 7" or "difficulty 7" for a new or planned task is predicted. "actual", "it was a 7", "found it an 8" for a task they did is actual.
- "done", "finished", "completed" is status done. "halfway", "half done", "partly" is half.
- Match updates to existing tasks by meaning, even if worded differently. Never invent a ref.
- Thoughts about how a task went go in note, without repeating the status or the number.
- Amounts go in qty and unit: "20 pages" is qty 20, unit pages; "45 minutes of reading" is qty 45, unit min.
- Moving a task to a new time ("push dinner to 9", "move gym to 7") changes from. If it had a to time, move to by the same amount.
- Several tasks in one note are several actions. Keep task names short; put specifics in detail.`;
  return { refs, prompt };
}

const HM = /^([01]?\d|2[0-3]):([0-5]\d)$/;
const DAY = /^\d{4}-\d\d-\d\d$/;
const str = (v, n = 300) => typeof v === 'string' && v.trim() ? v.trim().slice(0, n) : undefined;
const time = v => { const m = HM.exec(String(v || '').trim()); return m ? m[1].padStart(2, '0') + ':' + m[2] : undefined; };
const rate = v => { const n = Math.round(Number(v)); return n >= 1 && n <= 10 ? n : undefined; };
function clean(o, ctx, refs) {
  o = o && typeof o === 'object' ? o : {};
  const list = k => (Array.isArray(o[k]) ? o[k] : []).filter(x => x && typeof x === 'object').slice(0, 30);
  const dayOf = d => (DAY.test(d || '') && d >= ctx.today ? d : ctx.defaultDay);
  const out = [];
  for (const a of list('add')) {
    if (!str(a.what)) continue;
    const qty = Number(a.qty);
    out.push(strip({ op: 'add', day: dayOf(a.day), what: str(a.what, 160), detail: str(a.detail), qty: a.qty != null && a.qty !== '' && Number.isFinite(qty) ? qty : undefined, unit: str(a.unit, 30), from: time(a.from), to: time(a.to), where: str(a.where, 80), pd: rate(a.predicted) }));
  }
  for (const a of list('update')) {
    if (!refs[a.ref]) continue;
    const { day, id } = refs[a.ref];
    out.push(strip({ op: 'update', day, id, status: ['done', 'half', 'not_done'].includes(a.status) ? a.status : undefined, ad: rate(a.actual), pd: rate(a.predicted), note: str(a.note, 1000), from: time(a.from), to: time(a.to), where: str(a.where, 80), what: str(a.what, 160), detail: str(a.detail) }));
  }
  for (const a of list('factors')) {
    if ((ctx.factors || []).some(f => f.id === a.id) && a.value != null && String(a.value).trim()) out.push({ op: 'factor', day: dayOf(a.day), id: a.id, value: String(a.value).slice(0, 200) });
  }
  for (const a of list('journal')) {
    const i = /^J\d+$/.test(a.ref || '') ? +a.ref.slice(1) - 1 : -1;
    if (i >= 0 && i < (ctx.journal || []).length && str(a.text)) out.push({ op: 'journal', day: dayOf(a.day), index: i, text: str(a.text, 2000) });
  }
  return out;
}
const strip = o => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));

/* ---------- Google Calendar ---------- */
async function hmac(env, data) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.STATE_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data))))).replace(/[+/=]/g, c => ({ '+': '-', '/': '_', '=': '' })[c]);
}
const redirectUri = url => url.origin + '/cal/callback';
async function calStartUrl(user, body, env, url) {
  const st = btoa(JSON.stringify({ uid: user.uid, tz: String(body.tz || 'UTC').slice(0, 60), exp: Date.now() + 600e3 }));
  const state = st + '.' + await hmac(env, st);
  const q = new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, redirect_uri: redirectUri(url), response_type: 'code', scope: CAL_SCOPE, access_type: 'offline', prompt: 'consent', state, login_hint: user.email });
  return 'https://accounts.google.com/o/oauth2/v2/auth?' + q;
}
async function calCallback(url, env) {
  const back = s => Response.redirect(env.APP_URL + '?cal=' + s + '#settings', 302);
  const [st, sig] = (url.searchParams.get('state') || '').split('.');
  if (!st || sig !== await hmac(env, st)) return back('error');
  const s = JSON.parse(atob(st));
  if (s.exp < Date.now() || !url.searchParams.get('code')) return back('error');
  const tok = await (await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ code: url.searchParams.get('code'), client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: redirectUri(url), grant_type: 'authorization_code' }),
  })).json();
  if (!tok.refresh_token) return back('error');
  const prev = JSON.parse(await env.KV.get('cal:' + s.uid) || 'null');
  let calId = prev && prev.calId;
  if (!calId) {
    const cal = await (await fetch(GCAL + '/calendars', { method: 'POST', headers: { authorization: 'Bearer ' + tok.access_token, 'content-type': 'application/json' }, body: JSON.stringify({ summary: 'Aware Mode', timeZone: s.tz }) })).json();
    if (!cal.id) return back('error');
    calId = cal.id;
  }
  await env.KV.put('cal:' + s.uid, JSON.stringify({ refresh: tok.refresh_token, calId }));
  return back('ok');
}
async function accessToken(env, refresh) {
  const t = await (await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ refresh_token: refresh, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, grant_type: 'refresh_token' }),
  })).json();
  if (!t.access_token) throw new Error('Google Calendar access was removed. Connect it again in Settings.');
  return t.access_token;
}
export function eventFor(day, t, tz, lead) {
  const add = (d, m) => { const x = new Date(Date.UTC(+d.slice(0, 4), +d.slice(5, 7) - 1, +d.slice(8, 10), 0, m)); return x.toISOString().slice(0, 10) + 'T' + x.toISOString().slice(11, 16) + ':00'; };
  const mins = s => +s.slice(0, 2) * 60 + +s.slice(3, 5);
  const a = mins(t.from);
  let b = t.to ? mins(t.to) : a + 30;
  if (b <= a) b += 24 * 60;
  const ev = {
    summary: (t.done ? '✓ ' : '') + (t.what || 'Task'),
    description: [t.detail, t.qty != null ? `${t.qty} ${t.unit || ''}`.trim() : '', t.pd ? `Predicted difficulty ${t.pd}/10` : ''].filter(Boolean).join('\n'),
    location: t.where || '',
    start: { dateTime: add(day, a), timeZone: tz },
    end: { dateTime: add(day, b), timeZone: tz },
    reminders: { useDefault: false, overrides: lead >= 0 ? [{ method: 'popup', minutes: lead }] : [] },
    extendedProperties: { private: { awTask: t.id, awDay: day } },
  };
  ev.extendedProperties.private.awHash = String(hashStr(JSON.stringify([ev.summary, ev.description, ev.location, ev.start, ev.end, lead])));
  return ev;
}
function hashStr(s) { let h = 5381; for (let i = 0; i < s.length; i++) h = (h * 33 + s.charCodeAt(i)) | 0; return h >>> 0; }
async function calSync(user, body, env) {
  const rec = JSON.parse(await env.KV.get('cal:' + user.uid) || 'null');
  if (!rec) return { connected: false };
  const tok = await accessToken(env, rec.refresh);
  const H = { authorization: 'Bearer ' + tok, 'content-type': 'application/json' };
  const base = GCAL + '/calendars/' + encodeURIComponent(rec.calId) + '/events';
  const tz = String(body.tz || 'UTC'), lead = Number.isInteger(body.lead) ? body.lead : 10;
  const n = { created: 0, updated: 0, deleted: 0 };
  for (const [day, tasks] of Object.entries(body.days || {}).slice(0, 10)) {
    if (!DAY.test(day)) continue;
    const list = await (await fetch(base + '?' + new URLSearchParams({ privateExtendedProperty: 'awDay=' + day, maxResults: '250' }), { headers: H })).json();
    if (list.error && list.error.code === 404) { await env.KV.delete('cal:' + user.uid); return { connected: false }; }
    const have = new Map((list.items || []).map(e => [e.extendedProperties?.private?.awTask, e]));
    for (const t of (tasks || []).filter(t => t && t.id && HM.test(t.from || ''))) {
      const ev = eventFor(day, t, tz, lead), old = have.get(t.id);
      have.delete(t.id);
      if (!old) { await fetch(base, { method: 'POST', headers: H, body: JSON.stringify(ev) }); n.created++; }
      else if (old.extendedProperties?.private?.awHash !== ev.extendedProperties.private.awHash) { await fetch(base + '/' + old.id, { method: 'PUT', headers: H, body: JSON.stringify(ev) }); n.updated++; }
    }
    for (const e of have.values()) { await fetch(base + '/' + e.id, { method: 'DELETE', headers: H }); n.deleted++; }
  }
  return { connected: true, ...n };
}
