// Worker de Cloudflare "rendicion-proxy": intermediario entre la app y Claude / Mercado Pago.
// Los tokens viven acá como secretos; nunca llegan al navegador.
//
// Configurar en Cloudflare → Workers → rendicion-proxy → Settings → Variables and Secrets:
//   Secretos (tipo "Secret"):  ANTHROPIC_API_KEY, MP_ACCESS_TOKEN,
//                              SUPABASE_SECRET_KEY (Supabase → Project Settings → API Keys → Secret key)
//   Variables (tipo "Text"):   SUPABASE_URL      = https://dihhccmimdzcfsjcobgs.supabase.co
//                              SUPABASE_ANON_KEY = sb_publishable_Sf68jNa72m3UJcsl014Vhg_sFp_BYqD
//                              ALLOWED_ORIGIN    = https://nicolash44.github.io
//
// Login: los usuarios y contraseñas siguen en la tabla "usuarios" (como siempre).
// El worker verifica la contraseña y le pide a Supabase Auth una sesión para una
// cuenta espejo <usuario>@rendicion.local, que crea sola la primera vez. Esa cuenta
// tiene una contraseña interna que nadie conoce ni necesita.

const MODELOS_PERMITIDOS = ['claude-haiku-4-5-20251001'];
const MAX_TOKENS = 2000;
const DOMINIO_ESPEJO = 'rendicion.local';

// Mismo criterio de roles que usaba la app: readonly > admin > cajera.
function rolDe(u) {
  const rol = String(u.rol || '').trim();
  if (rol === 'readonly') return 'readonly';
  if (rol === 'admin' || u.admin) return 'admin';
  return 'cajera';
}

function hdrsSecreto(env, extra = {}) {
  const k = env.SUPABASE_SECRET_KEY;
  const h = { apikey: k, ...extra };
  if (!k.startsWith('sb_secret_')) h.Authorization = 'Bearer ' + k; // clave service_role vieja (JWT)
  return h;
}

async function md5Hex(texto) {
  const buf = await crypto.subtle.digest('MD5', new TextEncoder().encode(texto));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// Contraseña interna de la cuenta espejo: derivada del email con la clave secreta.
async function claveInterna(env, email) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.SUPABASE_SECRET_KEY),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(email));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function pedirSesion(env, email, clave) {
  const r = await fetch(env.SUPABASE_URL + '/auth/v1/token?grant_type=password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', apikey: env.SUPABASE_ANON_KEY },
    body: JSON.stringify({ email, password: clave }),
  });
  return r.ok ? r.json() : null;
}

async function idCuentaEspejo(env, email) {
  const r = await fetch(env.SUPABASE_URL + '/auth/v1/admin/users?page=1&per_page=1000', { headers: hdrsSecreto(env) });
  if (!r.ok) return null;
  const d = await r.json();
  const u = (d.users || []).find(x => (x.email || '').toLowerCase() === email);
  return u ? u.id : null;
}

async function login(request, env, json) {
  let b;
  try { b = await request.json(); } catch { return json({ error: 'JSON inválido' }, 400); }
  const usuario = typeof b.usuario === 'string' ? b.usuario.trim() : '';
  const pass = typeof b.pass === 'string' ? b.pass : '';
  if (!usuario || !pass || usuario.length > 60 || pass.length > 200) return json({ error: 'datos inválidos' }, 400);

  const r = await fetch(env.SUPABASE_URL + '/rest/v1/usuarios?select=usuario,nombre,admin,rol,password_hash&usuario=eq.' +
    encodeURIComponent(usuario), { headers: hdrsSecreto(env) });
  if (!r.ok) return json({ error: 'error de base de datos' }, 502);
  const u = (await r.json())[0];
  if (!u || String(u.password_hash || '').toLowerCase() !== await md5Hex(pass)) {
    return json({ error: 'usuario o contraseña incorrectos' }, 401);
  }

  const email = u.usuario.toLowerCase() + '@' + DOMINIO_ESPEJO;
  const clave = await claveInterna(env, email);
  let sesion = await pedirSesion(env, email, clave);
  if (!sesion) {
    // Primera vez (o cambió la clave secreta): crear o actualizar la cuenta espejo.
    const id = await idCuentaEspejo(env, email);
    const res = id
      ? await fetch(env.SUPABASE_URL + '/auth/v1/admin/users/' + id, {
          method: 'PUT', headers: hdrsSecreto(env, { 'Content-Type': 'application/json' }),
          body: JSON.stringify({ password: clave }),
        })
      : await fetch(env.SUPABASE_URL + '/auth/v1/admin/users', {
          method: 'POST', headers: hdrsSecreto(env, { 'Content-Type': 'application/json' }),
          body: JSON.stringify({ email, password: clave, email_confirm: true }),
        });
    if (!res.ok) return json({ error: 'no se pudo crear la sesión' }, 502);
    sesion = await pedirSesion(env, email, clave);
    if (!sesion) return json({ error: 'no se pudo crear la sesión' }, 502);
  }
  return json({ sesion, perfil: { usuario: u.usuario, nombre: u.nombre, rol: rolDe(u) } });
}

export default {
  async fetch(request, env) {
    const permitidos = (env.ALLOWED_ORIGIN || 'https://nicolash44.github.io').split(',').map(s => s.trim());
    const origin = request.headers.get('Origin') || '';
    const cors = {
      'Access-Control-Allow-Origin': permitidos.includes(origin) ? origin : permitidos[0],
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Vary': 'Origin',
    };
    const json = (obj, status = 200) =>
      new Response(JSON.stringify(obj), { status, headers: { ...cors, 'Content-Type': 'application/json' } });

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

    // 0. Login (única ruta que no pide estar logueado).
    if (request.method === 'POST' && new URL(request.url).pathname === '/login') {
      return login(request, env, json);
    }

    // 1. Solo usuarios logueados en la app (token de Supabase Auth válido).
    const auth = request.headers.get('Authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!token) return json({ error: 'no autorizado' }, 401);
    const usuario = await fetch(env.SUPABASE_URL + '/auth/v1/user', {
      headers: { apikey: env.SUPABASE_ANON_KEY, Authorization: 'Bearer ' + token },
    });
    if (!usuario.ok) return json({ error: 'sesión inválida o vencida' }, 401);

    const url = new URL(request.url);

    // 2. Claude: lectura de la planilla escaneada.
    if (request.method === 'POST' && url.pathname === '/') {
      let body;
      try { body = await request.json(); } catch { return json({ error: 'JSON inválido' }, 400); }
      if (!MODELOS_PERMITIDOS.includes(body.model)) return json({ error: 'modelo no permitido' }, 400);
      body.max_tokens = Math.min(Number(body.max_tokens) || 1000, MAX_TOKENS);
      delete body.stream;
      const r = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': env.ANTHROPIC_API_KEY,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify(body),
      });
      return new Response(r.body, { status: r.status, headers: { ...cors, 'Content-Type': 'application/json' } });
    }

    // 3. Mercado Pago: pagos aprobados en un rango de fechas.
    if (request.method === 'GET' && url.pathname === '/mp/pagos') {
      const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
      const desde = url.searchParams.get('desde') || '';
      const hasta = url.searchParams.get('hasta') || '';
      if (!iso.test(desde) || !iso.test(hasta)) return json({ error: 'fechas inválidas' }, 400);
      const q = new URLSearchParams({
        range: 'date_created', begin_date: desde, end_date: hasta, status: 'approved', limit: '100',
      });
      const r = await fetch('https://api.mercadopago.com/v1/payments/search?' + q, {
        headers: { Authorization: 'Bearer ' + env.MP_ACCESS_TOKEN },
      });
      return new Response(r.body, { status: r.status, headers: { ...cors, 'Content-Type': 'application/json' } });
    }

    return json({ error: 'no encontrado' }, 404);
  },
};
