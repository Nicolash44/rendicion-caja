// ══ AUTENTICACIÓN (compartido por index.html y cargar.html) ══════════
// Login con Supabase Auth. Lo que cada usuario puede leer o modificar
// lo deciden las reglas RLS en Supabase (ver supabase/*.sql), no este código.

var SUPA_URL = 'https://dihhccmimdzcfsjcobgs.supabase.co';
// Clave "publishable": está hecha para ir en el navegador. Sola no da acceso a nada:
// hace falta además el token de un usuario logueado.
var SUPA_ANON = 'sb_publishable_Sf68jNa72m3UJcsl014Vhg_sFp_BYqD';
// Worker de Cloudflare: verifica usuario y contraseña contra la tabla "usuarios"
// y guarda los tokens de Anthropic y Mercado Pago como secretos.
var PROXY_URL = 'https://rendicion-proxy.agustinbustos.workers.dev';
var SES_KEY = 'rdcaja_sesion';

function authSesion() {
  try { return JSON.parse(sessionStorage.getItem(SES_KEY) || 'null'); }
  catch (e) { return null; }
}

function authGuardar(t) {
  sessionStorage.setItem(SES_KEY, JSON.stringify({
    access_token: t.access_token,
    refresh_token: t.refresh_token,
    expires_at: Math.floor(Date.now() / 1000) + (t.expires_in || 3600)
  }));
}

// Devuelve el perfil {usuario, nombre, rol} o null si usuario/contraseña no coinciden.
// Lanza error si no hay conexión o falla el servidor.
async function authLogin(usuario, pass) {
  var r = await fetch(PROXY_URL + '/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ usuario: usuario, pass: pass })
  });
  if (r.status === 401) return null;
  if (!r.ok) throw new Error('login ' + r.status);
  var d = await r.json();
  authGuardar(d.sesion);
  return d.perfil;
}

// Token vigente; lo renueva si vence en menos de un minuto.
var _authRenovando = null;
async function authToken() {
  var s = authSesion();
  if (!s) return null;
  if (s.expires_at - 60 > Date.now() / 1000) return s.access_token;
  if (!_authRenovando) {
    _authRenovando = (async function () {
      try {
        var r = await fetch(SUPA_URL + '/auth/v1/token?grant_type=refresh_token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'apikey': SUPA_ANON },
          body: JSON.stringify({ refresh_token: s.refresh_token })
        });
        if (!r.ok) return null;
        var t = await r.json();
        authGuardar(t);
        return t.access_token;
      } finally { _authRenovando = null; }
    })();
  }
  return _authRenovando;
}

// Headers para la API de Supabase con el token del usuario logueado.
async function supaAuthHdrs(extra) {
  var tok = await authToken();
  var h = { 'apikey': SUPA_ANON, 'Authorization': 'Bearer ' + (tok || SUPA_ANON) };
  if (extra) Object.keys(extra).forEach(function (k) { h[k] = extra[k]; });
  return h;
}

// Trae TODAS las filas de una consulta, de a páginas: Supabase corta cada respuesta
// (1000 filas por defecto). El orden de la consulta tiene que terminar en un campo
// único (ej. _id o id) para que las páginas no se pisen.
async function supaTodos(url) {
  var todas = [];
  var sep = url.indexOf('?') >= 0 ? '&' : '?';
  for (var desde = 0; ; ) {
    var r = await fetch(url + sep + 'limit=1000&offset=' + desde, { headers: await supaAuthHdrs() });
    if (!r.ok) throw new Error('Supabase ' + r.status);
    var pagina = await r.json();
    if (!pagina.length) return todas;
    Array.prototype.push.apply(todas, pagina);
    desde += pagina.length;
  }
}

function authLogout() {
  var s = authSesion();
  sessionStorage.removeItem(SES_KEY);
  if (s) {
    fetch(SUPA_URL + '/auth/v1/logout', {
      method: 'POST',
      headers: { 'apikey': SUPA_ANON, 'Authorization': 'Bearer ' + s.access_token }
    }).catch(function () {});
  }
}

// Pagos aprobados de Mercado Pago entre dos fechas ISO (vía el worker).
async function mpPagos(desdeISO, hastaISO) {
  var r = await fetch(PROXY_URL + '/mp/pagos?desde=' + encodeURIComponent(desdeISO) +
    '&hasta=' + encodeURIComponent(hastaISO),
    { headers: { 'Authorization': 'Bearer ' + (await authToken()) } });
  if (!r.ok) throw new Error('MP ' + r.status);
  return r.json();
}

// Llamada a Claude vía el worker. body = mismo formato que la API de Messages.
async function claudeProxy(body) {
  return fetch(PROXY_URL + '/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + (await authToken()) },
    body: JSON.stringify(body)
  });
}
