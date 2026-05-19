/**
 * TechHelp UCRISH — db.js v5.0 (Supabase — reescritura limpia)
 * Edita SUPABASE_URL y SUPABASE_ANON_KEY con tus datos.
 */

/* ── CONFIGURACIÓN ─────────────────────────────────────── */
const SUPABASE_URL      = 'https://wktisvsbsrblbecykrye.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IndrdGlzdnNic3JibGJlY3lrcnllIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzkyMDY3OTIsImV4cCI6MjA5NDc4Mjc5Mn0.1OOVdB6js10bwJ2ZwdL8zOdr5MeFuXSMV5syew-9udQ';


/* ── CONSTANTES ────────────────────────────────────────── */
const _ADMIN_USER   = 'admin';
const _ADMIN_DEF_PW = 'ucrish2026';
const _SESSION_TTL  = 8 * 60 * 60 * 1000;
const _MAX_ATTEMPTS = 5;
const _LOCKOUT_MS   = 3 * 60 * 1000;
const _PFX          = 'th_';
// Salt fijo global — igual en TODOS los dispositivos
const _SALT_PW      = 'th_ucrish_pw_2026';
const _SALT_KEY     = 'th_ucrish_key_2026';

const CATEGORIES = [
  'Tecnología','Psicología','Administración','Mercadotecnia',
  'Contabilidad','Derecho','Diseño','Salud','Otro'
];

/* ── CLIENTE SUPABASE ──────────────────────────────────── */
let _sb = null;
function _getSB() {
  if (_sb) return _sb;
  if (typeof supabase === 'undefined') throw new Error('SDK Supabase no cargado');
  _sb = supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
  return _sb;
}

/* ── ESTADO DE CONEXIÓN ────────────────────────────────── */
let _isOnline = false;
async function checkConnection() {
  try {
    const { error } = await _getSB().from('config').select('key').limit(1);
    _isOnline = !error;
  } catch { _isOnline = false; }
  _updateConnectionDot();
  return _isOnline;
}
function _updateConnectionDot() {
  const dot = document.getElementById('dbStatusDot');
  if (!dot) return;
  dot.style.background  = _isOnline ? '#22c55e' : '#ef4444';
  dot.title = _isOnline ? 'Base de datos conectada ✓' : 'Sin conexión a la base de datos';
}

/* ── LOCALSTORAGE (solo sesión, rate-limit, cache local) ── */
function _ls(k)      { try { return JSON.parse(localStorage.getItem(_PFX+k) ?? 'null'); } catch { return null; } }
function _lsSet(k,v) { localStorage.setItem(_PFX+k, JSON.stringify(v)); }
function _lsDel(k)   { localStorage.removeItem(_PFX+k); }

/* ── CRYPTO (SHA-256 con salt FIJO global) ─────────────── */
async function _sha256(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2,'0')).join('');
}
// IMPORTANTE: usa salt fijo — mismo resultado en cualquier dispositivo
async function _hashPw(pw)  { return _sha256(_SALT_PW  + ':' + pw); }
async function _hashKey(k)  { return _sha256(_SALT_KEY + ':' + k.toUpperCase().trim()); }

function _genKey(len = 8) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return Array.from(crypto.getRandomValues(new Uint8Array(len)))
    .map(b => chars[b % chars.length]).join('');
}

/* ── RATE LIMITER (localStorage, por dispositivo) ──────── */
function rl_check(key) {
  const d = _ls('rl_'+key) ?? { count:0, until:0 };
  if (d.until > Date.now()) return { blocked:true, secs:Math.ceil((d.until-Date.now())/1000), count:d.count };
  return { blocked:false, count:d.count };
}
function rl_fail(key) {
  const d = _ls('rl_'+key) ?? { count:0, until:0 };
  d.count = (d.count || 0) + 1;
  if (d.count >= _MAX_ATTEMPTS) { d.until = Date.now() + _LOCKOUT_MS; d.count = 0; }
  _lsSet('rl_'+key, d);
  return d.count;
}
function rl_clear(key)    { _lsDel('rl_'+key); }
function rl_dots_html(n)  {
  return Array.from({length:_MAX_ATTEMPTS}, (_,i) =>
    `<span class="attempt-dot${i<n?' filled':''}"></span>`).join('');
}

/* ── ESCAPE XSS ────────────────────────────────────────── */
function esc(t) {
  const d = document.createElement('div');
  d.appendChild(document.createTextNode(t ?? ''));
  return d.innerHTML;
}

/* ── SESIÓN (localStorage) ─────────────────────────────── */
function session_get() {
  const s = _ls('session');
  if (!s || Date.now() > s.expires) { _lsDel('session'); return null; }
  return s;
}
function session_set(username, type) {
  _lsSet('session', { username, type, expires: Date.now() + _SESSION_TTL });
}
function session_clear()        { _lsDel('session'); }
function session_is_admin()     { return session_get()?.type === 'admin'; }
function session_is_student()   { return session_get()?.type === 'SoporteUcrish'; }
function session_is_mod() {
  const s = session_get();
  if (!s || s.type !== 'SoporteUcrish') return false;
  return (_ls('moderators') || []).includes(s.username);
}
function session_can_moderate() { return session_is_admin() || session_is_mod(); }

/* ── UTILS UI ──────────────────────────────────────────── */
function fmt_date(d) {
  if (!d) return '—';
  return new Date(d).toLocaleString('es-HN', { day:'2-digit', month:'short', hour:'2-digit', minute:'2-digit' });
}
function time_ago(d) {
  const diff = Date.now() - new Date(d).getTime();
  if (diff < 60000)   return 'hace un momento';
  if (diff < 3600000) return `hace ${Math.floor(diff/60000)} min`;
  return fmt_date(d);
}
function chip_role(username) {
  if (username === 'Admin') return '<span class="chip ch-admin">⚙️ Admin</span>';
  if (username.startsWith('SoporteUcrish')) {
    const mods = _ls('moderators') || [];
    return mods.includes(username)
      ? '<span class="chip ch-mod">🛡️ Moderador</span>'
      : '<span class="chip ch-alu">Alumno UCRISH ✓</span>';
  }
  return '<span class="chip ch-emp">Emprendedor</span>';
}
function trigger_download_csv(content, filename) {
  const blob = new Blob(['\uFEFF'+content], { type:'text/csv;charset=utf-8;' });
  const url  = URL.createObjectURL(blob);
  Object.assign(document.createElement('a'), { href:url, download:filename }).click();
  URL.revokeObjectURL(url);
}

/* ── MODERADORES ───────────────────────────────────────── */
async function mods_all() {
  const { data } = await _getSB().from('moderators').select('username');
  const list = (data || []).map(r => r.username);
  _lsSet('moderators', list);
  return list;
}
function mods_is(username) { return (_ls('moderators') || []).includes(username); }
async function mods_add(username) {
  const { error } = await _getSB().from('moderators').insert({ username });
  if (error) return false;
  const list = _ls('moderators') || [];
  if (!list.includes(username)) { list.push(username); _lsSet('moderators', list); }
  await activity_add('🛡️', `${username} es ahora Moderador`, 'Admin', 'moderacion');
  return true;
}
async function mods_remove(username) {
  await _getSB().from('moderators').delete().eq('username', username);
  _lsSet('moderators', (_ls('moderators') || []).filter(u => u !== username));
  await activity_add('🛡️', `${username} ya no es Moderador`, 'Admin', 'moderacion');
}

/* ── GENERADOR DE USERNAME (RPC atómica en Supabase) ───── */
async function _genUsername(type) {
  const isAlu  = type === 'SoporteUcrish';
  const col    = isAlu ? 'count_alu' : 'count_emp';
  const prefix = isAlu ? 'SoporteUcrish' : 'Emprendedor';
  const { data, error } = await _getSB().rpc('increment_counter', { counter_name: col });
  const n = error ? (Date.now() % 9999) : data;
  return `${prefix}${String(n).padStart(2,'0')}`;
}

/* ── POSTS ─────────────────────────────────────────────── */
function _mapPost(r) {
  return {
    id:       r.id,
    username: r.username,
    title:    r.title,
    desc:     r.description,
    date:     new Date(r.created_at).getTime(),
    replies:  r.replies || [],
    closed:   r.closed   || false,
    closedAt: r.closed_at ? new Date(r.closed_at).getTime() : null,
    closedBy: r.closed_by || null,
    category: r.category  || null,
  };
}
async function posts_all() {
  const { data, error } = await _getSB().from('posts').select('*').order('created_at', { ascending:true });
  if (error) { console.error('posts_all error:', error); return []; }
  return (data || []).map(_mapPost);
}
async function posts_get(idx) {
  const all = await posts_all();
  return all[idx] ?? null;
}
async function posts_create(title, desc) {
  const username = await _genUsername('Emprendedor');
  const rawKey   = _genKey(8);
  const keyHash  = await _hashKey(rawKey);
  const { data, error } = await _getSB().from('posts').insert({
    username,
    title:       title.trim().substring(0, 120),
    description: desc.trim().substring(0, 2000),
    key_hash:    keyHash,
    closed:      false,
  }).select().single();
  if (error) throw error;
  const all = await posts_all();
  const idx = all.findIndex(p => p.id === data.id);
  session_set(username, 'Emprendedor');
  emp_device_register(username, data.id);
  await activity_add('💬', `${username} publicó: "${title.substring(0,40)}${title.length>40?'…':''}"`, username, 'post');
  return { idx: idx < 0 ? 0 : idx, username, rawKey, postId: data.id };
}
async function posts_verify_key(postIdx, inputKey) {
  const all = await posts_all();
  const p   = all[postIdx]; if (!p) return false;
  const { data } = await _getSB().from('posts').select('key_hash').eq('id', p.id).single();
  if (!data?.key_hash) return false;
  return (await _hashKey(inputKey)) === data.key_hash;
}
async function posts_verify_key_by_id(postId, inputKey) {
  const { data } = await _getSB().from('posts').select('key_hash').eq('id', postId).single();
  if (!data?.key_hash) return false;
  return (await _hashKey(inputKey)) === data.key_hash;
}
async function posts_close(postIdx, byUsername) {
  const p = (await posts_all())[postIdx]; if (!p) return;
  await _getSB().from('posts').update({ closed:true, closed_at:new Date().toISOString(), closed_by:byUsername||'?' }).eq('id', p.id);
  await activity_add('✅', `Ticket cerrado: "${p.title.substring(0,40)}"`, byUsername||'?', 'moderacion');
}
async function posts_reopen(postIdx) {
  const p = (await posts_all())[postIdx]; if (!p) return;
  await _getSB().from('posts').update({ closed:false, closed_at:null, closed_by:null }).eq('id', p.id);
  await activity_add('🔓', `Ticket reabierto: "${p.title.substring(0,40)}"`, session_get()?.username||'?', 'moderacion');
}
async function posts_set_category(postIdx, cat) {
  const p = (await posts_all())[postIdx]; if (!p) return;
  await _getSB().from('posts').update({ category:cat }).eq('id', p.id);
}
async function posts_delete(postIdx) {
  const p = (await posts_all())[postIdx]; if (!p) return;
  await _getSB().from('posts').delete().eq('id', p.id);
}

/* ── REPLIES (JSONB dentro de posts) ───────────────────── */
async function replies_add(postIdx, username, type, text) {
  const p = (await posts_all())[postIdx];
  if (!p || p.closed) return false;
  const { data } = await _getSB().from('posts').select('replies').eq('id', p.id).single();
  const replies  = data?.replies || [];
  replies.push({ username, type, text:text.trim().substring(0,2000), date:new Date().toISOString() });
  await _getSB().from('posts').update({ replies }).eq('id', p.id);
  const isSupport = type === 'SoporteUcrish' || type === 'admin';
  await activity_add(
    type === 'admin' ? '⚙️' : type === 'SoporteUcrish' ? '🎓' : '💬',
    `${username} respondió en: "${p.title.substring(0,30)}"`,
    username, isSupport ? 'soporte' : 'post'
  );
  return true;
}
async function replies_delete(postIdx, replyIdx) {
  const p = (await posts_all())[postIdx]; if (!p) return;
  const { data } = await _getSB().from('posts').select('replies').eq('id', p.id).single();
  const replies  = data?.replies || [];
  replies.splice(replyIdx, 1);
  await _getSB().from('posts').update({ replies }).eq('id', p.id);
}

/* ── LIKES ─────────────────────────────────────────────── */
async function likes_get(pi, ri) {
  const p = (await posts_all())[pi]; if (!p) return [];
  const { data } = await _getSB().from('likes').select('username').eq('post_id', p.id).eq('reply_idx', ri);
  return (data || []).map(r => r.username);
}
async function likes_count(pi, ri)          { return (await likes_get(pi, ri)).length; }
async function likes_user_liked(pi, ri, u)  { return (await likes_get(pi, ri)).includes(u); }
async function likes_toggle(pi, ri, username) {
  const p = (await posts_all())[pi]; if (!p) return false;
  const { data } = await _getSB().from('likes').select('id').eq('post_id', p.id).eq('reply_idx', ri).eq('username', username);
  if (data && data.length > 0) {
    await _getSB().from('likes').delete().eq('id', data[0].id);
    return false;
  }
  await _getSB().from('likes').insert({ post_id:p.id, reply_idx:ri, username });
  return true;
}

/* ── ALUMNOS ───────────────────────────────────────────── */
async function students_all() {
  const { data } = await _getSB().from('students').select('*').order('name');
  return (data || []).map(r => ({ account:r.account, name:r.name, username:r.username||null, pw_hash:r.pw_hash||null }));
}
async function students_find(acc) {
  const { data } = await _getSB().from('students').select('*').eq('account', acc).maybeSingle();
  return data ? { account:data.account, name:data.name, username:data.username, pw_hash:data.pw_hash } : null;
}
async function students_add(acc, name) {
  const { error } = await _getSB().from('students').insert({ account:acc.trim(), name:name.trim() });
  return !error;
}
async function students_delete(idx) {
  const all = await students_all();
  const s   = all[idx]; if (!s) return;
  await _getSB().from('students').delete().eq('account', s.account);
}
async function students_username(acc)               { return (await students_find(acc))?.username || null; }
async function students_assign_username(acc, uname) { await _getSB().from('students').update({ username:uname }).eq('account', acc); }
async function students_has_password(uname) {
  const { data } = await _getSB().from('students').select('pw_hash').eq('username', uname).maybeSingle();
  return !!(data?.pw_hash);
}
async function students_set_password(uname, pw) {
  const hash = await _hashPw(pw);
  await _getSB().from('students').update({ pw_hash:hash }).eq('username', uname);
}
async function students_verify_password(uname, pw) {
  const { data } = await _getSB().from('students').select('pw_hash').eq('username', uname).maybeSingle();
  if (!data?.pw_hash) return false;
  return (await _hashPw(pw)) === data.pw_hash;
}
async function students_reset_password(uname) { await _getSB().from('students').update({ pw_hash:null }).eq('username', uname); }
async function students_username_to_name(uname) {
  const { data } = await _getSB().from('students').select('name').eq('username', uname).maybeSingle();
  return data?.name || '—';
}
async function students_get_username_or_create(acc) {
  const s = await students_find(acc);
  if (s?.username) return s.username;
  const uname = await _genUsername('SoporteUcrish');
  await students_assign_username(acc, uname);
  return uname;
}

/* ── ADMIN AUTH ─────────────────────────────────────────── */
async function admin_verify(pw) {
  if (!pw || pw.trim() === '') return false;
  const { data, error } = await _getSB()
    .from('config').select('value').eq('key', 'admin_pw_hash').maybeSingle();
  if (error) { console.error('admin_verify DB error:', error.message); return false; }
  if (!data) {
    // Primera vez: crear hash y comparar
    const hash = await _hashPw(_ADMIN_DEF_PW);
    await _getSB().from('config').upsert({ key:'admin_pw_hash', value:hash }, { onConflict:'key' });
    return pw === _ADMIN_DEF_PW;
  }
  const attempt = await _hashPw(pw);
  console.log('[DEBUG] hash intentado:', attempt.substring(0,16)+'...');
  console.log('[DEBUG] hash guardado: ', data.value.substring(0,16)+'...');
  return attempt === data.value;
}
async function admin_change_pw(pw) {
  const hash = await _hashPw(pw);
  await _getSB().from('config').upsert({ key:'admin_pw_hash', value:hash }, { onConflict:'key' });
}

/* ── ACTIVIDAD ──────────────────────────────────────────── */
async function activity_add(icon, text, actor, category) {
  try {
    await _getSB().from('activity').insert({ icon, text, actor:actor||'—', category:category||'general' });
  } catch(e) { console.warn('activity_add failed:', e); }
}
async function activity_all(limit = 10) {
  const { data } = await _getSB().from('activity').select('*').order('created_at', { ascending:false }).limit(limit);
  return (data || []).map(r => ({ icon:r.icon, text:r.text, actor:r.actor, category:r.category, time:new Date(r.created_at).getTime() }));
}
async function activity_filtered(category, limit = 200) {
  let q = _getSB().from('activity').select('*').order('created_at', { ascending:false }).limit(limit);
  if (category && category !== 'all') q = q.eq('category', category);
  const { data } = await q;
  return (data || []).map(r => ({ icon:r.icon, text:r.text, actor:r.actor, category:r.category, time:new Date(r.created_at).getTime() }));
}

/* ── LEADERBOARD ────────────────────────────────────────── */
async function leaderboard_data(limit = 10) {
  const posts = await posts_all();
  const scores = {};
  for (let pi = 0; pi < posts.length; pi++) {
    for (let ri = 0; ri < (posts[pi].replies || []).length; ri++) {
      const r = posts[pi].replies[ri];
      if (!r.username.startsWith('SoporteUcrish')) continue;
      const n = await likes_count(pi, ri);
      if (!scores[r.username]) scores[r.username] = { likes:0, replies:0 };
      scores[r.username].likes   += n;
      scores[r.username].replies += 1;
    }
  }
  const entries = Object.entries(scores)
    .sort((a,b) => b[1].likes - a[1].likes || b[1].replies - a[1].replies)
    .slice(0, limit);
  return Promise.all(entries.map(async ([username, s]) => ({
    username, likes:s.likes, replies:s.replies,
    name: await students_username_to_name(username)
  })));
}

/* ── ESTADÍSTICAS ───────────────────────────────────────── */
async function stats_global() {
  const posts = await posts_all();
  const studs = await students_all();
  const totalReplies = posts.reduce((s, p) => s + (p.replies||[]).length, 0);
  const { count:totalLikes } = await _getSB().from('likes').select('*', { count:'exact', head:true });
  const closed = posts.filter(p => p.closed).length;
  let sumMin = 0, cntTimed = 0;
  posts.forEach(p => {
    const fr = (p.replies||[]).find(r => r.username.startsWith('SoporteUcrish'));
    if (fr) { sumMin += (new Date(fr.date).getTime() - p.date) / 60000; cntTimed++; }
  });
  const catCounts = {};
  posts.forEach(p => { if (p.category) catCounts[p.category] = (catCounts[p.category]||0) + 1; });
  return {
    totalPosts:posts.length, openPosts:posts.length-closed, closedPosts:closed,
    totalReplies, totalLikes:totalLikes||0, totalStudents:studs.length,
    avgMin: cntTimed > 0 ? (sumMin/cntTimed).toFixed(1) : '—',
    catCounts
  };
}

/* ── EMPRENDEDOR PREVIO EN ESTE DISPOSITIVO ─────────────── */
function emp_device_register(username, postId) {
  const list = _ls('empDevice') || [];
  const ex   = list.find(e => e.username === username);
  if (!ex) list.push({ username, postId, date:Date.now() });
  else { ex.postId = postId; ex.date = Date.now(); }
  _lsSet('empDevice', list);
}
async function emp_device_list() {
  const list = _ls('empDevice') || [];
  const all  = await posts_all();
  return list.filter(e => all.some(p => p.id === e.postId && p.username === e.username));
}
async function emp_device_has_any()  { return (await emp_device_list()).length > 0; }
async function emp_device_verify_key(username, inputKey) {
  const list  = await emp_device_list();
  const entry = list.find(e => e.username === username);
  if (!entry) return { ok:false };
  const valid = await posts_verify_key_by_id(entry.postId, inputKey);
  if (!valid) return { ok:false };
  const all = await posts_all();
  const idx = all.findIndex(p => p.id === entry.postId);
  return { ok:true, username:entry.username, postIdx:idx < 0 ? 0 : idx };
}

/* ── REALTIME ───────────────────────────────────────────── */
function subscribeRealtime(callback) {
  try {
    const sb = _getSB();
    ['posts','activity','likes','students','moderators'].forEach(table => {
      sb.channel('rt_'+table)
        .on('postgres_changes', { event:'*', schema:'public', table }, payload => {
          _isOnline = true; _updateConnectionDot();
          if (typeof callback === 'function') callback(table, payload);
        })
        .subscribe(status => {
          _isOnline = status === 'SUBSCRIBED';
          _updateConnectionDot();
        });
    });
  } catch(e) { console.error('subscribeRealtime error:', e); }
}

/* ── EXPORTAR CSV ───────────────────────────────────────── */
async function export_posts_csv() {
  const posts = await posts_all();
  const hdr = ['#','Usuario','Título','Descripción','Categoría','Estado','Respuestas','Likes','Creado','Cerrado'];
  const rows = await Promise.all(posts.map(async (p, pi) => {
    const tlikes = (await Promise.all((p.replies||[]).map((_,ri) => likes_count(pi,ri)))).reduce((a,b)=>a+b,0);
    const fd = d => d ? new Date(d).toLocaleString('es-HN') : '';
    return [pi+1, p.username,
      `"${(p.title||'').replace(/"/g,'""')}"`,
      `"${(p.desc||'').replace(/"/g,'""').replace(/\n/g,' ')}"`,
      p.category||'', p.closed?'Resuelto':'Abierto',
      (p.replies||[]).length, tlikes, fd(p.date), fd(p.closedAt)
    ].join(',');
  }));
  return [hdr.join(','), ...rows].join('\n');
}
async function export_students_csv() {
  const arr = await students_all();
  return ['Cuenta,Nombre,Usuario asignado,Tiene contraseña',
    ...arr.map(s => [s.account, `"${s.name}"`, s.username||'', s.pw_hash?'Sí':'No'].join(','))
  ].join('\n');
}
async function export_leaderboard_csv() {
  const lb = await leaderboard_data(100);
  return ['Posición,Usuario,Nombre,Likes,Respuestas',
    ...lb.map((e,i) => [i+1, e.username, `"${e.name}"`, e.likes, e.replies].join(','))
  ].join('\n');
}
async function trigger_download_csv_async(type) {
  const map   = { posts:export_posts_csv, students:export_students_csv, leaderboard:export_leaderboard_csv };
  const names = { posts:'posts_feria.csv', students:'alumnos.csv', leaderboard:'leaderboard.csv' };
  trigger_download_csv(await map[type](), 'techhelp_' + names[type]);
}

/* ── INICIALIZACIÓN ─────────────────────────────────────── */
async function initDB() {
  // Verificar conexión
  await checkConnection();
  if (!_isOnline) throw new Error('No se puede conectar a Supabase. Verifica URL y anon key en db.js');

  // Crear hash admin si no existe
  const { data } = await _getSB().from('config').select('value').eq('key','admin_pw_hash').maybeSingle();
  if (!data) {
    const hash = await _hashPw(_ADMIN_DEF_PW);
    await _getSB().from('config').upsert({ key:'admin_pw_hash', value:hash }, { onConflict:'key' });
    console.log('[DB] Hash admin creado. Contraseña por defecto: ucrish2026');
  } else {
    console.log('[DB] Hash admin existente en DB ✓');
  }

  // Cache moderadores
  const { data:mods } = await _getSB().from('moderators').select('username');
  _lsSet('moderators', (mods||[]).map(r => r.username));

  // Ping periódico de conexión cada 30s
  setInterval(checkConnection, 30000);
}

/* ── EXPOSICIÓN PÚBLICA window.DB.* ────────────────────── */
window.DB = {
  CATEGORIES, ADMIN_USER:_ADMIN_USER, MAX_ATTEMPTS:_MAX_ATTEMPTS,
  init: initDB,
  hashPw:_hashPw, hashKey:_hashKey, genKey:_genKey,
  rl_check, rl_fail, rl_clear, rl_dots_html,
  esc,
  session_get, session_set, session_clear,
  session_is_admin, session_is_student, session_is_mod, session_can_moderate,
  mods_all, mods_is, mods_add, mods_remove,
  posts_all, posts_get, posts_create, posts_verify_key,
  posts_close, posts_reopen, posts_set_category, posts_delete,
  emp_device_register, emp_device_list, emp_device_has_any, emp_device_verify_key,
  replies_add, replies_delete,
  likes_get, likes_count, likes_user_liked, likes_toggle,
  students_all, students_find, students_add, students_delete,
  students_username, students_assign_username,
  students_has_password, students_set_password,
  students_verify_password, students_reset_password,
  students_username_to_name, students_get_username_or_create,
  admin_verify, admin_change_pw,
  leaderboard_data, stats_global,
  activity_add, activity_all, activity_filtered,
  export_posts_csv, export_students_csv, export_leaderboard_csv,
  trigger_download_csv, trigger_download_csv_async,
  fmt_date, time_ago, chip_role,
  subscribeRealtime, checkConnection,
};
