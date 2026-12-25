/**
 * BOUA AI — Serveur « BOUA Cloud » (fonction Vercel Edge)
 * ------------------------------------------------------------------
 * - Garde la clé Gemini SECRÈTE côté serveur (variable d'environnement Vercel GEMINI_API_KEY)
 * - Réponses en temps réel (streaming) + recherche Google pour des infos à jour
 * - Accès réservé aux utilisateurs connectés à BOUA AI (jeton Firebase vérifié)
 * - Limite de débit par utilisateur, contrôle de taille, origines autorisées (CORS)
 * - Choisit automatiquement le meilleur modèle Gemini « Flash » disponible
 *
 * Variables d'environnement (Vercel → Settings → Environment Variables) :
 *   GEMINI_API_KEY      (obligatoire) clé créée sur https://aistudio.google.com/apikey
 *   GEMINI_API_KEY_2 … GEMINI_API_KEY_10 (facultatif) clés de secours : si une clé atteint son quota, la suivante prend le relais
 *   GEMINI_API_KEYS     (facultatif)  autres clés, séparées par des virgules
 *   OPENAI_API_KEY      (facultatif)  ChatGPT  — aussi accepté : CHATGPT_API_KEY      | OPENAI_MODEL pour forcer un modèle
 *   ANTHROPIC_API_KEY   (facultatif)  Claude   — aussi accepté : CLAUDE_API_KEY       | CLAUDE_MODEL pour forcer un modèle
 *   DEEPSEEK_API_KEY    (facultatif)  DeepSeek                                     | DEEPSEEK_MODEL pour forcer un modèle
 *   BOUA_CODE_ENGINE    (facultatif)  moteur prioritaire pour sites / applications / code (défaut : claude, sinon Gemini)
 *   BOUA_ENGINE_ORDER   (facultatif)  ordre des moteurs, ex. « gemini,claude,openai,deepseek » (par défaut)
 *   GEMINI_MODEL        (facultatif)  forcer un modèle texte précis
 *   GEMINI_IMAGE_MODEL  (facultatif)  forcer un modèle d'image précis
 *   FIREBASE_PROJECT_ID (facultatif)  par défaut : boui-ia
 *   ALLOWED_ORIGINS     (facultatif)  domaines autorisés en plus, séparés par des virgules
 *   GOOGLE_OAUTH_CLIENT_ID / GOOGLE_OAUTH_CLIENT_SECRET (facultatif) plugin Gmail (adresse de retour : https://<site>/api/chat)
 *   FIREBASE_SERVICE_ACCOUNT (facultatif) clé de service Firebase (JSON) pour les ⚙️ automatisations
 *   CRON_SECRET          (facultatif) secret du déclencheur programmé (GitHub Actions / Vercel Cron)
 *   BOUA_PLUGIN_SECRET  (conseillé)   phrase secrète longue qui chiffre les jetons des plugins (GitHub, Vercel…)
 *   BOUA_ADMIN_EMAILS   (facultatif)  e-mails administrateurs (virgules) : voient le solde DeepSeek et peuvent tester les moteurs dans ⚙️ Paramètres
 */

export const config = { runtime: 'edge' };

const PROJECT_ID = (typeof process !== 'undefined' && process.env.FIREBASE_PROJECT_ID) || 'boui-ia';
const GEMINI_BASE = 'https://generativelanguage.googleapis.com/v1beta';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

const MAX_BODY_BYTES = 4 * 1024 * 1024; // limite Vercel ≈ 4,5 Mo
const MAX_CONTENTS = 200;
const RATE_LIMIT_PER_MIN = 20;

const env = (k) => (typeof process !== 'undefined' && process.env[k]) || '';

/* ---------------- CORS ---------------- */
function allowedOrigin(req) {
  const origin = req.headers.get('origin') || '';
  if (!origin) return '';
  const self = new URL(req.url).origin;
  const extra = env('ALLOWED_ORIGINS')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ok =
    origin === self ||
    origin === 'https://appassets.androidplatform.net' || // application Android BOUA AI
    /^http:\/\/localhost(:\d+)?$/.test(origin) ||
    extra.includes(origin);
  return ok ? origin : '';
}

function corsHeaders(origin) {
  const h = {
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
  if (origin) h['Access-Control-Allow-Origin'] = origin;
  return h;
}

function jsonError(status, message, origin) {
  return new Response(JSON.stringify({ error: { message } }), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders(origin) },
  });
}

/* ---------------- Vérification du jeton Firebase (RS256, sans dépendance) ---------------- */
let jwksCache = { keys: null, exp: 0 };

function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const b64urlJson = (s) => JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));

async function getJwks() {
  if (jwksCache.keys && Date.now() < jwksCache.exp) return jwksCache.keys;
  const res = await fetch(JWKS_URL);
  if (!res.ok) throw new Error('Clés Google indisponibles');
  const data = await res.json();
  const maxAge = Number((res.headers.get('cache-control') || '').match(/max-age=(\d+)/)?.[1] || 3600);
  jwksCache = { keys: data.keys || [], exp: Date.now() + Math.min(maxAge, 21600) * 1000 };
  return jwksCache.keys;
}

export async function verifyFirebaseIdToken(token, projectId = PROJECT_ID, nowSec = Math.floor(Date.now() / 1000), jwksOverride = null) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('Jeton invalide');
  const header = b64urlJson(parts[0]);
  const payload = b64urlJson(parts[1]);
  if (header.alg !== 'RS256' || !header.kid) throw new Error('Jeton invalide');
  if (payload.aud !== projectId) throw new Error('Jeton d’un autre projet');
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) throw new Error('Émetteur invalide');
  if (!payload.sub || typeof payload.sub !== 'string' || payload.sub.length > 128) throw new Error('Utilisateur invalide');
  if (!(payload.exp > nowSec)) throw new Error('Session expirée, reconnectez-vous');
  if (!(payload.iat <= nowSec + 300)) throw new Error('Jeton invalide');

  const keys = jwksOverride || (await getJwks());
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error('Clé de signature inconnue');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    key,
    b64urlToBytes(parts[2]),
    new TextEncoder().encode(parts[0] + '.' + parts[1])
  );
  if (!ok) throw new Error('Signature invalide');
  return payload;
}

/* ---------------- Moteurs sans crédit (mémorisés 20 min pour ne pas les attendre) ---------------- */
const deadEngines = new Map();
const deadWhy = new Map();
const engineDead = (e) => (deadEngines.get(e) || 0) > Date.now();

/* ---------------- Limite de débit (par instance) ---------------- */
const hits = new Map();
function rateLimited(uid, max = RATE_LIMIT_PER_MIN) {
  const now = Date.now();
  const arr = (hits.get(uid) || []).filter((t) => now - t < 60000);
  if (arr.length >= max) {
    hits.set(uid, arr);
    return true;
  }
  arr.push(now);
  hits.set(uid, arr);
  if (hits.size > 5000) hits.clear();
  return false;
}

/* ---------------- Choix automatique du modèle Gemini ---------------- */
let modelCache = { text: [], image: [], video: [], exp: 0 };
// Modèles temporairement écartés (quota nul, retirés…) pour aller directement vers un modèle qui répond
const badModels = new Map(); // nom -> horodatage de fin d'exclusion
// Journal des derniers événements (sans aucun texte des utilisateurs) — visible sur la page de diagnostic
const EVENTS = [];
const logEvent = (ev, info = '') => {
  EVENTS.push({ heure: new Date().toISOString().slice(11, 19), ev, info: String(info).slice(0, 160) });
  if (EVENTS.length > 20) EVENTS.shift();
};
// Modèles qui refusent le réglage de réflexion (thinkingConfig)
const noThinkCfg = new Set();
const isBad = (m) => (badModels.get(m) || 0) > Date.now();
// Dernier modèle ayant répondu : réessayé en premier (réponses plus rapides, moins d'essais inutiles)
const lastGood = { fast: '', quality: '' };
const markBad = (m, ms) => badModels.set(m, Date.now() + ms);

function versionOf(name) {
  const m = name.match(/gemini-(\d+(?:\.\d+)?)/);
  return m ? parseFloat(m[1]) : 0;
}

/**
 * Liste ordonnée des modèles à essayer :
 * 1) Flash stables (du plus récent au plus ancien) → 2) Flash-Lite stables (quotas gratuits plus larges)
 * 3) alias « latest » → 4) versions « preview » (souvent quota gratuit nul)
 */
export function pickModels(models) {
  const gen = models.filter((m) => (m.supportedGenerationMethods || []).includes('generateContent')).map((m) => m.name.replace(/^models\//, ''));
  const notSpecial = (n) => !/(image|tts|audio|live|embedding|vision|thinking|robotics|computer|exp|customtools|-\d{3,}$)/.test(n);
  // Les modèles Gemini 2.x sont retirés par Google (« no longer available to new users »)
  const flash = gen.filter((n) => /^gemini-[\d.]+-flash/.test(n) && notSpecial(n) && versionOf(n) >= 3);
  const byVersion = (a, b) => versionOf(b) - versionOf(a);
  const stable = flash.filter((n) => !/preview/.test(n));
  const text = [
    ...stable.filter((n) => !/lite/.test(n)).sort(byVersion),
    ...stable.filter((n) => /lite/.test(n)).sort(byVersion),
    ...gen.filter((n) => /^gemini-flash(-lite)?-latest$/.test(n)),
    ...flash.filter((n) => /preview/.test(n)).sort(byVersion),
  ];
  const images = gen.filter((n) => /^gemini-[\d.]+-flash.*image/.test(n) && !/tts|audio|live/.test(n) && versionOf(n) >= 3);
  // Vidéo : modèles Veo (méthode predictLongRunning), du plus récent au plus ancien
  const video = models
    .filter((m) => /veo/.test(m.name) && (m.supportedGenerationMethods || []).includes('predictLongRunning'))
    .map((m) => m.name.replace(/^models\//, ''))
    .sort((a, b) => (parseFloat((b.match(/veo-(\d+(?:\.\d+)?)/) || [])[1]) || 0) - (parseFloat((a.match(/veo-(\d+(?:\.\d+)?)/) || [])[1]) || 0));
  const imageList = [...images.filter((n) => !/preview/.test(n)).sort(byVersion), ...images.filter((n) => /preview/.test(n)).sort(byVersion)];
  // Gemini Pro (le plus puissant) : versions stables d'abord, puis « latest », puis les préversions
  const proAll = gen.filter((n) => /^gemini-[\d.]+-pro/.test(n) && notSpecial(n) && versionOf(n) >= 3);
  const pro = [...proAll.filter((n) => !/preview/.test(n)).sort(byVersion), ...gen.filter((n) => n === 'gemini-pro-latest'), ...proAll.filter((n) => /preview/.test(n)).sort(byVersion)];
  return { text: [...new Set(text)], image: imageList, video, pro: [...new Set(pro)] };
}

async function resolveModels(apiKey, force = false) {
  if (!force && modelCache.text.length && Date.now() < modelCache.exp) return modelCache;
  let picked = { text: [], image: [], video: [] };
  try {
    const res = await fetch(`${GEMINI_BASE}/models?pageSize=1000`, { headers: { 'x-goog-api-key': apiKey } });
    if (res.ok) picked = pickModels((await res.json()).models || []);
  } catch (e) {}
  const forcedText = env('GEMINI_MODEL');
  const forcedImage = env('GEMINI_IMAGE_MODEL');
  const text = [...new Set([forcedText, ...picked.text, 'gemini-flash-latest', 'gemini-flash-lite-latest'].filter(Boolean))];
  const image = [...new Set([forcedImage, ...picked.image].filter(Boolean))];
  const pro = [...new Set([env('GEMINI_PRO_MODEL'), ...(picked.pro || [])].filter(Boolean))];
  modelCache = { text, image, video: picked.video || [], pro, exp: Date.now() + 6 * 3600 * 1000 };
  return modelCache;
}

/** Clés Gemini : GEMINI_API_KEY, GEMINI_API_KEY_2 … GEMINI_API_KEY_10, et GEMINI_API_KEYS (séparées par des virgules) */
export function geminiKeys() {
  const names = ['GEMINI_API_KEY', ...Array.from({ length: 9 }, (_, i) => `GEMINI_API_KEY_${i + 2}`)];
  return [...names.map((n) => env(n)), ...env('GEMINI_API_KEYS').split(',')]
    .map((k) => String(k || '').trim())
    .filter((k, i, arr) => k && arr.indexOf(k) === i);
}

/* ---------------- Moteurs supplémentaires : ChatGPT, Claude, DeepSeek ---------------- */
const firstEnv = (...names) => names.map((n) => env(n).trim()).find(Boolean) || '';
export function engineKeys() {
  return {
    openai: firstEnv('OPENAI_API_KEY', 'CHATGPT_API_KEY', 'OPENAI_KEY', 'CHATGPT_KEY'),
    claude: firstEnv('ANTHROPIC_API_KEY', 'CLAUDE_API_KEY', 'ANTHROPIC_KEY', 'CLAUDE_KEY'),
    deepseek: firstEnv('DEEPSEEK_API_KEY', 'DEEPSEEK_KEY'),
  };
}
const ENGINE_LABELS = { gemini: 'Gemini', openai: 'ChatGPT', claude: 'Claude', deepseek: 'DeepSeek', free: 'Image gratuite' };

/** Nom affiché sous la réponse, selon le modèle réellement utilisé */
export function engineLabelFor(engine, model = '') {
  const m = String(model || '').toLowerCase();
  if (engine === 'gemini') return /-pro/.test(m) ? 'Gemini Pro' : 'Gemini';
  if (engine === 'claude') return /opus/.test(m) ? 'Claude Opus' : /haiku/.test(m) ? 'Claude Haiku' : 'Claude';
  if (engine === 'openai') return /-pro$/.test(m) ? 'ChatGPT Pro' : /mini/.test(m) ? 'ChatGPT mini' : 'ChatGPT';
  if (engine === 'deepseek') return /pro/.test(m) ? 'DeepSeek Pro' : /flash/.test(m) ? 'DeepSeek Flash' : 'DeepSeek';
  return ENGINE_LABELS[engine] || engine;
}
const otherModelCache = {}; // moteur -> { model, exp }
export function pickOpenAIModel(ids, kind = 'mini') {
  const re = /^gpt-(\d+(?:\.\d+)?)(-mini)?$/;
  const list = ids.map((id) => ({ id, m: id.match(re) })).filter((x) => x.m);
  if (kind === 'pro') {
    // ChatGPT Pro : la version « pro » la plus récente (le plus puissant, le plus cher)
    const pros = ids.map((id) => ({ id, m: id.match(/^gpt-(\d+(?:\.\d+)?)-pro$/) })).filter((x) => x.m).sort((a, b) => parseFloat(b.m[1]) - parseFloat(a.m[1]));
    if (pros[0]) return pros[0].id;
    kind = 'full';
  }
  if (kind === 'full') {
    // ChatGPT choisi par l'utilisateur : la version standard la plus récente (pas « mini »)
    const std = list.filter((x) => !x.m[2]).sort((a, b) => parseFloat(b.m[1]) - parseFloat(a.m[1]));
    if (std[0]) return std[0].id;
  }
  // Récent + économique : la version « mini » la plus récente, sinon la version standard la plus récente
  list.sort((a, b) => parseFloat(b.m[1]) - parseFloat(a.m[1]) || (b.m[2] ? 1 : 0) - (a.m[2] ? 1 : 0));
  return list[0]?.id || 'gpt-4o-mini';
}
export function pickClaudeModel(models, kind = 'sonnet') {
  // La liste Anthropic est triée du plus récent au plus ancien.
  // 'sonnet' : sites, applications, code (qualité) · 'haiku' : discussion en secours (rapide, moins cher)
  const ids = models.map((m) => m.id || '');
  const sonnet = ids.find((id) => /sonnet/.test(id));
  // 'opus' : le modèle Opus le plus récent du compte (Opus 5.5 ou toute version supérieure dès sa sortie)
  if (kind === 'opus') return ids.find((id) => /opus/.test(id)) || sonnet || ids[0] || 'claude-opus-5-5';
  if (kind === 'haiku') return ids.find((id) => /haiku/.test(id)) || sonnet || ids[0] || 'claude-haiku-4-5';
  return sonnet || ids[0] || 'claude-sonnet-4-5';
}
/** DeepSeek : « pro » (le plus puissant) quand il est choisi, sinon « flash » (rapide, économique) */
export function pickDeepSeekModel(ids, kind = 'flash') {
  const want = kind === 'pro' ? /pro/ : /flash/;
  const cands = ids.filter((id) => /^deepseek/.test(id) && want.test(id) && !/chat|reasoner|coder/.test(id));
  cands.sort((a, b) => b.localeCompare(a, 'en', { numeric: true }));
  return cands[0] || ids.find((id) => /^deepseek-v\d/.test(id)) || (kind === 'pro' ? 'deepseek-v4-pro' : 'deepseek-v4-flash');
}
// Demande de création de site / application / code (en plus du mode « Créateur Web & Android »)
const CODE_TASK_RE = /\b(cr[ée]e[rz]?|g[ée]n[èe]re[rz]?|code[rz]?|programme[rz]?|d[ée]veloppe[rz]?|fais|faire|construi[st]|build|create|make|write)\b[^.?!\n]{0,60}\b(site|application|appli|app|page web|landing|html|css|javascript|typescript|kotlin|pwa|script|fonction|composant|api|jeu|formulaire|tableau de bord|dashboard)\b/i;

const FILE_RE = /(\bexcel\b|\bxlsx?\b|\bcsv\b|\btableur|\bclasseur|\bdocx?\b|\bpptx?\b|powerpoint|fichier (word|pdf|excel|csv)|t[ée]l[ée]charge|hoja de c[áa]lculo|spreadsheet)/i;

async function resolveOtherModel(engine, key, task = 'chat', tier = '') {
  // tier : 'opus' (choisi par l'utilisateur), 'sonnet' (Claude choisi explicitement), sinon automatique
  const kind = engine === 'claude' && tier ? tier : engine === 'claude' && task !== 'code' ? 'haiku' : 'sonnet';
  const forced = engine === 'claude'
    ? kind === 'opus' ? env('CLAUDE_OPUS_MODEL') : (task === 'code' ? env('CLAUDE_CODE_MODEL') : env('CLAUDE_CHAT_MODEL')) || env('CLAUDE_MODEL')
    : ({ pro: { openai: env('OPENAI_PRO_MODEL'), deepseek: env('DEEPSEEK_PRO_MODEL') }, full: { openai: env('OPENAI_FULL_MODEL') } }[tier] || {})[engine] || (!tier || tier === 'mini' || tier === 'flash' ? { openai: env('OPENAI_MODEL'), deepseek: env('DEEPSEEK_MODEL') }[engine] : '');
  if (forced) return forced;
  const cacheKey = engine === 'claude' ? `claude-${kind}` : tier ? `${engine}-${tier}` : engine;
  const c = otherModelCache[cacheKey];
  if (c && Date.now() < c.exp) return c.model;
  let model = { openai: 'gpt-4o-mini', claude: kind === 'opus' ? 'claude-opus-5-5' : kind === 'haiku' ? 'claude-haiku-4-5' : 'claude-sonnet-4-5', deepseek: tier === 'pro' ? 'deepseek-v4-pro' : 'deepseek-v4-flash' }[engine];
  try {
    if (engine === 'deepseek') {
      // Les anciens noms « deepseek-chat / deepseek-reasoner » ont été retirés en juillet 2026
      const r = await fetch('https://api.deepseek.com/models', { headers: { Authorization: `Bearer ${key}` } });
      if (r.ok) model = pickDeepSeekModel(((await r.json()).data || []).map((m) => m.id), tier === 'pro' ? 'pro' : 'flash');
    } else if (engine === 'openai') {
      const r = await fetch('https://api.openai.com/v1/models', { headers: { Authorization: `Bearer ${key}` } });
      if (r.ok) model = pickOpenAIModel(((await r.json()).data || []).map((m) => m.id), tier || 'mini');
    } else if (engine === 'claude') {
      const r = await fetch('https://api.anthropic.com/v1/models?limit=100', { headers: { 'x-api-key': key, 'anthropic-version': '2023-06-01' } });
      if (r.ok) model = pickClaudeModel((await r.json()).data || [], kind);
    }
  } catch (e) {}
  otherModelCache[cacheKey] = { model, exp: Date.now() + 6 * 3600 * 1000 };
  return model;
}

/** Conversation (format Gemini) → format ChatGPT / DeepSeek */
export function toOpenAIMessages(contents, system, vision) {
  const msgs = system ? [{ role: 'system', content: system }] : [];
  for (const c of contents) {
    const role = c.role === 'model' ? 'assistant' : 'user';
    const text = c.parts.filter((p) => typeof p.text === 'string').map((p) => p.text).join('\n') || ' ';
    const imgs = c.parts.filter((p) => p.inlineData);
    if (vision && role === 'user' && imgs.length) {
      msgs.push({ role, content: [{ type: 'text', text }, ...imgs.map((p) => ({ type: 'image_url', image_url: { url: `data:${p.inlineData.mimeType};base64,${p.inlineData.data}` } }))] });
    } else msgs.push({ role, content: text });
  }
  return msgs;
}
/** Conversation (format Gemini) → format Claude */
export function toClaudeMessages(contents, pdfs = []) {
  const out = [];
  for (const c of contents) {
    const role = c.role === 'model' ? 'assistant' : 'user';
    const blocks = [];
    for (const p of c.parts) {
      if (p.inlineData && /^image\/(png|jpeg|gif|webp)$/.test(p.inlineData.mimeType)) blocks.push({ type: 'image', source: { type: 'base64', media_type: p.inlineData.mimeType, data: p.inlineData.data } });
      else if (typeof p.text === 'string' && p.text) blocks.push({ type: 'text', text: p.text });
    }
    if (!blocks.length) blocks.push({ type: 'text', text: ' ' });
    const prev = out[out.length - 1];
    if (prev && prev.role === role) prev.content.push(...blocks); // Claude exige l'alternance des rôles
    else out.push({ role, content: blocks });
  }
  while (out.length && out[0].role !== 'user') out.shift();
  // 📄 PDF lus directement par Claude (texte, tableaux, images, pages scannées) : ajoutés au dernier message
  const last = out[out.length - 1];
  if (pdfs.length && last && last.role === 'user') {
    const names = pdfs.map((d) => `[Fichier ${d.name}]`);
    // Le texte extrait par le navigateur devient inutile : on l'enlève pour ne pas payer deux fois
    last.content = last.content.filter((b) => !(b.type === 'text' && names.some((n) => b.text.trimStart().startsWith(n))));
    last.content.unshift(...pdfs.map((d) => ({ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: d.data }, title: d.name })));
    if (!last.content.some((b) => b.type === 'text')) last.content.push({ type: 'text', text: 'Analyse ce document.' });
  }
  return out;
}

/** PDF envoyés par le site pour Claude : 5 max, ~2,7 Mo au total, vrais PDF uniquement */
export function sanitizePdfs(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  let total = 0;
  for (const d of list.slice(0, 5)) {
    const data = typeof d?.data === 'string' ? d.data.replace(/\s+/g, '') : '';
    if (!data.startsWith('JVBER') || !/^[A-Za-z0-9+/=]+$/.test(data)) continue; // « %PDF » en base64
    if (total + data.length > 3_700_000) break;
    total += data.length;
    out.push({ name: String(d.name || 'document.pdf').replace(/[\[\]\n]/g, ' ').slice(0, 120), data });
  }
  return out;
}

/** Réflexion adaptative : Claude Opus / Sonnet 4.6 et plus récents (pas Haiku) */
export function claudeSupportsAdaptive(model) {
  const m = String(model || '').match(/claude-(opus|sonnet)-(\d+)(?:-(\d+))?/);
  if (!m) return false;
  const major = Number(m[2]), minor = Number(m[3] || 0) > 100 ? 0 : Number(m[3] || 0);
  return major > 4 || (major === 4 && minor >= 6);
}

/* Consommation annoncée par chaque fournisseur → format commun */
export const claudeUsage = (u) => ({ input: u?.input_tokens, cacheRead: u?.cache_read_input_tokens, cacheWrite: u?.cache_creation_input_tokens, output: u?.output_tokens, searches: u?.server_tool_use?.web_search_requests });
export const chatUsage = (u) => { const c = u?.prompt_cache_hit_tokens ?? u?.prompt_tokens_details?.cached_tokens ?? 0; return { input: (u?.prompt_tokens || 0) - c, cacheRead: c, output: u?.completion_tokens }; };
export const geminiUsage = (u) => { const c = u?.cachedContentTokenCount || 0; return { input: (u?.promptTokenCount || 0) + (u?.toolUsePromptTokenCount || 0) - c, cacheRead: c, output: (u?.candidatesTokenCount || 0) + (u?.thoughtsTokenCount || 0) }; };

/** Corps de requête Claude « complet » : réflexion, recherche web, exécution de code, PDF */
export function claudeRequestBody(model, contents, system, opts = {}) {
  const full = opts.full || null;
  const think = Boolean(full?.thinking && claudeSupportsAdaptive(model));
  const tools = [];
  if (full?.webSearch) tools.push({ type: 'web_search_20250305', name: 'web_search', max_uses: 5, user_location: { type: 'approximate', country: 'ES', timezone: 'Europe/Madrid' } });
  if (full?.code) tools.push({ type: 'code_execution_20250825', name: 'code_execution' });
  let sys = system || '';
  if (tools.length) {
    sys += `\n\n[OUTILS DE CLAUDE]${full.webSearch ? '\n- Recherche web : utilise-la pour l’actualité, les prix, les lois, les chiffres récents ou tout ce qui a pu changer ; appuie-toi sur les sources trouvées.' : ''}${full.code ? '\n- Exécution de code : utilise-la pour les calculs exacts et l’analyse de données ; donne les résultats dans ta réponse (texte ou tableau Markdown).\n- Fichiers : si l’utilisateur veut un fichier (Excel, CSV, Word, PDF, PowerPoint, image de graphique), crée-le vraiment avec du code (openpyxl, python-docx, matplotlib…), puis copie-le dans le dossier $OUTPUT_DIR DANS LA MÊME commande bash qui le crée ou le vérifie (exemple : python3 /tmp/creer.py && cp /tmp/budget.xlsx "$OUTPUT_DIR/"). Donne-lui un nom clair sans accent. BOUA affiche alors un bouton « Télécharger » sous ta réponse : n’écris aucun lien ni chemin de fichier, dis simplement que le fichier est prêt et résume son contenu.' : ''}`;
  }
  const maxTokens = think ? Math.min(32000, Math.max(16000, Number(opts.maxTokens) || 16000)) : Math.min(32000, Number(opts.maxTokens) || 16000);
  const messages = toClaudeMessages(contents, opts.pdfs || []);
  // 💶 Cache : la partie qui se répète (consignes + anciens messages) est relue à prix réduit.
  // Ce qui change à chaque question (date, mémoire, extraits) va dans le dernier message pour ne pas casser le cache.
  const cache = { cache_control: { type: 'ephemeral' } };
  const lastMsg = messages[messages.length - 1];
  if (opts.dynamic && lastMsg?.role === 'user') lastMsg.content.push({ type: 'text', text: `[CONTEXTE FOURNI PAR L’APPLICATION BOUA POUR CETTE RÉPONSE]\n${opts.dynamic}` });
  else if (opts.dynamic) sys += `\n\n${opts.dynamic}`;
  if (messages.length >= 3) {
    const before = messages[messages.length - 2].content;
    const b = before[before.length - 1];
    if (b?.type === 'text' && b.text.trim()) before[before.length - 1] = { ...b, ...cache };
  }
  if (opts.continuation?.length) messages.push({ role: 'assistant', content: opts.continuation });
  return {
    model,
    system: sys.trim() ? [{ type: 'text', text: sys, ...cache }] : undefined,
    messages,
    max_tokens: maxTokens,
    stream: true,
    ...(opts.container ? { container: opts.container } : {}),
    ...(think ? { thinking: { type: 'adaptive' } } : {}),
    ...(tools.length ? { tools } : {}),
  };
}

/** Lance un moteur non-Gemini en streaming ; renvoie la réponse HTTP */
async function callOtherEngine(engine, key, model, contents, system, opts) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 25000);
  try {
    if (engine === 'claude') {
      return await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify(claudeRequestBody(model, contents, system, opts)),
        signal: ctrl.signal,
      });
    }
    if (engine === 'openai' && opts.full) {
      return await fetch('https://api.openai.com/v1/responses', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
        body: JSON.stringify(openaiResponsesBody(model, contents, system, opts)),
        signal: ctrl.signal,
      });
    }
    const url = engine === 'openai' ? 'https://api.openai.com/v1/chat/completions' : 'https://api.deepseek.com/chat/completions';
    // DeepSeek : réflexion activée quand il est choisi, désactivée en secours (plus rapide)
    const ds = engine === 'deepseek' && !opts.plainDeepSeek ? (opts.full ? { thinking: { type: 'enabled' }, reasoning_effort: 'high' } : { thinking: { type: 'disabled' } }) : {};
    return await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
      body: JSON.stringify({ model, messages: toOpenAIMessages(contents, system, engine === 'openai'), stream: true, stream_options: { include_usage: true }, ...ds }),
      signal: ctrl.signal,
    });
  } catch (e) {
    if (e.name === 'AbortError') return new Response(JSON.stringify({ error: { message: `${ENGINE_LABELS[engine]} trop lent (délai dépassé)` } }), { status: 504 });
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/** Extrait le texte d'un événement de flux ChatGPT / DeepSeek / Claude */
export function otherStreamText(engine, json) {
  if (engine === 'claude') return json?.type === 'content_block_delta' && json.delta?.type === 'text_delta' ? json.delta.text || '' : '';
  return json?.choices?.[0]?.delta?.content || '';
}

/** ChatGPT « complet » (API Responses) : réflexion, recherche web, exécution de code, PDF */
export function openaiResponsesBody(model, contents, system, opts = {}) {
  const input = [];
  for (const c of contents) {
    const role = c.role === 'model' ? 'assistant' : 'user';
    const text = c.parts.filter((p) => typeof p.text === 'string').map((p) => p.text).join('\n') || ' ';
    if (role === 'assistant') { input.push({ role, content: text }); continue; }
    const content = [{ type: 'input_text', text }];
    for (const p of c.parts) if (p.inlineData && /^image\//.test(p.inlineData.mimeType)) content.push({ type: 'input_image', image_url: `data:${p.inlineData.mimeType};base64,${p.inlineData.data}` });
    input.push({ role, content });
  }
  const last = input[input.length - 1];
  if ((opts.pdfs || []).length && last?.role === 'user') {
    const names = opts.pdfs.map((d) => `[Fichier ${d.name}]`);
    const t = last.content[0];
    // Texte extrait par le navigateur retiré : ChatGPT lit le PDF lui-même
    t.text = t.text.split(/\n(?=\[Fichier )/).filter((seg) => !names.some((n) => seg.trimStart().startsWith(n))).join('\n') || 'Analyse ce document.';
    last.content.push(...opts.pdfs.map((d) => ({ type: 'input_file', filename: d.name, file_data: `data:application/pdf;base64,${d.data}` })));
  }
  const tools = [];
  if (opts.full?.webSearch) tools.push({ type: 'web_search', user_location: { type: 'approximate', country: 'ES', timezone: 'Europe/Madrid' } });
  if (opts.full?.code) tools.push({ type: 'code_interpreter', container: { type: 'auto' } });
  return {
    model,
    instructions: (system || '') + (opts.full?.code ? '\n\n[OUTILS] Exécution de code : donne les résultats dans ta réponse (texte ou tableau Markdown) ; les fichiers créés ne peuvent pas être transmis.' : ''),
    input,
    stream: true,
    store: false,
    ...(opts.full?.thinking && /^(gpt-[5-9]|o\d)/.test(model) ? { reasoning: { effort: 'medium' } } : {}),
    ...(tools.length ? { tools } : {}),
    ...(opts.maxTokens ? { max_output_tokens: Math.min(64000, Math.max(16000, Number(opts.maxTokens))) } : {}),
  };
}

/** Flux ChatGPT (API Responses) → format Gemini attendu par le site */
export async function streamOpenAIResponses(res, { send }) {
  const sources = new Set();
  let gotText = false;
  let error = '';
  const progress = (t) => send(`data: ${JSON.stringify({ boua: { progress: t, raw: true } })}\n\n`);
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  let usage = null;
  let searches = 0;
  const said = new Set();
  const once = async (k, t) => { if (!said.has(k) && !gotText) { said.add(k); await progress(t); } };
  const handle = async (line) => {
    const l = line.replace(/\r$/, '');
    if (!l.startsWith('data:')) return;
    const d = l.slice(5).trim();
    if (!d || d === '[DONE]') return;
    let j;
    try { j = JSON.parse(d); } catch (e) { return; }
    const t = j.type || '';
    if (t === 'error' || t === 'response.failed') { error = j.message || j.error?.message || j.response?.error?.message || 'Erreur'; return; }
    if (t === 'response.completed' || t === 'response.incomplete') { const u = j.response?.usage; const c = u?.input_tokens_details?.cached_tokens || 0; usage = { input: (u?.input_tokens || 0) - c, cacheRead: c, output: u?.output_tokens || 0 }; }
    if (t === 'response.web_search_call.completed') searches++;
    if (t === 'response.output_text.delta' && j.delta) {
      gotText = true;
      await send(`data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: j.delta }] } }] })}\n\n`);
    } else if (t.startsWith('response.reasoning')) await once('r', '💭 ChatGPT réfléchit…');
    else if (t.startsWith('response.web_search_call')) await once('w', '🔎 ChatGPT cherche sur internet…');
    else if (t.startsWith('response.code_interpreter_call')) await once('c', '⚙️ ChatGPT exécute du code…');
    else if (t === 'response.output_text.annotation.added' && j.annotation?.url && !sources.has(j.annotation.url)) {
      sources.add(j.annotation.url);
      await send(`data: ${JSON.stringify({ candidates: [{ groundingMetadata: { groundingChunks: [{ web: { uri: j.annotation.url, title: String(j.annotation.title || j.annotation.url).slice(0, 300) } }] } }] })}\n\n`);
    }
  };
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      await handle(buf.slice(0, i));
      buf = buf.slice(i + 1);
    }
  }
  if (buf) await handle(buf);
  return { gotText, error, usage: usage ? { ...usage, searches } : null };
}

/** Gemini choisi : les PDF d'origine sont lus directement (le texte extrait est retiré) */
export function geminiContentsWithPdfs(contents, pdfs) {
  if (!pdfs?.length) return contents;
  const out = JSON.parse(JSON.stringify(contents));
  const last = [...out].reverse().find((c) => c.role === 'user');
  if (!last) return contents;
  const names = pdfs.map((d) => `[Fichier ${d.name}]`);
  last.parts = last.parts.filter((p) => !(typeof p.text === 'string' && names.some((n) => p.text.trimStart().startsWith(n))));
  last.parts.push(...pdfs.map((d) => ({ inlineData: { mimeType: 'application/pdf', data: d.data } })));
  return out;
}

/**
 * Flux Claude → format Gemini attendu par le site.
 * Gère le texte, la réflexion, la recherche web (sources), l'exécution de code
 * et les pauses des longues tâches (« pause_turn » → on relance pour continuer).
 */
export async function streamClaude(res, { send, again }) {
  const sources = new Set();
  let gotText = false;
  let error = '';
  let r = res;
  let continuation = [];
  let container = '';
  const usage = { input: 0, cacheRead: 0, cacheWrite: 0, output: 0, searches: 0 };
  const files = [];
  const progress = (t) => send(`data: ${JSON.stringify({ boua: { progress: t, raw: true } })}\n\n`);
  const addSources = async (list, query) => {
    const chunks = [];
    for (const it of list || []) {
      const uri = it?.url || it?.uri;
      if (!uri || !/^https?:\/\//i.test(uri) || sources.has(uri)) continue;
      sources.add(uri);
      chunks.push({ web: { uri, title: String(it.title || uri).slice(0, 300) } });
    }
    if (chunks.length || query) await send(`data: ${JSON.stringify({ candidates: [{ groundingMetadata: { groundingChunks: chunks, webSearchQueries: query ? [query] : [] } }] })}\n\n`);
  };
  for (let round = 0; round < 4; round++) {
    const blocks = [];
    let paused = false;
    let seen = {}; // consommation de ce tour (Anthropic envoie des totaux cumulés)
    const see = (u) => { for (const [k, v] of Object.entries(claudeUsage(u))) if (Number(v) > (seen[k] || 0)) seen[k] = Number(v); };
    const reader = r.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    const handle = async (line) => {
      const l = line.replace(/\r$/, '');
      if (!l.startsWith('data:')) return;
      const d = l.slice(5).trim();
      if (!d || d === '[DONE]') return;
      let j;
      try { j = JSON.parse(d); } catch (e) { return; }
      if (j?.type === 'error' || j?.error) { error = j.error?.message || 'Erreur'; return; }
      if (j.type === 'message_start') { see(j.message?.usage); container = j.message?.container?.id || container; return; }
      if (j.type === 'message_delta') { see(j.usage); container = j.delta?.container?.id || container; }
      if (j.type === 'content_block_start') {
        const b = JSON.parse(JSON.stringify(j.content_block || {}));
        if (b.type === 'server_tool_use') b._json = '';
        blocks[j.index] = b;
        if (b.type === 'thinking' && !gotText) await progress('💭 Claude réfléchit…');
        if (b.type === 'server_tool_use' && b.name !== 'web_search' && !gotText) await progress('⚙️ Claude exécute du code…');
        if (b.type === 'web_search_tool_result' && Array.isArray(b.content)) await addSources(b.content);
        if (b.type === 'bash_code_execution_tool_result' && Array.isArray(b.content?.content)) for (const f of b.content.content) if (/^file_[\w-]+$/.test(f?.file_id || '') && !files.includes(f.file_id)) files.push(f.file_id);
        return;
      }
      if (j.type === 'content_block_delta') {
        const b = blocks[j.index];
        const dl = j.delta || {};
        if (dl.type === 'text_delta') {
          if (b) b.text = (b.text || '') + (dl.text || '');
          if (dl.text) {
            gotText = true;
            await send(`data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: dl.text }] } }] })}\n\n`);
          }
        } else if (dl.type === 'thinking_delta' && b) b.thinking = (b.thinking || '') + (dl.thinking || '');
        else if (dl.type === 'signature_delta' && b) b.signature = dl.signature;
        else if (dl.type === 'input_json_delta' && b) b._json += dl.partial_json || '';
        else if (dl.type === 'citations_delta' && b) {
          (b.citations = b.citations || []).push(dl.citation);
          if (dl.citation?.url) await addSources([dl.citation]);
        }
        return;
      }
      if (j.type === 'content_block_stop') {
        const b = blocks[j.index];
        if (b?.type === 'server_tool_use') {
          try { b.input = b._json ? JSON.parse(b._json) : b.input || {}; } catch (e) { b.input = {}; }
          delete b._json;
          if (b.name === 'web_search' && b.input?.query) {
            await addSources([], String(b.input.query).slice(0, 200));
            if (!gotText) await progress(`🔎 Claude cherche sur internet : « ${String(b.input.query).slice(0, 120)} »`);
          }
        }
        return;
      }
      if (j.type === 'message_delta' && j.delta?.stop_reason === 'pause_turn') paused = true;
    };
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        await handle(buf.slice(0, i));
        buf = buf.slice(i + 1);
      }
    }
    if (buf) await handle(buf);
    for (const k of Object.keys(usage)) usage[k] += seen[k] || 0;
    if (!paused || error || !again) break;
    // Longue tâche mise en pause par Anthropic : on renvoie le début de la réponse pour qu'il continue
    continuation = continuation.concat(blocks.filter(Boolean).map((b) => { const c = { ...b }; delete c._json; return c; }));
    const next = await again(continuation, container);
    if (!next.ok) { error = `Suite interrompue (HTTP ${next.status})`; break; }
    r = next;
  }
  return { gotText, error, usage, files };
}

/** 📎 Fichiers créés par Claude → boutons « Télécharger » : jeton chiffré, valable 30 jours, lié au compte */
async function claudeFileCards(ids, key, user) {
  const out = [];
  for (const id of ids.slice(-6)) {
    try {
      const r = await timedFetch(`https://api.anthropic.com/v1/files/${id}`, 10000, { headers: { 'x-api-key': key, 'anthropic-version': '2023-06-01' } });
      if (!r.ok) continue;
      const f = await r.json();
      const name = (String(f.filename || 'fichier').split(/[\\/]/).pop().replace(/[<>:"|?*\x00-\x1f]/g, '').trim() || 'fichier').slice(0, 100);
      const card = { name, size: Number(f.size_bytes) || 0, mime: String(f.mime_type || 'application/octet-stream').slice(0, 100), token: await sealPlugin({ p: 'claude-file', id, u: user.sub, exp: Date.now() + 30 * 86400000 }) };
      const same = out.findIndex((x) => x.name === name); // nouvelle version du même fichier : on garde la dernière
      if (same >= 0) out.splice(same, 1);
      out.push(card);
    } catch (e) {}
  }
  return out;
}

/* ---------------- Recherche web propre à BOUA Cloud (Google Actualités, gratuit, sans clé) ---------------- */
const NEWS_LOCALES = { fr: ['fr', 'FR'], es: ['es', 'ES'], en: ['en', 'US'], ar: ['ar', 'EG'] };

function decodeXml(str) {
  return String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .trim();
}

export function parseNewsRss(xml, max = 8) {
  const items = [];
  const re = /<item>([\s\S]*?)<\/item>/g;
  let m;
  while ((m = re.exec(xml)) && items.length < max) {
    const block = m[1];
    const pick = (tag) => decodeXml((block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`)) || [])[1]);
    const link = pick('link');
    if (!/^https?:\/\//.test(link)) continue;
    const date = new Date(pick('pubDate'));
    items.push({
      title: pick('title').slice(0, 300),
      uri: link.slice(0, 2000),
      source: pick('source').slice(0, 120),
      date: isNaN(date) ? '' : date.toISOString().slice(0, 10),
    });
  }
  return items;
}

export function searchKeywords(query) {
  const STOP = /^(quand|quel|quelle|quels|quelles|qui|que|quoi|comment|pourquoi|où|est|sont|ce|c|qu|les|le|la|l|des|de|du|d|un|une|en|à|au|aux|et|ou|pour|sur|dans|me|moi|dis|donne|peux|tu|vous|est-ce|explique|explique-moi|expliquer|parle|parle-moi|raconte|résume|donne-moi|dis-moi|peux-tu|actuelle|actuel|actuels|actuelles|actuellement|aujourd'hui|aujourd’hui|maintenant|stp|svp|merci|bonjour|salut|nous|situation|cuándo|qué|quién|cómo|dónde|son|es|el|los|las|del|y|para|por|dime|explícame|actual|hoy|ahora|when|what|who|how|where|is|are|the|of|in|on|for|and|tell|explain|current|currently|latest|today|now|please|a|an|pourquoi|ne|pas|n|arrive|arrives|arrivez|arrivent|donner|donnes|donnez|dire|dit|savoir|sais|connais|connaître|exacte|exact|exactement|précise|précisément|vraiment|réponds|répondre|trouve|trouver|cherche|chercher|ia|boua|pourrais|voudrais|veux|aimerais|sur|svp|stp)$/i;
  const words = String(query || '').replace(/\b[ldjmnstc]['’]/gi, ' ').replace(/[?!¿¡.,;:«»"()]/g, ' ').split(/\s+/).filter((w) => w && !STOP.test(w));
  return (words.length ? words.join(' ') : String(query || '')).trim().slice(0, 150);
}

async function searchNews(query, lang) {
  const [hl, gl] = NEWS_LOCALES[lang] || NEWS_LOCALES.fr;
  // Mots-clés uniquement : « Quand sont les élections générales en Espagne ? » → « élections générales Espagne »
  const STOP = /^(quand|quel|quelle|quels|quelles|qui|que|quoi|comment|pourquoi|où|est|sont|ce|c|qu|les|le|la|l|des|de|du|d|un|une|en|à|au|aux|et|ou|pour|sur|dans|me|moi|dis|donne|peux|tu|vous|est-ce|cuándo|cuando|qué|que|quién|cómo|dónde|son|es|el|los|las|del|de|y|en|para|por|me|dime|when|what|who|how|where|is|are|the|of|in|on|for|and|tell|me|a|an|explique|explique-moi|expliquer|explique-nous|parle|parle-moi|parlez|raconte|raconte-moi|résume|résume-moi|donne-moi|dis-moi|peux-tu|pouvez-vous|actuelle|actuel|actuels|actuelles|actuellement|aujourd'hui|aujourd’hui|maintenant|stp|svp|merci|bonjour|salut|nous|explícame|explica|háblame|actual|hoy|ahora|explain|current|currently|latest|today|now|please|pourquoi|ne|pas|n|arrive|arrives|arrivez|arrivent|donner|donnes|donnez|dire|dit|savoir|sais|connais|connaître|exacte|exact|exactement|précise|précisément|vraiment|réponds|répondre|trouve|trouver|cherche|chercher|ia|boua|pourrais|voudrais|veux|aimerais|sur|svp|stp)$/i;
  const words = String(query || '')
    .replace(/\b[ldjmnstc]['’]/gi, ' ')
    .replace(/[?!¿¡.,;:«»"()]/g, ' ')
    .split(/\s+/)
    .filter((w) => w && !STOP.test(w));
  const q = (words.length >= 2 ? words.join(' ') : String(query || '')).replace(/\s+/g, ' ').trim().slice(0, 200);
  if (!q) return [];
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 6000);
  try {
    const get = async (qq) => {
      const url = `https://news.google.com/rss/search?q=${encodeURIComponent(qq)}&hl=${hl}&gl=${gl}&ceid=${gl}:${hl}`;
      const res = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0 (BOUA Cloud)' }, signal: ctrl.signal });
      return res.ok ? parseNewsRss(await res.text()) : [];
    };
    // Les articles des 30 derniers jours passent en premier (évite qu'un vieil article donne une date dépassée)
    const [recent, all] = await Promise.all([get(q + ' when:30d').catch(() => []), get(q).catch(() => [])]);
    const seenT = new Set();
    let out = [...recent, ...all].filter((r) => {
      const k = (r.title || '').toLowerCase().slice(0, 80);
      if (seenT.has(k)) return false;
      seenT.add(k);
      return true;
    });
    out.sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
    out = out.slice(0, 10);
    // Trop précis ? on réessaie avec les noms propres / mots principaux (« situation Mali » → « Mali »)
    if (!out.length && words.length > 1) {
      const proper = words.filter((w) => /^[A-ZÀ-Ý]/.test(w) && w.length > 2);
      const q2 = (proper.length ? proper : words.slice(-2)).join(' ');
      if (q2 && q2 !== q) out = await get(q2);
    }
    return out;
  } catch (e) {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

/** Résultats web (DuckDuckGo, version HTML sans clé) — au mieux, ignoré en cas d'échec */
export function parseDuckHtml(html, max = 6) {
  const out = [];
  const re = /<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>[\s\S]*?class="result__snippet"[^>]*>([\s\S]*?)<\/a>/g;
  let m;
  while ((m = re.exec(html)) && out.length < max) {
    let href = decodeXml(m[1]);
    const u = href.match(/[?&]uddg=([^&]+)/);
    if (u) href = decodeURIComponent(u[1]);
    if (href.startsWith('//')) href = 'https:' + href;
    if (!/^https?:\/\//.test(href) || /duckduckgo\.com\/y\.js/.test(href)) continue;
    out.push({ title: decodeXml(m[2]).slice(0, 300), uri: href.slice(0, 2000), snippet: decodeXml(m[3]).slice(0, 500), source: new URL(href).hostname.replace(/^www\./, '') });
  }
  return out;
}

async function timedFetch(url, ms, init = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(t);
  }
}

/* =====================================================================================
 * 🔌 PLUGINS : GitHub, Vercel, Supabase, Netlify
 * - L'utilisateur crée un jeton sur le site du service et le colle UNE fois dans BOUA.
 * - Le serveur le vérifie, puis le renvoie CHIFFRÉ (AES-GCM) et lié au compte BOUA :
 *   le navigateur ne garde jamais le jeton en clair, et le paquet chiffré est inutilisable
 *   par un autre compte. Clé de chiffrement : BOUA_PLUGIN_SECRET (sinon dérivée des clés serveur).
 * - Toute action qui écrit (publier, déployer, SQL de modification) exige confirm:true.
 * ===================================================================================== */
const PLUGIN_IDS = ['github', 'vercel', 'supabase', 'netlify', 'gmail', 'facebook', 'youtube'];
const bytesToB64 = (bytes) => { let s = ''; const a = new Uint8Array(bytes); for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode(...a.subarray(i, i + 0x8000)); return btoa(s); };
const b64ToBytes = (str) => { const t = String(str).replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/'); const s = atob(t + '='.repeat((4 - (t.length % 4)) % 4)); const a = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; };
const b64u = { enc: (bytes) => bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), dec: b64ToBytes };
const utf8ToB64 = (txt) => bytesToB64(new TextEncoder().encode(String(txt)));
async function pluginKey() {
  const secret = env('BOUA_PLUGIN_SECRET') || ('derive:' + (env('GEMINI_API_KEY') || env('GOOGLE_API_KEY') || env('FIREBASE_PROJECT_ID') || 'boua'));
  const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('boua-plugins-v1|' + secret));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function sealPlugin(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await pluginKey(), new TextEncoder().encode(JSON.stringify(obj)));
  const out = new Uint8Array(12 + ct.byteLength); out.set(iv); out.set(new Uint8Array(ct), 12);
  return b64u.enc(out);
}
async function openPlugin(blob) {
  try {
    const a = b64u.dec(blob);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.slice(0, 12) }, await pluginKey(), a.slice(12));
    return JSON.parse(new TextDecoder().decode(pt));
  } catch (e) { return null; }
}
const cleanName = (s, def = 'boua-projet') => (String(s || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9._-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').slice(0, 80) || def);
const cleanPath = (p) => String(p || '').replace(/\\/g, '/').split('/').filter((x) => x && x !== '.' && x !== '..').join('/').replace(/[<>:"|?*\x00-\x1f]/g, '').slice(0, 180);
function cleanFiles(files) {
  if (!Array.isArray(files) || !files.length) throw new Error('Aucun fichier à envoyer.');
  if (files.length > 200) throw new Error('Trop de fichiers (200 maximum).');
  const out = []; const seen = new Set(); let total = 0;
  for (const f of files) {
    const path = cleanPath(f.path);
    if (!path || seen.has(path)) continue;
    seen.add(path);
    const content = typeof f.content === 'string' ? f.content : '';
    total += content.length;
    out.push({ path, content, base64: Boolean(f.base64) });
  }
  if (total > 3_500_000) throw new Error('Projet trop lourd pour un envoi direct (3,5 Mo maximum).');
  if (!out.length) throw new Error('Aucun fichier valide.');
  return out;
}
const fileB64 = (f) => (f.base64 ? f.content : utf8ToB64(f.content));

async function apiCall(base, token, path, { method = 'GET', body, headers = {}, raw, ms = 20000, auth = 'Bearer' } = {}) {
  const r = await timedFetch(base + path, ms, {
    method,
    headers: { Authorization: `${auth} ${token}`, Accept: 'application/json', 'User-Agent': 'BOUA-AI', ...(body && !raw ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: raw || (body ? JSON.stringify(body) : undefined),
  });
  let data = null;
  const txt = await r.text();
  try { data = txt ? JSON.parse(txt) : null; } catch (e) { data = txt; }
  if (!r.ok) {
    const msg = (data && (data.message || data.error?.message || data.error || data.msg)) || `erreur ${r.status}`;
    const e = new Error(r.status === 401 ? 'Jeton refusé ou expiré : reconnectez le plugin.' : r.status === 403 ? `Accès refusé (droits du jeton insuffisants) : ${msg}` : String(typeof msg === 'string' ? msg : JSON.stringify(msg)).slice(0, 300));
    e.status = r.status;
    throw e;
  }
  return data;
}
const GH = (t, p, o) => apiCall('https://api.github.com', t, p, { ...o, headers: { 'X-GitHub-Api-Version': '2022-11-28', ...(o?.headers || {}) } });
const VC = (t, p, o) => apiCall('https://api.vercel.com', t, p, o);
const SB = (t, p, o) => apiCall('https://api.supabase.com', t, p, o);
const NL = (t, p, o) => apiCall('https://api.netlify.com/api/v1', t, p, o);

async function pluginWhoAmI(plugin, token) {
  if (plugin === 'github') { const u = await GH(token, '/user'); return { account: u.login, name: u.name || u.login }; }
  if (plugin === 'vercel') { const u = await VC(token, '/v2/user'); return { account: u.user?.username || u.user?.email || 'compte Vercel', name: u.user?.name || '' }; }
  if (plugin === 'supabase') { const p = await SB(token, '/v1/projects'); return { account: `${(p || []).length} projet(s)`, name: '' }; }
  if (plugin === 'netlify') { const u = await NL(token, '/user'); return { account: u.email || u.full_name || 'compte Netlify', name: u.full_name || '' }; }
  throw new Error('Plugin inconnu.');
}

async function githubPublish(token, login, a) {
  const repo = cleanName(a.repo);
  const files = cleanFiles(a.files);
  const dest = String(a.owner || login).replace(/[^A-Za-z0-9-]/g, '').slice(0, 39) || login;
  let info;
  let created = false;
  try { info = await GH(token, `/repos/${dest}/${repo}`); } catch (e) {
    if (e.status !== 404) throw e;
    const body = { name: repo, private: a.private !== false, auto_init: true, description: String(a.description || 'Créé avec BOUA AI').slice(0, 300) };
    info = await GH(token, dest.toLowerCase() === String(login).toLowerCase() ? '/user/repos' : `/orgs/${dest}/repos`, { method: 'POST', body });
    created = true;
  }
  const owner = info.owner?.login || dest;
  const branch = info.default_branch || 'main';
  let ref = null;
  for (let i = 0; i < 6 && !ref; i++) {
    try { ref = await GH(token, `/repos/${owner}/${repo}/git/ref/heads/${branch}`); } catch (e) { if (e.status !== 404 && e.status !== 409) throw e; await new Promise((r) => setTimeout(r, 800)); }
  }
  if (!ref) throw new Error('Le dépôt est vide et GitHub ne l’a pas encore initialisé : réessayez dans quelques secondes.');
  const parent = ref.object.sha;
  const baseCommit = await GH(token, `/repos/${owner}/${repo}/git/commits/${parent}`);
  const entries = [];
  for (let i = 0; i < files.length; i += 6) {
    const part = await Promise.all(files.slice(i, i + 6).map(async (f) => {
      const b = await GH(token, `/repos/${owner}/${repo}/git/blobs`, { method: 'POST', body: { content: fileB64(f), encoding: 'base64' } });
      return { path: f.path, mode: '100644', type: 'blob', sha: b.sha };
    }));
    entries.push(...part);
  }
  const tree = await GH(token, `/repos/${owner}/${repo}/git/trees`, { method: 'POST', body: { base_tree: baseCommit.tree.sha, tree: entries } });
  const commit = await GH(token, `/repos/${owner}/${repo}/git/commits`, { method: 'POST', body: { message: String(a.message || 'Publication depuis BOUA AI').slice(0, 200), tree: tree.sha, parents: [parent] } });
  await GH(token, `/repos/${owner}/${repo}/git/refs/heads/${branch}`, { method: 'PATCH', body: { sha: commit.sha } });
  return { ok: true, created, repo: `${owner}/${repo}`, url: info.html_url || `https://github.com/${owner}/${repo}`, files: entries.length, message: `${created ? 'Dépôt créé' : 'Dépôt mis à jour'} : ${owner}/${repo} (${entries.length} fichier(s)).` };
}

const vTeam = (a, sep = '&') => (a && a.teamId ? `${sep}teamId=${encodeURIComponent(String(a.teamId).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 60))}` : '');
async function vercelDeploy(token, a) {
  const name = cleanName(a.name);
  const files = cleanFiles(a.files);
  const d = await VC(token, `/v13/deployments?skipAutoDetectionConfirmation=1${vTeam(a)}`, {
    method: 'POST', ms: 45000,
    body: { name, target: 'production', files: files.map((f) => ({ file: f.path, data: fileB64(f), encoding: 'base64' })), projectSettings: { framework: null } },
  });
  return { ok: true, id: d.id, state: d.readyState || d.status, url: d.url ? `https://${d.url}` : '', siteUrl: `https://${name}.vercel.app`, inspect: d.inspectorUrl || '', message: `Déploiement Vercel lancé pour « ${name} ».` };
}

async function netlifyDeploy(token, a) {
  const name = cleanName(a.name);
  if (!a.zip || typeof a.zip !== 'string') throw new Error('Archive ZIP manquante.');
  const zip = b64ToBytes(a.zip);
  if (zip.length > 3_500_000) throw new Error('Projet trop lourd (3,5 Mo maximum).');
  const sites = await NL(token, `/sites?name=${encodeURIComponent(name)}&per_page=20`);
  let site = (sites || []).find((s) => s.name === name);
  if (!site) site = await NL(token, '/sites', { method: 'POST', body: { name } });
  const dep = await NL(token, `/sites/${site.id}/deploys`, { method: 'POST', raw: zip, headers: { 'Content-Type': 'application/zip' }, ms: 45000 });
  return { ok: true, id: dep.id, state: dep.state, url: site.ssl_url || site.url, admin: site.admin_url, message: `Site Netlify « ${site.name} » envoyé.` };
}

const SQL_READONLY = (q) => /^\s*(select|with|show|explain)\b/i.test(q) && !/\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|comment)\b/i.test(q);

async function runPluginAction(plugin, token, account, action, a, origin = '') {
  const needConfirm = () => { if (a.confirm !== true) { const e = new Error('Confirmation requise.'); e.status = 428; throw e; } };
  if (plugin === 'gmail') return gmailAction(token, account, action, a, needConfirm);
  if (plugin === 'facebook') return facebookAction(token, account, action, a, needConfirm);
  if (plugin === 'youtube') return youtubeAction(token, account, action, a, needConfirm, origin);
  if (plugin === 'github') {
    if (action === 'repos') {
      const r = await GH(token, '/user/repos?sort=updated&per_page=30');
      return { ok: true, items: r.map((x) => ({ name: x.full_name, url: x.html_url, private: x.private, updated: x.updated_at, description: x.description || '' })) };
    }
    if (action === 'read') {
      const repo = String(a.repo || '').replace(/[^A-Za-z0-9._/-]/g, '').slice(0, 140);
      const path = cleanPath(a.path).split('/').map(encodeURIComponent).join('/');
      const f = await GH(token, `/repos/${repo.includes('/') ? repo : account + '/' + repo}/contents/${path}`);
      if (Array.isArray(f)) return { ok: true, items: f.map((x) => ({ name: x.path, type: x.type, url: x.html_url })) };
      const txt = f.encoding === 'base64' ? new TextDecoder().decode(b64ToBytes(f.content)) : '';
      return { ok: true, path: f.path, url: f.html_url, content: txt.slice(0, 200000) };
    }
    if (action === 'orgs') {
      const r = await GH(token, '/user/orgs?per_page=50');
      return { ok: true, account, items: [{ name: account, personal: true }, ...(r || []).map((o) => ({ name: o.login }))] };
    }
    if (action === 'publish') { needConfirm(); return githubPublish(token, account, a); }
  }
  if (plugin === 'vercel') {
    if (action === 'projects') {
      const r = await VC(token, `/v9/projects?limit=30${vTeam(a)}`);
      return { ok: true, items: (r.projects || []).map((p) => ({ name: p.name, url: `https://${p.name}.vercel.app`, updated: p.updatedAt ? new Date(p.updatedAt).toISOString() : '', framework: p.framework || '' })) };
    }
    if (action === 'deployments') {
      const r = await VC(token, `/v6/deployments?limit=15${vTeam(a)}`);
      return { ok: true, items: (r.deployments || []).map((d) => ({ name: d.name, url: `https://${d.url}`, state: d.state || d.readyState, created: d.created ? new Date(d.created).toISOString() : '' })) };
    }
    if (action === 'status') {
      const d = await VC(token, `/v13/deployments/${encodeURIComponent(String(a.id || ''))}${vTeam(a, '?')}`);
      return { ok: true, state: d.readyState || d.status, url: d.url ? `https://${d.url}` : '', aliases: d.alias || [], error: d.errorMessage || '' };
    }
    if (action === 'teams') {
      const r = await VC(token, '/v2/teams?limit=50');
      return { ok: true, account, items: [{ name: `${account} (personnel)`, id: '' }, ...((r && r.teams) || []).map((t) => ({ name: t.name || t.slug, id: t.id }))] };
    }
    if (action === 'deploy') { needConfirm(); return vercelDeploy(token, a); }
  }
  if (plugin === 'supabase') {
    if (action === 'projects') {
      const r = await SB(token, '/v1/projects');
      return { ok: true, items: (r || []).map((p) => ({ name: p.name, ref: p.id || p.ref, region: p.region, state: p.status, url: `https://supabase.com/dashboard/project/${p.id || p.ref}` })) };
    }
    if (action === 'sql') {
      const ref = String(a.ref || '').replace(/[^a-z0-9]/gi, '').slice(0, 40);
      const query = String(a.query || '').slice(0, 20000);
      if (!ref || !query.trim()) throw new Error('Projet ou requête SQL manquant.');
      if (!SQL_READONLY(query)) needConfirm();
      const rows = await SB(token, `/v1/projects/${ref}/database/query`, { method: 'POST', body: { query }, ms: 30000 });
      return { ok: true, readonly: SQL_READONLY(query), rows: Array.isArray(rows) ? rows.slice(0, 200) : rows };
    }
    if (action === 'keys') {
      const ref = String(a.ref || '').replace(/[^a-z0-9]/gi, '').slice(0, 40);
      const keys = await SB(token, `/v1/projects/${ref}/api-keys`);
      const anon = (keys || []).find((k) => k.name === 'anon' || k.type === 'publishable');
      return { ok: true, url: `https://${ref}.supabase.co`, anonKey: anon?.api_key || '', note: 'Seule la clé publique (anon) est renvoyée ; la clé service_role reste dans Supabase.' };
    }
  }
  if (plugin === 'netlify') {
    if (action === 'sites') {
      const r = await NL(token, '/sites?per_page=30');
      return { ok: true, items: (r || []).map((s) => ({ name: s.name, url: s.ssl_url || s.url, updated: s.updated_at || '' })) };
    }
    if (action === 'deploy') { needConfirm(); return netlifyDeploy(token, a); }
  }
  throw new Error('Action inconnue pour ce plugin.');
}

/* =====================================================================================
 * 📧 PLUGIN GMAIL (connexion officielle Google, OAuth 2.0)
 * Variables Vercel : GOOGLE_OAUTH_CLIENT_ID, GOOGLE_OAUTH_CLIENT_SECRET
 * Adresse de retour à déclarer chez Google : https://<votre-site>/api/chat
 * Le jeton de longue durée (refresh token) est renvoyé CHIFFRÉ et lié au compte BOUA ;
 * il n'est jamais stocké en clair, ni sur le serveur, ni dans le navigateur.
 * Envoyer un e-mail exige confirm:true (aucun envoi automatique).
 * ===================================================================================== */
const GMAIL_SCOPES = ['openid', 'email', 'https://www.googleapis.com/auth/gmail.readonly', 'https://www.googleapis.com/auth/gmail.compose'];
const googleOAuthReady = () => Boolean(env('GOOGLE_OAUTH_CLIENT_ID') && env('GOOGLE_OAUTH_CLIENT_SECRET'));
const gAccessCache = new Map(); // refresh token (empreinte) → { token, exp }

async function sha256Hex(s) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function googleAccessToken(refresh) {
  const k = await sha256Hex(refresh);
  const c = gAccessCache.get(k);
  if (c && c.exp > Date.now() + 60000) return c.token;
  const r = await timedFetch('https://oauth2.googleapis.com/token', 15000, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: env('GOOGLE_OAUTH_CLIENT_ID'), client_secret: env('GOOGLE_OAUTH_CLIENT_SECRET'), refresh_token: refresh, grant_type: 'refresh_token' }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) {
    const e = new Error(j.error === 'invalid_grant' ? 'Accès Google expiré ou retiré : reconnectez le plugin (Gmail / YouTube).' : 'Google refuse la connexion.');
    e.status = j.error === 'invalid_grant' ? 401 : 502;
    throw e;
  }
  gAccessCache.set(k, { token: j.access_token, exp: Date.now() + (Number(j.expires_in) || 3000) * 1000 });
  if (gAccessCache.size > 500) gAccessCache.delete(gAccessCache.keys().next().value);
  return j.access_token;
}
const GM = async (refresh, path, o = {}) => apiCall('https://gmail.googleapis.com/gmail/v1/users/me', await googleAccessToken(refresh), path, o);

function gmailHeader(msg, name) {
  return (msg.payload?.headers || []).find((h) => h.name.toLowerCase() === name.toLowerCase())?.value || '';
}
function gmailBodyText(payload) {
  const dec = (d) => { try { return new TextDecoder().decode(b64ToBytes(d)); } catch (e) { return ''; } };
  let plain = '';
  let html = '';
  const walk = (p) => {
    if (!p) return;
    if (p.mimeType === 'text/plain' && p.body?.data && !plain) plain = dec(p.body.data);
    else if (p.mimeType === 'text/html' && p.body?.data && !html) html = dec(p.body.data);
    (p.parts || []).forEach(walk);
  };
  walk(payload);
  if (plain) return plain;
  return html.replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/gi, '').replace(/<br\s*\/?>|<\/p>|<\/div>/gi, '\n').replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/\n{3,}/g, '\n\n').trim();
}
const EMAIL_RE = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[^\s@<>(),;:"]+$/;
function cleanRecipients(v) {
  const list = (Array.isArray(v) ? v : String(v || '').split(/[,;]/)).map((x) => String(x).trim()).filter(Boolean);
  const bad = list.filter((x) => !EMAIL_RE.test(x.replace(/^.*<([^>]+)>$/, '$1')));
  if (bad.length) throw new Error(`Adresse invalide : ${bad[0]}`);
  return list;
}
const mimeWord = (s) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${utf8ToB64(s)}?=`);
function buildRawEmail(from, a) {
  const to = cleanRecipients(a.to);
  const low = new Set(to.map((x) => x.toLowerCase()));
  const cc = cleanRecipients(a.cc || []).filter((x) => { const k = x.toLowerCase(); if (low.has(k)) return false; low.add(k); return true; });
  if (!to.length) throw new Error('Destinataire manquant.');
  if (to.length + cc.length > 20) throw new Error('20 destinataires maximum par e-mail (pas d’envoi en masse).');
  const subject = String(a.subject || '').replace(/[\r\n]+/g, ' ').slice(0, 250);
  const body = String(a.body || '').slice(0, 100000);
  const lines = [`From: ${from}`, `To: ${to.join(', ')}`];
  if (cc.length) lines.push(`Cc: ${cc.join(', ')}`);
  lines.push(`Subject: ${mimeWord(subject)}`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64');
  if (a.inReplyTo) lines.push(`In-Reply-To: ${String(a.inReplyTo).replace(/[\r\n]/g, '')}`, `References: ${String(a.inReplyTo).replace(/[\r\n]/g, '')}`);
  const raw = lines.join('\r\n') + '\r\n\r\n' + utf8ToB64(body).replace(/(.{76})/g, '$1\r\n');
  return { raw: utf8ToB64(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), to, cc, subject };
}

async function gmailAction(refresh, account, action, a, needConfirm) {
  if (action === 'inbox') {
    const q = String(a.q || 'in:inbox').slice(0, 300);
    const max = Math.min(Math.max(Number(a.max) || 10, 1), 25);
    const list = await GM(refresh, `/messages?maxResults=${max}&q=${encodeURIComponent(q)}`);
    const items = await Promise.all((list.messages || []).map(async (m) => {
      const d = await GM(refresh, `/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`);
      return { id: d.id, threadId: d.threadId, from: gmailHeader(d, 'From'), subject: gmailHeader(d, 'Subject') || '(sans objet)', date: gmailHeader(d, 'Date'), snippet: String(d.snippet || '').slice(0, 220), unread: (d.labelIds || []).includes('UNREAD') };
    }));
    return { ok: true, account, items };
  }
  if (action === 'read') {
    const id = String(a.id || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 40);
    const d = await GM(refresh, `/messages/${id}?format=full`);
    return { ok: true, id: d.id, threadId: d.threadId, from: gmailHeader(d, 'From'), to: gmailHeader(d, 'To'), subject: gmailHeader(d, 'Subject'), date: gmailHeader(d, 'Date'), messageId: gmailHeader(d, 'Message-ID') || gmailHeader(d, 'Message-Id'), body: gmailBodyText(d.payload).slice(0, 30000) };
  }
  if (action === 'draft' || action === 'send') {
    if (action === 'send') needConfirm();
    const m = buildRawEmail(account, a);
    const message = { raw: m.raw, ...(a.threadId ? { threadId: String(a.threadId).replace(/[^A-Za-z0-9]/g, '') } : {}) };
    if (action === 'draft') {
      const d = await GM(refresh, '/drafts', { method: 'POST', body: { message } });
      return { ok: true, id: d.id, message: `Brouillon enregistré dans Gmail (« ${m.subject || 'sans objet'} »).` };
    }
    const s = await GM(refresh, '/messages/send', { method: 'POST', body: message });
    return { ok: true, id: s.id, message: `E-mail envoyé à ${m.to.join(', ')}${m.cc.length ? ` (copie : ${m.cc.join(', ')})` : ''}.` };
  }
  throw new Error('Action Gmail inconnue.');
}

/** Lien de connexion Google (appelé par un utilisateur BOUA connecté) */
async function gmailOAuthStart(req, user) {
  if (!googleOAuthReady()) return { ok: false, error: 'Gmail n’est pas encore configuré sur le serveur : ajoutez GOOGLE_OAUTH_CLIENT_ID et GOOGLE_OAUTH_CLIENT_SECRET dans Vercel (voir le guide dans Paramètres).', setup: true };
  const self = new URL(req.url).origin;
  const state = await sealPlugin({ p: 'oauth-gmail', u: user.sub, exp: Date.now() + 15 * 60 * 1000 });
  const url = 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
    client_id: env('GOOGLE_OAUTH_CLIENT_ID'), redirect_uri: `${self}/api/chat`, response_type: 'code', scope: GMAIL_SCOPES.join(' '),
    access_type: 'offline', prompt: 'consent select_account', include_granted_scopes: 'true', state,
  });
  return { ok: true, url, redirectUri: `${self}/api/chat` };
}

/** Retour de Google : échange du code, puis renvoi vers BOUA avec le paquet chiffré */
async function gmailOAuthCallback(req) {
  const u = new URL(req.url);
  const self = u.origin;
  const back = (hash) => new Response(null, { status: 302, headers: { Location: `${self}/#${hash}`, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
  const fail = (msg) => back(`boua-oauth-error=${encodeURIComponent(msg)}`);
  if (u.searchParams.get('error')) return fail(u.searchParams.get('error') === 'access_denied' ? 'Connexion Gmail annulée.' : 'Google a refusé la connexion.');
  const st = await openPlugin(u.searchParams.get('state') || '');
  if (!st || st.p !== 'oauth-gmail' || st.exp < Date.now()) return fail('Lien de connexion expiré : recommencez depuis BOUA.');
  if (!googleOAuthReady()) return fail('Gmail n’est pas configuré sur le serveur.');
  try {
    const r = await timedFetch('https://oauth2.googleapis.com/token', 15000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ code: u.searchParams.get('code') || '', client_id: env('GOOGLE_OAUTH_CLIENT_ID'), client_secret: env('GOOGLE_OAUTH_CLIENT_SECRET'), redirect_uri: `${self}/api/chat`, grant_type: 'authorization_code' }),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.refresh_token) return fail(j.refresh_token === undefined && r.ok ? 'Google n’a pas donné d’accès durable : retirez BOUA AI de vos applications Google (myaccount.google.com/permissions) puis reconnectez.' : 'Échange avec Google impossible.');
    const scopes = String(j.scope || '');
    if (!scopes.includes('gmail.compose') || !scopes.includes('gmail.readonly')) return fail('Toutes les autorisations Gmail n’ont pas été cochées : recommencez et cochez les cases demandées.');
    const prof = await apiCall('https://gmail.googleapis.com/gmail/v1/users/me', j.access_token, '/profile');
    const email = String(prof.emailAddress || '').toLowerCase();
    const blob = await sealPlugin({ p: 'gmail', t: j.refresh_token, u: st.u, a: email, at: Date.now() });
    return back(`boua-oauth=gmail&account=${encodeURIComponent(email)}&blob=${encodeURIComponent(blob)}&uid=${encodeURIComponent(st.u)}`);
  } catch (e) {
    return fail('Connexion Gmail impossible pour le moment.');
  }
}

/* =====================================================================================
 * ▶️ YOUTUBE (même projet Google Cloud que Gmail : GOOGLE_OAUTH_CLIENT_ID / SECRET)
 * - Chaîne, vidéos et statistiques, commentaires (réponse), modification titre/description.
 * - Envoi de vidéo en « reprise » (resumable) : le serveur ouvre la session, le navigateur envoie
 *   le fichier directement à Google (pas de limite Vercel de 4,5 Mo).
 * - Toute action visible (envoi, réponse, modification) exige confirm:true.
 * ===================================================================================== */
const YT_SCOPES = ['openid', 'email', 'https://www.googleapis.com/auth/youtube.upload', 'https://www.googleapis.com/auth/youtube.force-ssl'];
const YT_BASE = 'https://www.googleapis.com/youtube/v3';
const YT = async (refresh, path, o = {}) => apiCall(YT_BASE, await googleAccessToken(refresh), path, o);
const ytText = (v, n) => String(v || '').replace(/[<>]/g, '').slice(0, n);
const ytTags = (v) => (Array.isArray(v) ? v : String(v || '').split(/[,;\n]/)).map((t) => String(t).replace(/[<>"]/g, '').trim()).filter(Boolean).slice(0, 30);
const ytPrivacy = (v) => (['private', 'unlisted', 'public'].includes(v) ? v : 'private');
const ytId = (v) => { const s = String(v || '').trim(); if (!/^[A-Za-z0-9_-]{6,64}$/.test(s)) throw new Error('Identifiant YouTube invalide.'); return s; };

async function youtubeAction(refresh, account, action, a, needConfirm, origin) {
  if (action === 'channel' || action === 'videos') {
    const ch = (await YT(refresh, '/channels?part=snippet,statistics,contentDetails&mine=true')).items?.[0];
    if (!ch) throw new Error('Aucune chaîne YouTube sur ce compte Google : créez-en une sur youtube.com puis reconnectez.');
    const channel = { id: ch.id, title: ch.snippet?.title || '', subscribers: Number(ch.statistics?.subscriberCount || 0), views: Number(ch.statistics?.viewCount || 0), videos: Number(ch.statistics?.videoCount || 0), url: `https://www.youtube.com/channel/${ch.id}` };
    if (action === 'channel') return { ok: true, account, channel };
    const up = ch.contentDetails?.relatedPlaylists?.uploads;
    let items = [];
    if (up) {
      const pl = await YT(refresh, `/playlistItems?part=contentDetails&maxResults=15&playlistId=${encodeURIComponent(up)}`);
      const ids = (pl.items || []).map((i) => i.contentDetails?.videoId).filter(Boolean);
      if (ids.length) {
        const vs = await YT(refresh, `/videos?part=snippet,statistics,status&id=${ids.join(',')}`);
        items = (vs.items || []).map((v) => ({ id: v.id, title: v.snippet?.title || '', date: v.snippet?.publishedAt || '', privacy: v.status?.privacyStatus || '', status: v.status?.uploadStatus || '', views: Number(v.statistics?.viewCount || 0), likes: Number(v.statistics?.likeCount || 0), comments: Number(v.statistics?.commentCount || 0), url: `https://youtu.be/${v.id}`, thumb: v.snippet?.thumbnails?.medium?.url || '' }));
      }
    }
    return { ok: true, account, channel, items };
  }
  if (action === 'comments') {
    const vid = ytId(a.videoId);
    const r = await YT(refresh, `/commentThreads?part=snippet&maxResults=20&order=time&textFormat=plainText&videoId=${vid}`);
    return { ok: true, items: (r.items || []).map((t) => { const c = t.snippet?.topLevelComment?.snippet || {}; return { id: t.snippet?.topLevelComment?.id, author: c.authorDisplayName || '', text: String(c.textDisplay || '').slice(0, 1000), date: c.publishedAt || '', likes: Number(c.likeCount || 0), replies: Number(t.snippet?.totalReplyCount || 0) }; }) };
  }
  if (action === 'reply') {
    const parentId = ytId(a.commentId);
    const text = ytText(a.text, 2000).trim();
    if (!text) throw new Error('Écrivez la réponse.');
    needConfirm();
    await YT(refresh, '/comments?part=snippet', { method: 'POST', body: { snippet: { parentId, textOriginal: text } } });
    return { ok: true, message: 'Réponse publiée sous le commentaire.' };
  }
  if (action === 'update') {
    const id = ytId(a.videoId);
    const cur = (await YT(refresh, `/videos?part=snippet&id=${id}`)).items?.[0];
    if (!cur) throw new Error('Vidéo introuvable sur votre chaîne.');
    const sn = { ...cur.snippet };
    if (a.title != null) sn.title = ytText(a.title, 100).trim() || sn.title;
    if (a.description != null) sn.description = ytText(a.description, 5000);
    if (a.tags != null) sn.tags = ytTags(a.tags);
    needConfirm();
    await YT(refresh, '/videos?part=snippet', { method: 'PUT', body: { id, snippet: { title: sn.title, description: sn.description || '', tags: sn.tags || [], categoryId: sn.categoryId || '22', defaultLanguage: sn.defaultLanguage } } });
    return { ok: true, message: 'Titre et description mis à jour.', url: `https://youtu.be/${id}` };
  }
  if (action === 'upload-start') {
    const title = ytText(a.title, 100).trim();
    if (!title) throw new Error('Donnez un titre à la vidéo.');
    const size = Number(a.size || 0);
    const type = /^video\/[a-z0-9.+-]+$/i.test(String(a.type || '')) ? a.type : 'video/*';
    if (!(size > 0) || size > 8 * 1024 ** 3) throw new Error('Taille de vidéo invalide (8 Go maximum ici).');
    if (typeof a.forKids !== 'boolean') throw new Error('Indiquez si la vidéo est conçue pour les enfants (obligation YouTube).');
    needConfirm();
    // Le navigateur ouvre lui-même la session d'envoi (Google exige que la session soit créée depuis
    // l'origine qui envoie le fichier, sinon le navigateur bloque l'envoi). On lui donne un jeton
    // d'accès YouTube de courte durée (≈ 1 h) — jamais le jeton durable.
    const token = await googleAccessToken(refresh);
    const meta = { snippet: { title, description: ytText(a.description, 5000), tags: ytTags(a.tags), categoryId: '22' }, status: { privacyStatus: ytPrivacy(a.privacy), selfDeclaredMadeForKids: a.forKids, embeddable: true } };
    return { ok: true, accessToken: token, meta, initUrl: 'https://www.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&part=snippet,status', size, type, privacy: meta.status.privacyStatus };
  }
  if (action === 'video') {
    const id = ytId(a.videoId);
    const v = (await YT(refresh, `/videos?part=status,processingDetails,snippet&id=${id}`)).items?.[0];
    if (!v) throw new Error('Vidéo introuvable.');
    return { ok: true, id, title: v.snippet?.title || '', privacy: v.status?.privacyStatus || '', upload: v.status?.uploadStatus || '', processing: v.processingDetails?.processingStatus || '', url: `https://youtu.be/${id}`, studio: `https://studio.youtube.com/video/${id}/edit` };
  }
  throw new Error('Action YouTube inconnue.');
}

async function youtubeOAuthStart(req, user) {
  if (!googleOAuthReady()) return { ok: false, error: 'YouTube utilise la même configuration Google que Gmail : ajoutez GOOGLE_OAUTH_CLIENT_ID et GOOGLE_OAUTH_CLIENT_SECRET dans Vercel.', setup: true };
  const self = new URL(req.url).origin;
  const state = await sealPlugin({ p: 'oauth-youtube', u: user.sub, exp: Date.now() + 15 * 60 * 1000 });
  const url = 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
    client_id: env('GOOGLE_OAUTH_CLIENT_ID'), redirect_uri: `${self}/api/chat`, response_type: 'code', scope: YT_SCOPES.join(' '),
    access_type: 'offline', prompt: 'consent select_account', state,
  });
  return { ok: true, url, redirectUri: `${self}/api/chat` };
}

async function youtubeOAuthCallback(req, st) {
  const u = new URL(req.url);
  const self = u.origin;
  const back = (hash) => new Response(null, { status: 302, headers: { Location: `${self}/#${hash}`, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
  const fail = (msg) => back(`boua-oauth-error=${encodeURIComponent(msg)}&plugin=youtube`);
  if (u.searchParams.get('error')) return fail(u.searchParams.get('error') === 'access_denied' ? 'Connexion YouTube annulée.' : 'Google a refusé la connexion.');
  if (!st || st.exp < Date.now()) return fail('Lien de connexion expiré : recommencez depuis BOUA.');
  if (!googleOAuthReady()) return fail('Google n’est pas configuré sur le serveur.');
  try {
    const r = await timedFetch('https://oauth2.googleapis.com/token', 15000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ code: u.searchParams.get('code') || '', client_id: env('GOOGLE_OAUTH_CLIENT_ID'), client_secret: env('GOOGLE_OAUTH_CLIENT_SECRET'), redirect_uri: `${self}/api/chat`, grant_type: 'authorization_code' }),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.refresh_token) return fail(r.ok ? 'Google n’a pas donné d’accès durable : retirez BOUA AI de vos applications Google (myaccount.google.com/permissions) puis reconnectez.' : 'Échange avec Google impossible (l’API YouTube est-elle activée dans Google Cloud ?).');
    const scopes = String(j.scope || '');
    if (!scopes.includes('youtube.upload') || !scopes.includes('youtube.force-ssl')) return fail('Toutes les autorisations YouTube n’ont pas été cochées : recommencez et cochez les cases demandées.');
    const cr = await apiCall(YT_BASE, j.access_token, '/channels?part=snippet&mine=true');
    const ch = cr.items?.[0];
    if (!ch) return fail('Ce compte Google n’a pas de chaîne YouTube : créez-la sur youtube.com puis recommencez.');
    const label = String(ch.snippet?.title || 'Ma chaîne').slice(0, 100);
    const blob = await sealPlugin({ p: 'youtube', t: j.refresh_token, u: st.u, a: label, at: Date.now() });
    return back(`boua-oauth=youtube&account=${encodeURIComponent(label)}&blob=${encodeURIComponent(blob)}&uid=${encodeURIComponent(st.u)}`);
  } catch (e) {
    return fail(/accessNotConfigured|has not been used|disabled/i.test(e.message) ? 'L’API YouTube Data v3 n’est pas activée dans votre projet Google Cloud.' : 'Connexion YouTube impossible pour le moment.');
  }
}

/* =====================================================================================
 * 📘 FACEBOOK (Pages) + 📸 INSTAGRAM (compte professionnel relié à une Page)
 * - Connexion « Se connecter avec Facebook » (Graph API), jetons de Page durables, scellés comme les autres plugins.
 * - Publication uniquement sur les Pages (l'API Meta n'autorise pas les profils personnels),
 *   et toujours après confirmation (confirm:true).
 * Variables Vercel : FACEBOOK_APP_ID, FACEBOOK_APP_SECRET ; FACEBOOK_INSTAGRAM=1 pour demander aussi Instagram.
 * ===================================================================================== */
const fbVer = () => (/^v\d+\.\d+$/.test(env('FACEBOOK_GRAPH_VERSION') || '') ? env('FACEBOOK_GRAPH_VERSION') : 'v26.0');
const facebookReady = () => Boolean(env('FACEBOOK_APP_ID') && env('FACEBOOK_APP_SECRET'));
const fbWantsInstagram = () => env('FACEBOOK_INSTAGRAM') === '1';
const fbScopes = () => ['pages_show_list', 'pages_read_engagement', 'pages_manage_posts', ...(fbWantsInstagram() ? ['instagram_basic', 'instagram_content_publish'] : [])];
async function fbProof(token) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env('FACEBOOK_APP_SECRET')), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(token)));
  return [...sig].map((b) => b.toString(16).padStart(2, '0')).join('');
}
function fbErrorText(err) {
  const code = err?.code;
  if (code === 190) return 'La connexion Facebook a expiré ou a été retirée : reconnectez Facebook dans ⚙️ Paramètres → Plugins.';
  if (code === 10 || code === 200 || code === 3) return 'Facebook refuse cette action : l’autorisation de publier sur cette Page n’a pas été donnée. Reconnectez Facebook et cochez la Page et toutes les autorisations.';
  if (code === 368) return 'Facebook bloque temporairement les publications de cette Page (règles anti-spam). Réessayez plus tard.';
  if (code === 9007 || code === 2207027) return 'Instagram prépare encore l’image : réessayez dans une minute.';
  if (code === 36003 || code === 2207009 || code === 9004) return 'Instagram refuse cette image : utilisez une image JPEG publique (lien https direct), au format carré ou portrait.';
  return `Facebook : ${String(err?.error_user_msg || err?.message || 'erreur inconnue').slice(0, 300)}`;
}
async function FB(path, token, opts = {}) {
  const url = new URL(`https://graph.facebook.com/${fbVer()}${path}`);
  const params = { ...(opts.body || {}), access_token: token, appsecret_proof: await fbProof(token) };
  let r;
  if ((opts.method || 'GET') === 'GET') {
    Object.entries(params).forEach(([k, v]) => url.searchParams.set(k, v));
    r = await timedFetch(String(url), 15000);
  } else {
    r = await timedFetch(String(url), 30000, { method: opts.method, headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(params) });
  }
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) {
    const e = new Error(fbErrorText(j.error || { message: `HTTP ${r.status}` }));
    e.fbCode = j.error?.code;
    if (j.error?.code === 190) e.status = 401;
    throw e;
  }
  return j;
}
const fbPagePublic = (p) => ({ id: p.id, name: p.name, instagram: p.ig ? `@${p.ig.username || p.ig.id}` : '' });
function fbPickPage(pages, a) {
  const want = String(a.page || '').trim().toLowerCase();
  const norm = (x) => String(x).toLowerCase().normalize('NFD').replace(/[^a-z0-9]/g, '');
  const page = want ? pages.find((p) => p.id === want || p.name.toLowerCase() === want) || pages.find((p) => norm(want) && norm(p.name).includes(norm(want))) : pages[0];
  if (!page) throw new Error(want ? `Page « ${a.page} » introuvable parmi vos Pages connectées.` : 'Aucune Page Facebook connectée.');
  return page;
}
const fbHttpsUrl = (v, what) => {
  const s = String(v || '').trim();
  if (!s) return '';
  let u;
  try { u = new URL(s); } catch (e) { throw new Error(`${what} invalide.`); }
  if (u.protocol !== 'https:') throw new Error(`${what} : seul un lien https:// est accepté.`);
  return u.href.slice(0, 2000);
};

async function facebookAction(data, account, action, a, needConfirm) {
  const pages = Array.isArray(data?.pages) ? data.pages : [];
  if (action === 'pages') return { ok: true, account, items: pages.map(fbPagePublic) };
  const page = fbPickPage(pages, a);
  if (action === 'posts') {
    const r = await FB(`/${page.id}/posts`, page.t, { body: { fields: 'id,message,created_time,permalink_url', limit: '10' } });
    return { ok: true, page: page.name, items: (r.data || []).map((p) => ({ id: p.id, message: String(p.message || '').slice(0, 300), date: p.created_time, url: p.permalink_url || `https://www.facebook.com/${p.id}` })) };
  }
  const message = String(a.message || '').trim().slice(0, 5000);
  if (action === 'post') {
    const link = fbHttpsUrl(a.link, 'Lien');
    if (!message && !link) throw new Error('Écrivez le texte de la publication.');
    needConfirm();
    const r = await FB(`/${page.id}/feed`, page.t, { method: 'POST', body: { ...(message ? { message } : {}), ...(link ? { link } : {}) } });
    return { ok: true, id: r.id, url: `https://www.facebook.com/${r.id}`, message: `Publié sur la Page Facebook « ${page.name} ».` };
  }
  if (action === 'photo') {
    // Une publication photo n'a pas d'aperçu de lien : on écrit le lien dans le texte s'il n'y est pas déjà.
    const photoLink = fbHttpsUrl(a.link, 'Lien');
    let caption = message;
    if (photoLink && !caption.includes(photoLink.replace(/\/$/, ''))) caption = `${caption}${caption ? '\n\n' : ''}👉 ${photoLink}`.slice(0, 5000);
    const raw = String(a.imageData || '').replace(/^data:image\/[a-z]+;base64,/i, '');
    const url = raw ? '' : fbHttpsUrl(a.imageUrl, 'Lien de l’image');
    if (!raw && !url) throw new Error('Choisissez une image ou indiquez son lien https.');
    let bytes = null;
    if (raw) {
      if (!/^[A-Za-z0-9+/=\s]+$/.test(raw) || raw.length > 3_000_000) throw new Error('Image invalide ou trop lourde (max ≈ 2 Mo).');
      bytes = Uint8Array.from(atob(raw.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
      const jpeg = bytes[0] === 0xff && bytes[1] === 0xd8, png = bytes[0] === 0x89 && bytes[1] === 0x50;
      if (!jpeg && !png) throw new Error('Image refusée : seuls JPEG et PNG sont acceptés.');
    }
    needConfirm();
    let r;
    if (bytes) {
      const fd = new FormData();
      fd.append('source', new Blob([bytes], { type: bytes[0] === 0x89 ? 'image/png' : 'image/jpeg' }), bytes[0] === 0x89 ? 'image.png' : 'image.jpg');
      if (caption) fd.append('caption', caption);
      fd.append('access_token', page.t);
      fd.append('appsecret_proof', await fbProof(page.t));
      const resp = await timedFetch(`https://graph.facebook.com/${fbVer()}/${page.id}/photos`, 45000, { method: 'POST', body: fd });
      const j = await resp.json().catch(() => ({}));
      if (!resp.ok || j.error) throw new Error(fbErrorText(j.error || { message: `HTTP ${resp.status}` }));
      r = j;
    } else {
      r = await FB(`/${page.id}/photos`, page.t, { method: 'POST', body: { url, ...(caption ? { caption } : {}) } });
    }
    const pid = r.post_id || r.id;
    return { ok: true, id: pid, url: `https://www.facebook.com/${pid}`, message: `Photo publiée sur la Page Facebook « ${page.name} ».` };
  }
  if (action === 'ig-post') {
    if (!page.ig?.id) throw new Error(`Aucun compte Instagram professionnel n’est relié à la Page « ${page.name} ».`);
    const url = fbHttpsUrl(a.imageUrl, 'Lien de l’image');
    if (!url) throw new Error('Instagram exige une image : indiquez son lien https.');
    needConfirm();
    const c = await FB(`/${page.ig.id}/media`, page.t, { method: 'POST', body: { image_url: url, ...(message ? { caption: message.slice(0, 2200) } : {}) } });
    let pub = null;
    for (let i = 0; i < 4 && !pub; i++) {
      try { pub = await FB(`/${page.ig.id}/media_publish`, page.t, { method: 'POST', body: { creation_id: c.id } }); }
      catch (e) { if ((e.fbCode === 9007 || e.fbCode === 2207027) && i < 3) await new Promise((res) => setTimeout(res, 2500)); else throw e; }
    }
    let link = '';
    try { link = (await FB(`/${pub.id}`, page.t, { body: { fields: 'permalink' } })).permalink || ''; } catch (e) {}
    return { ok: true, id: pub.id, url: link, message: `Publié sur Instagram @${page.ig.username || ''}.` };
  }
  throw new Error('Action Facebook inconnue.');
}

async function facebookOAuthStart(req, user) {
  if (!facebookReady()) return { ok: false, error: 'Facebook n’est pas encore configuré sur le serveur : ajoutez FACEBOOK_APP_ID et FACEBOOK_APP_SECRET dans Vercel (voir le guide dans Paramètres).', setup: true };
  const self = new URL(req.url).origin;
  const state = await sealPlugin({ p: 'oauth-facebook', u: user.sub, exp: Date.now() + 15 * 60 * 1000 });
  const url = `https://www.facebook.com/${fbVer()}/dialog/oauth?` + new URLSearchParams({ client_id: env('FACEBOOK_APP_ID'), redirect_uri: `${self}/api/chat`, response_type: 'code', scope: fbScopes().join(','), auth_type: 'rerequest', state });
  return { ok: true, url, redirectUri: `${self}/api/chat` };
}

async function facebookOAuthCallback(req, st) {
  const u = new URL(req.url);
  const self = u.origin;
  const back = (hash) => new Response(null, { status: 302, headers: { Location: `${self}/#${hash}`, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
  const fail = (msg) => back(`boua-oauth-error=${encodeURIComponent(msg)}&plugin=facebook`);
  if (u.searchParams.get('error')) return fail(u.searchParams.get('error_reason') === 'user_denied' || u.searchParams.get('error') === 'access_denied' ? 'Connexion Facebook annulée.' : 'Facebook a refusé la connexion.');
  if (!st || st.exp < Date.now()) return fail('Lien de connexion expiré : recommencez depuis BOUA.');
  if (!facebookReady()) return fail('Facebook n’est pas configuré sur le serveur.');
  const tok = async (params) => {
    const r = await timedFetch(`https://graph.facebook.com/${fbVer()}/oauth/access_token?` + new URLSearchParams({ client_id: env('FACEBOOK_APP_ID'), client_secret: env('FACEBOOK_APP_SECRET'), ...params }), 15000);
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw new Error(fbErrorText(j.error || {}));
    return j.access_token;
  };
  try {
    const shortTok = await tok({ redirect_uri: `${self}/api/chat`, code: u.searchParams.get('code') || '' });
    const longTok = await tok({ grant_type: 'fb_exchange_token', fb_exchange_token: shortTok });
    const me = await FB('/me', longTok, { body: { fields: 'id,name' } });
    const acc = await FB('/me/accounts', longTok, { body: { fields: `id,name,access_token,tasks${fbWantsInstagram() ? ',instagram_business_account{id,username}' : ''}`, limit: '50' } });
    let raw = (acc.data || []).filter((p) => p.access_token);
    const diag = { comptes: (acc.data || []).length, accordees: 0, lues: 0, err: '' };
    // Pages rattachées à un portefeuille business : /me/accounts peut répondre vide.
    // On récupère alors les Pages réellement accordées (granular_scopes) et on les lit une par une.
    if (!raw.length) {
      try {
        const dr = await timedFetch(`https://graph.facebook.com/${fbVer()}/debug_token?` + new URLSearchParams({ input_token: longTok, access_token: `${env('FACEBOOK_APP_ID')}|${env('FACEBOOK_APP_SECRET')}` }), 15000);
        const dj = await dr.json().catch(() => ({}));
        const ids = new Set();
        if (dj.error) diag.err = String(dj.error.message || '').slice(0, 80);
        (dj.data?.granular_scopes || []).forEach((g) => { if (/^pages_/.test(g.scope)) (g.target_ids || []).forEach((id) => ids.add(String(id))); });
        diag.accordees = ids.size;
        for (const id of [...ids].slice(0, 10)) {
          try { raw.push(await FB(`/${id}`, longTok, { body: { fields: `id,name,access_token${fbWantsInstagram() ? ',instagram_business_account{id,username}' : ''}` } })); }
          catch (e) { diag.err = String(e.message || '').slice(0, 80); }
        }
        raw = raw.filter((p) => p.access_token);
        diag.lues = raw.length;
      } catch (e) { diag.err = String(e.message || '').slice(0, 80); }
    }
    const canPost = raw.filter((p) => !Array.isArray(p.tasks) || p.tasks.includes('CREATE_CONTENT'));
    const pages = (canPost.length ? canPost : raw)
      .slice(0, 10)
      .map((p) => ({ id: String(p.id), name: String(p.name || p.id).slice(0, 100), t: p.access_token, ...(p.instagram_business_account?.id ? { ig: { id: String(p.instagram_business_account.id), username: String(p.instagram_business_account.username || '') } } : {}) }));
    if (!pages.length) return fail(`Aucune Page Facebook trouvée : pendant la connexion, cochez votre Page (ex. A.R.M-BOUA) et toutes les autorisations, puis recommencez. [v46 · liste ${diag.comptes} · accordées ${diag.accordees} · lues ${diag.lues}${diag.err ? ' · ' + diag.err : ''}]`);
    const account = String(me.name || 'Facebook').slice(0, 80);
    const blob = await sealPlugin({ p: 'facebook', t: { pages }, u: st.u, a: account, at: Date.now() });
    const label = `${account} — ${pages.map((p) => p.name).join(', ')}`.slice(0, 160);
    return back(`boua-oauth=facebook&account=${encodeURIComponent(label)}&blob=${encodeURIComponent(blob)}&uid=${encodeURIComponent(st.u)}`);
  } catch (e) {
    return fail(e.message && /Facebook/.test(e.message) ? e.message : 'Connexion Facebook impossible pour le moment.');
  }
}

/** Les retours Google (Gmail) et Facebook arrivent sur la même adresse : on les distingue par l'« état » scellé. */
async function oauthCallback(req) {
  const st = await openPlugin(new URL(req.url).searchParams.get('state') || '');
  if (st && st.p === 'oauth-facebook') return facebookOAuthCallback(req, st);
  if (st && st.p === 'oauth-youtube') return youtubeOAuthCallback(req, st);
  return gmailOAuthCallback(req);
}

/* =====================================================================================
 * ⚙️ AUTOMATISATIONS (tâches programmées qui tournent même téléphone éteint)
 * - Stockage : Firestore (collections « automations » et « automationResults »), accès
 *   réservé au serveur avec la clé de service FIREBASE_SERVICE_ACCOUNT (règles : clients refusés).
 * - Déclenchement : GET /api/chat?cron=1 avec « Authorization: Bearer <CRON_SECRET> »
 *   (GitHub Actions toutes les heures + Vercel Cron une fois par jour en secours).
 * - Les e-mails automatiques partent UNIQUEMENT vers les destinataires fixés et confirmés
 *   à la création (5 maximum) ; aucune nouvelle adresse ne peut être ajoutée par l'IA.
 * ===================================================================================== */
const AUTO_TZ = 'Europe/Madrid';
const AUTO_MAX_PER_USER = 10;
const AUTO_MAX_RECIPIENTS = 5;
let saCache = null;
let saToken = { token: '', exp: 0 };

function serviceAccount() {
  if (saCache) return saCache;
  const raw = env('FIREBASE_SERVICE_ACCOUNT');
  if (!raw) return null;
  try {
    const j = JSON.parse(raw.trim().startsWith('{') ? raw : new TextDecoder().decode(b64ToBytes(raw)));
    if (!j.client_email || !j.private_key) return null;
    saCache = { email: j.client_email, key: j.private_key, project: j.project_id || PROJECT_ID };
    return saCache;
  } catch (e) {
    return null;
  }
}
const autoReady = () => Boolean(serviceAccount());

async function saAccessToken() {
  if (saToken.token && saToken.exp > Date.now() + 60000) return saToken.token;
  const sa = serviceAccount();
  if (!sa) throw new Error('FIREBASE_SERVICE_ACCOUNT manquant.');
  const pem = sa.key.replace(/\\n/g, '\n').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const key = await crypto.subtle.importKey('pkcs8', b64ToBytes(pem), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const now = Math.floor(Date.now() / 1000);
  const enc = (o) => b64u.enc(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = `${enc({ alg: 'RS256', typ: 'JWT' })}.${enc({ iss: sa.email, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 })}`;
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(unsigned));
  const r = await timedFetch('https://oauth2.googleapis.com/token', 15000, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${unsigned}.${b64u.enc(sig)}` }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error('Clé de service Firebase refusée par Google.');
  saToken = { token: j.access_token, exp: Date.now() + (Number(j.expires_in) || 3600) * 1000 };
  return saToken.token;
}

const fsBase = () => `https://firestore.googleapis.com/v1/projects/${serviceAccount().project}/databases/(default)/documents`;
async function fsCall(path, { method = 'GET', body } = {}) {
  const r = await timedFetch(fsBase() + path, 20000, {
    method,
    headers: { Authorization: `Bearer ${await saAccessToken()}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const txt = await r.text();
  let j = null;
  try { j = txt ? JSON.parse(txt) : {}; } catch (e) { j = {}; }
  if (!r.ok) { const e = new Error(j?.error?.message || `Firestore ${r.status}`); e.status = r.status; throw e; }
  return j;
}
// Documents : { uid (texte), nextRun / createdAt (nombre), active (booléen), data (JSON) }
const fsDoc = (o) => ({ fields: Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === 'boolean' ? { booleanValue: v } : typeof v === 'number' ? { integerValue: String(Math.round(v)) } : { stringValue: typeof v === 'string' ? v : JSON.stringify(v) }])) });
function fsRead(doc) {
  const f = doc.fields || {};
  const val = (x) => (x == null ? undefined : 'stringValue' in x ? x.stringValue : 'integerValue' in x ? Number(x.integerValue) : 'booleanValue' in x ? x.booleanValue : 'doubleValue' in x ? x.doubleValue : undefined);
  const out = { id: doc.name.split('/').pop(), updateTime: doc.updateTime };
  for (const [k, v] of Object.entries(f)) out[k] = val(v);
  try { out.data = JSON.parse(out.data || '{}'); } catch (e) { out.data = {}; }
  return out;
}
async function fsQuery(collection, field, op, value, limit = 50) {
  const v = typeof value === 'number' ? { integerValue: String(value) } : typeof value === 'boolean' ? { booleanValue: value } : { stringValue: value };
  const rows = await fsCall(':runQuery', { method: 'POST', body: { structuredQuery: { from: [{ collectionId: collection }], where: { fieldFilter: { field: { fieldPath: field }, op, value: v } }, limit } } });
  return (rows || []).filter((r) => r.document).map((r) => fsRead(r.document));
}

/* ---------------- 💶 Suivi du crédit : coût estimé de chaque réponse, limites par jour, compteur ---------------- */
/** Prix publics en dollars par million de tokens [entrée, sortie, entrée en cache] — vérifiés le 25/12/2026 */
export function modelPrice(engine, model, promptTokens = 0, now = Date.now()) {
  const m = String(model || '').toLowerCase();
  if (engine === 'claude') {
    const v = m.match(/(opus|sonnet|haiku)-(\d+)(?:-(\d{1,2})(?!\d))?/);
    const major = Number(v?.[2] || 5), minor = Number(v?.[3] || 0);
    if (/haiku/.test(m)) return major < 5 ? [1, 5, 0.1] : promptTokens > 100000 ? [0.5, 2.5, 0.05] : [0.1, 0.5, 0.01];
    if (/opus/.test(m)) return major > 5 || (major === 5 && minor >= 5) ? [4, 20, 0.2] : [5, 25, 0.5];
    return major < 5 ? [3, 15, 0.3] : [2, 10, 0.1];
  }
  if (engine === 'openai') return /-pro/.test(m) ? [30, 180, 30] : /mini/.test(m) ? [0.75, 4.5, 0.075] : [5, 30, 0.5];
  if (engine === 'deepseek') {
    const d = new Date(now), h = d.getUTCHours();
    const peak = d.getUTCDay() % 6 !== 0 && ((h >= 1 && h < 4) || (h >= 6 && h < 10)) ? 2 : 1; // heures pleines : prix doublé
    return (/pro/.test(m) ? [0.66, 1.98, 0.022] : [0.15, 0.6, 0.003]).map((x) => x * peak);
  }
  if (/-pro/.test(m)) return promptTokens > 200000 ? [4, 18, 0.4] : [2, 12, 0.2];
  if (/lite/.test(m)) return [0.3, 2.5, 0.03];
  return now < Date.UTC(2027, 0, 1) ? [0.75, 3.75, 0.075] : [1.5, 7.5, 0.15]; // Gemini Flash : tarif de lancement jusqu'au 31/12/2026
}
/** u : { input (hors cache), cacheRead, cacheWrite, output, searches, images } → dollars */
export function usageCost(engine, model, u, now = Date.now()) {
  const n = (x) => Math.max(0, Number(x) || 0);
  const [pi, po, pc] = modelPrice(engine, model, n(u.input) + n(u.cacheRead) + n(u.cacheWrite), now);
  const search = engine === 'claude' || engine === 'openai' ? 0.01 : 0;
  return (n(u.input) * pi + n(u.cacheWrite) * pi * 1.25 + n(u.cacheRead) * pc + n(u.output) * po) / 1e6 + n(u.searches) * search + n(u.images) * 0.067;
}
const spendDay = (ms = Date.now()) => new Intl.DateTimeFormat('en-CA', { timeZone: AUTO_TZ, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ms));
const DAILY_LIMIT = () => { const v = Number(env('BOUA_DAILY_LIMIT_USD')); return env('BOUA_DAILY_LIMIT_USD') && v >= 0 ? v : 0.25; }; // par compte et par jour
const DAILY_TOTAL = () => { const v = Number(env('BOUA_DAILY_TOTAL_USD')); return env('BOUA_DAILY_TOTAL_USD') && v >= 0 ? v : 2; }; // tous les comptes visiteurs ensemble
// Propriétaire reconnu par l'empreinte SHA-256 de son e-mail (aucune adresse dans le code) ou par BOUA_ADMIN_EMAILS
const OWNER_HASH = 'c8a1b313a84ac86fda212100a5afe3bb614bf8a6650b4e9329bcf88d8947de3a';
async function isOwner(user) {
  const email = String(user?.email || '').trim().toLowerCase();
  if (!email || user.email_verified !== true) return false;
  const admins = env('BOUA_ADMIN_EMAILS').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  if (admins.length) return admins.includes(email);
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('boua|' + email)));
  return [...h].map((b) => b.toString(16).padStart(2, '0')).join('') === OWNER_HASH;
}
async function readSpend(id) {
  try { return fsRead(await fsCall(`/bouaUsage/${id}`)); } catch (e) { if (e.status === 404) return {}; throw e; }
}
/** Ajoute un coût aux compteurs du jour, du mois et du compte (additions atomiques côté Firestore) */
async function recordSpend(engine, cost, user, owner) {
  if (!autoReady() || !(cost > 0)) return;
  const day = spendDay();
  const inc = (fieldPath, v) => ({ fieldPath, increment: { doubleValue: v } });
  const w = (id, ups) => ({ update: { name: `projects/${serviceAccount().project}/databases/(default)/documents/bouaUsage/${id}`, fields: {} }, updateMask: { fieldPaths: [] }, updateTransforms: ups });
  const visitor = user && !owner && engine !== 'gemini';
  const ups = [inc(engine, cost), ...(visitor ? [inc('visiteurs', cost)] : [])];
  const writes = [w(`jour_${day}`, ups), w(`mois_${day.slice(0, 7)}`, ups)];
  if (visitor) writes.push(w(`compte_${day}_${user.sub}`, [inc('total', cost)]));
  try { await fsCall(':commit', { method: 'POST', body: { writes } }); } catch (e) { logEvent('depenses', String(e.message || e).slice(0, 140)); }
}
/** Les IA payantes sont-elles permises pour ce compte aujourd'hui ? Renvoie '' (oui) ou la raison du refus */
async function paidBlocked(user) {
  const usd = (x) => `${x.toFixed(2).replace('.', ',')} $`;
  if (!autoReady()) return '';
  try {
    const day = spendDay();
    const [mine, all] = await Promise.all([readSpend(`compte_${day}_${user.sub}`), readSpend(`jour_${day}`)]);
    if ((mine.total || 0) >= DAILY_LIMIT()) return `limite du jour atteinte pour votre compte (${usd(DAILY_LIMIT())}), Gemini répond jusqu’à demain`;
    if ((all.visiteurs || 0) >= DAILY_TOTAL()) return 'limite du jour atteinte pour l’ensemble des visiteurs, Gemini répond jusqu’à demain';
    return '';
  } catch (e) {
    logEvent('limites', String(e.message || e).slice(0, 140));
    return 'compteur de crédit momentanément indisponible';
  }
}

/** Prochaine exécution (heure de Madrid) après « after » */
function madridParts(ms) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: AUTO_TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', weekday: 'short', hour12: false }).formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  return { y: +p.year, m: +p.month, d: +p.day, h: +p.hour % 24, min: +p.minute, wd: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].indexOf(p.weekday) + 1 };
}
function madridToUtc(y, m, d, h, min) {
  let guess = Date.UTC(y, m - 1, d, h, min);
  for (let i = 0; i < 2; i++) {
    const p = madridParts(guess);
    const diff = Date.UTC(p.y, p.m - 1, p.d, p.h, p.min) - Date.UTC(y, m - 1, d, h, min);
    guess -= diff;
  }
  return guess;
}
export function nextRunTime(freq, after = Date.now()) {
  const hour = Math.min(23, Math.max(0, Number(freq?.hour) || 0));
  const minute = Math.min(59, Math.max(0, Number(freq?.minute) || 0));
  const start = madridParts(after);
  for (let i = 0; i < 70; i++) {
    const dayUtc = Date.UTC(start.y, start.m - 1, start.d + i, 12);
    const p = madridParts(dayUtc);
    if (freq.type === 'weekly' && p.wd !== Number(freq.weekday || 1)) continue;
    if (freq.type === 'monthly' && p.d !== Math.min(28, Math.max(1, Number(freq.day) || 1))) continue;
    if (freq.type === 'weekdays' && p.wd > 5) continue;
    const t = madridToUtc(p.y, p.m, p.d, hour, minute);
    if (t > after + 30000) return t;
  }
  return after + 86400000;
}

function cleanAutomation(a, existing) {
  const out = {
    title: String(a.title || '').trim().slice(0, 80) || 'Automatisation',
    kind: a.kind === 'reminder' ? 'reminder' : 'report',
    prompt: String(a.prompt || '').trim().slice(0, 3000),
    web: a.kind !== 'reminder' && Boolean(a.web),
    freq: {
      type: ['daily', 'weekdays', 'weekly', 'monthly'].includes(a.freq?.type) ? a.freq.type : 'daily',
      hour: Math.min(23, Math.max(0, parseInt(a.freq?.hour, 10) || 8)),
      minute: [0, 15, 30, 45].includes(Number(a.freq?.minute)) ? Number(a.freq.minute) : 0,
      weekday: Math.min(7, Math.max(1, parseInt(a.freq?.weekday, 10) || 1)),
      day: Math.min(28, Math.max(1, parseInt(a.freq?.day, 10) || 1)),
    },
    email: null,
    runs: existing?.data?.runs || 0,
    lastRun: existing?.data?.lastRun || 0,
    lastStatus: existing?.data?.lastStatus || '',
  };
  if (!out.prompt) throw new Error(out.kind === 'reminder' ? 'Écrivez le texte du rappel.' : 'Écrivez la consigne de l’automatisation.');
  return out;
}

/** Texte généré pour une tâche automatique (recherche web facultative, Gemini puis secours) */
async function generateAutoText(prompt, web) {
  const today = new Intl.DateTimeFormat('fr-FR', { timeZone: AUTO_TZ, dateStyle: 'full' }).format(new Date());
  let context = '';
  const sources = [];
  if (web) {
    const kw = searchKeywords(prompt) || prompt;
    const [news, webr] = await Promise.all([searchNews(kw, 'fr').catch(() => []), searchWeb(kw, 'fr').catch(() => [])]);
    [...news.slice(0, 8), ...webr.slice(0, 4)].forEach((s, i) => {
      sources.push(s);
      context += `\n[${i + 1}] ${s.title}${s.date ? ` (${s.date})` : ''} — ${s.source || ''}${s.snippet ? ` : ${s.snippet}` : ''} <${s.uri}>`;
    });
  }
  const system = `Tu es BOUA AI et tu exécutes une TÂCHE AUTOMATIQUE programmée par l'utilisateur. Nous sommes le ${today}. Réponds directement avec le contenu final, en français, en Markdown clair et concis. ${web ? 'Appuie-toi sur la recherche Google et sur les résultats fournis (les plus récents d’abord), cite les sources utiles et ne présente pas comme actuel un fait ancien. Pour un prix ou un chiffre, cherche aussi dans la langue du pays concerné (ex. espagnol pour l’Espagne).' : ''} N'invente aucun chiffre, prix ou date.`;
  const user = `${prompt}${context ? `\n\nRÉSULTATS DE RECHERCHE (${today}) :${context}` : ''}`;
  for (const key of geminiKeys().slice(0, 3)) {
    try {
      const models = await resolveModels(key);
      for (const m of models.text.filter((x) => !isBad(x)).slice(0, 2)) {
        // Avec « recherche web » : on active aussi la recherche Google intégrée à Gemini (bien plus précise),
        // et on retombe sur la version sans outil si le modèle la refuse.
        for (const grounded of web ? [true, false] : [false]) {
          const payload = { systemInstruction: { parts: [{ text: system }] }, contents: [{ role: 'user', parts: [{ text: user }] }], generationConfig: { maxOutputTokens: 4096, temperature: 0.5 } };
          if (grounded) payload.tools = [{ google_search: {} }];
          const r = await timedFetch(`${GEMINI_BASE}/models/${encodeURIComponent(m)}:generateContent`, 60000, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key }, body: JSON.stringify(payload) });
          if (!r.ok) continue;
          const j = await r.json();
          await recordSpend('gemini', usageCost('gemini', m, geminiUsage(j.usageMetadata)));
          const cand = j.candidates?.[0] || {};
          const txt = (cand.content?.parts || []).map((p) => (p.thought ? '' : p.text || '')).join('').trim();
          if (!txt) continue;
          // Sources Google d'abord, puis les résultats de recherche récents (on écarte ceux de plus d'un an).
          const google = [];
          (cand.groundingMetadata?.groundingChunks || []).forEach((c) => {
            const w = c.web;
            if (w?.uri && google.length < 8 && !google.some((x) => x.uri === w.uri)) google.push({ title: w.title || w.uri, uri: w.uri, source: w.title || '' });
          });
          const minYear = new Date().getUTCFullYear() - 1;
          const recent = sources.filter((x) => { const y = Number(String(x.date || '').slice(0, 4)); return !y || y >= minYear; });
          return { text: txt, engine: google.length ? 'Gemini + Google' : 'Gemini', grounded: google.length > 0, sources: [...google, ...recent] };
        }
      }
    } catch (e) {}
  }
  const ok = engineKeys();
  for (const engine of ['claude', 'deepseek', 'openai']) {
    if (!ok[engine] || engineDead(engine)) continue;
    try {
      const model = await resolveOtherModel(engine, ok[engine], 'chat');
      if (engine === 'claude') {
        const r = await timedFetch('https://api.anthropic.com/v1/messages', 60000, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': ok.claude, 'anthropic-version': '2023-06-01' }, body: JSON.stringify({ model, system, max_tokens: 4096, messages: [{ role: 'user', content: user }] }) });
        if (!r.ok) continue;
        const j = await r.json();
        await recordSpend('claude', usageCost('claude', model, claudeUsage(j.usage)));
        const txt = (j.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('').trim();
        if (txt) return { text: txt, engine: 'Claude', sources };
      } else {
        const r = await timedFetch(engine === 'openai' ? 'https://api.openai.com/v1/chat/completions' : 'https://api.deepseek.com/chat/completions', 60000, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ok[engine]}` }, body: JSON.stringify({ model, messages: [{ role: 'system', content: system }, { role: 'user', content: user }] }) });
        if (!r.ok) continue;
        const j = await r.json();
        await recordSpend(engine, usageCost(engine, model, chatUsage(j.usage)));
        const txt = String(j.choices?.[0]?.message?.content || '').trim();
        if (txt) return { text: txt, engine: ENGINE_LABELS[engine], sources };
      }
    } catch (e) {}
  }
  throw new Error('Aucun moteur IA n’a pu répondre.');
}

const mdToPlain = (md) => String(md || '').replace(/\*\*|__/g, '').replace(/^#{1,6}\s*/gm, '').replace(/\[([^\]]+)\]\(([^)]+)\)/g, '$1 ($2)').replace(/\x60{3}[\s\S]*?\x60{3}/g, (m) => m.replace(/\x60{3}\w*/g, ''));

/** Exécute une automatisation ; renvoie { ok, text, error } et enregistre le résultat */
async function runAutomation(doc) {
  const a = doc.data;
  let text = '';
  let engine = '';
  let status = 'ok';
  let error = '';
  let emailed = '';
  try {
    if (a.kind === 'reminder') { text = a.prompt; engine = 'Rappel'; }
    else {
      const g = await generateAutoText(a.prompt, a.web);
      text = g.text;
      engine = g.engine;
      if (g.sources.length) text += `\n\n**Sources :**\n${g.sources.slice(0, 8).map((s, i) => `${i + 1}. [${s.title}](${s.uri})${s.date ? ` — ${s.date}` : ''}`).join('\n')}`;
      if (a.web) text += g.grounded ? '\n\n_🔎 Informations vérifiées avec la recherche Google._' : '\n\n_⚠️ La recherche Google n’a pas répondu cette fois : vérifiez les chiffres avant de les utiliser._';
    }
    if (a.email && a.email.blob && a.email.to?.length) {
      const sealed = await openPlugin(a.email.blob);
      if (!sealed || sealed.p !== 'gmail' || sealed.u !== doc.uid) throw new Error('Connexion Gmail invalide : reconnectez Gmail puis enregistrez à nouveau l’automatisation.');
      const date = new Intl.DateTimeFormat('fr-FR', { timeZone: AUTO_TZ, dateStyle: 'medium' }).format(new Date());
      await gmailAction(sealed.t, sealed.a, 'send', { to: a.email.to.slice(0, AUTO_MAX_RECIPIENTS), subject: `${a.title} — ${date}`, body: `${mdToPlain(text)}\n\n—\nEnvoyé automatiquement par BOUA AI (automatisation « ${a.title} »). Pour l’arrêter : ⚙️ Automatisations dans BOUA AI.`, confirm: true }, () => {});
      emailed = a.email.to.join(', ');
    }
  } catch (e) {
    status = 'error';
    error = String(e.message || e).slice(0, 300);
  }
  const now = Date.now();
  try {
    await fsCall(`/automationResults?documentId=${now}_${doc.id}`, { method: 'POST', body: fsDoc({ uid: doc.uid, createdAt: now, data: { autoId: doc.id, title: a.title, status, error, engine, emailed, text: text.slice(0, 20000) } }) });
  } catch (e) {}
  return { ok: status === 'ok', text, error, emailed, engine };
}

async function saveRun(doc, res) {
  const d = { ...doc.data, runs: (doc.data.runs || 0) + 1, lastRun: Date.now(), lastStatus: res.ok ? 'ok' : `erreur : ${res.error}` };
  await fsCall(`/automations/${doc.id}?updateMask.fieldPaths=data`, { method: 'PATCH', body: fsDoc({ data: d }) });
}

/** Tâches dues : appelé par GitHub Actions (toutes les heures) ou Vercel Cron (secours quotidien) */
let lastWake = 0; // dernier réveil en arrière-plan (par instance)
async function runDueAutomations() {
  if (!autoReady()) return { ok: false, error: 'FIREBASE_SERVICE_ACCOUNT manquant.' };
  const started = Date.now();
  const due = (await fsQuery('automations', 'nextRun', 'LESS_THAN_OR_EQUAL', started, 30)).filter((d) => d.active !== false);
  const done = [];
  for (const d of due) {
    if (Date.now() - started > 200000) break;
    // Verrou : on avance nextRun AVANT d'exécuter (si un autre déclencheur l'a déjà fait, on passe)
    try {
      await fsCall(`/automations/${d.id}?updateMask.fieldPaths=nextRun&currentDocument.updateTime=${encodeURIComponent(d.updateTime)}`, { method: 'PATCH', body: fsDoc({ nextRun: nextRunTime(d.data.freq, Date.now()) }) });
    } catch (e) { continue; }
    const res = await runAutomation(d);
    try { await saveRun(await fsCall(`/automations/${d.id}`).then(fsRead), res); } catch (e) {}
    done.push({ id: d.id, ok: res.ok });
  }
  return { ok: true, due: due.length, done };
}

async function handleAutoMode(body, user, isGuest, origin) {
  const json = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders(origin) } });
  if (isGuest) return json({ ok: false, error: 'Connectez-vous avec un compte pour utiliser les automatisations.' }, 403);
  if (!autoReady()) return json({ ok: false, setup: true, error: 'Automatisations non configurées sur le serveur : ajoutez FIREBASE_SERVICE_ACCOUNT dans Vercel (voir le guide).' }, 503);
  const mine = async () => (await fsQuery('automations', 'uid', 'EQUAL', user.sub, 50));
  const own = async (id) => {
    const d = fsRead(await fsCall(`/automations/${String(id || '').replace(/[^A-Za-z0-9_-]/g, '')}`));
    if (d.uid !== user.sub) { const e = new Error('Automatisation introuvable.'); e.status = 404; throw e; }
    return d;
  };
  try {
    if (body.mode === 'auto-list') {
      const [list, results] = await Promise.all([mine(), fsQuery('automationResults', 'uid', 'EQUAL', user.sub, 100)]);
      results.sort((a, b) => b.createdAt - a.createdAt);
      // Ménage : on garde les 40 derniers résultats
      results.slice(40).forEach((r) => fsCall(`/automationResults/${r.id}`, { method: 'DELETE' }).catch(() => {}));
      return json({ ok: true, items: list.map((d) => ({ id: d.id, active: d.active !== false, nextRun: d.nextRun, ...d.data, email: d.data.email ? { from: d.data.email.from, to: d.data.email.to } : null })).sort((a, b) => a.nextRun - b.nextRun), results: results.slice(0, 40).map((r) => ({ id: r.id, createdAt: r.createdAt, ...r.data })) });
    }
    if (body.mode === 'auto-save') {
      const existing = body.id ? await own(body.id) : null;
      if (!existing && (await mine()).length >= AUTO_MAX_PER_USER) return json({ ok: false, error: `${AUTO_MAX_PER_USER} automatisations maximum.` }, 400);
      const a = cleanAutomation(body.automation || {}, existing);
      const em = body.automation?.email;
      if (em && em.to) {
        const to = cleanRecipients(em.to);
        if (!to.length) throw new Error('Destinataire e-mail manquant.');
        if (to.length > AUTO_MAX_RECIPIENTS) throw new Error(`${AUTO_MAX_RECIPIENTS} destinataires maximum pour un envoi automatique.`);
        const sealed = await openPlugin(em.blob || '');
        if (!sealed || sealed.p !== 'gmail' || sealed.u !== user.sub) throw new Error('Connexion Gmail invalide : reconnectez Gmail.');
        const others = to.filter((x) => x.toLowerCase().replace(/^.*<([^>]+)>$/, '$1') !== String(sealed.a).toLowerCase());
        if (others.length && body.confirm !== true) return json({ ok: false, needConfirm: true, error: 'Confirmation requise pour envoyer automatiquement à d’autres personnes.' }, 428);
        a.email = { blob: em.blob, from: sealed.a, to };
      }
      const nextRun = nextRunTime(a.freq, Date.now());
      const id = existing ? existing.id : `a${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
      const doc = fsDoc({ uid: user.sub, active: existing ? existing.active !== false : true, nextRun, createdAt: existing?.createdAt || Date.now(), data: a });
      if (existing) await fsCall(`/automations/${id}?updateMask.fieldPaths=data&updateMask.fieldPaths=nextRun`, { method: 'PATCH', body: doc });
      else await fsCall(`/automations?documentId=${id}`, { method: 'POST', body: doc });
      return json({ ok: true, id, nextRun });
    }
    if (body.mode === 'auto-toggle') {
      const d = await own(body.id);
      const active = Boolean(body.active);
      await fsCall(`/automations/${d.id}?updateMask.fieldPaths=active&updateMask.fieldPaths=nextRun`, { method: 'PATCH', body: fsDoc({ active, nextRun: active ? nextRunTime(d.data.freq, Date.now()) : 9e15 }) });
      return json({ ok: true, active });
    }
    if (body.mode === 'auto-delete') {
      const d = await own(body.id);
      await fsCall(`/automations/${d.id}`, { method: 'DELETE' });
      return json({ ok: true });
    }
    if (body.mode === 'auto-run-now') {
      const d = await own(body.id);
      const res = await runAutomation(d);
      try { await saveRun(d, res); } catch (e) {}
      return json({ ok: res.ok, text: res.text, error: res.error, emailed: res.emailed, engine: res.engine });
    }
  } catch (e) {
    return json({ ok: false, error: e.message || 'Erreur.' }, e.status === 404 ? 404 : 400);
  }
  return json({ ok: false, error: 'Action inconnue.' }, 400);
}

async function handlePluginMode(body, user, isGuest, origin, req) {
  const json = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders(origin) } });
  if (isGuest) return json({ ok: false, error: 'Connectez-vous avec un compte (Google ou e-mail) pour utiliser les plugins.' }, 403);
  const plugin = String(body.plugin || '');
  if (!PLUGIN_IDS.includes(plugin)) return json({ ok: false, error: 'Plugin inconnu.' }, 400);
  try {
    if (body.mode === 'plugin-oauth-start') {
      if (!['gmail', 'facebook', 'youtube'].includes(plugin)) return json({ ok: false, error: 'Connexion non disponible pour ce plugin.' }, 400);
      const r = plugin === 'facebook' ? await facebookOAuthStart(req, user) : plugin === 'youtube' ? await youtubeOAuthStart(req, user) : await gmailOAuthStart(req, user);
      return json(r, r.ok ? 200 : 503);
    }
    if (body.mode === 'plugin-connect') {
      if (plugin === 'gmail') return json({ ok: false, error: 'Gmail se connecte avec le bouton « Se connecter avec Google ».' }, 400);
      if (plugin === 'facebook') return json({ ok: false, error: 'Facebook se connecte avec le bouton « Se connecter avec Facebook ».' }, 400);
      if (plugin === 'youtube') return json({ ok: false, error: 'YouTube se connecte avec le bouton « Se connecter avec Google ».' }, 400);
      const token = String(body.token || '').trim();
      if (token.length < 10 || token.length > 400 || /\s/.test(token)) return json({ ok: false, error: 'Jeton invalide : copiez-le en entier, sans espace.' }, 400);
      const who = await pluginWhoAmI(plugin, token);
      const blob = await sealPlugin({ p: plugin, t: token, u: user.sub, a: who.account, at: Date.now() });
      return json({ ok: true, plugin, account: who.account, name: who.name, blob });
    }
    const sealed = await openPlugin(body.blob);
    if (!sealed || sealed.p !== plugin || sealed.u !== user.sub) return json({ ok: false, error: 'Connexion du plugin invalide pour ce compte : reconnectez-le.', reconnect: true }, 401);
    const res = await runPluginAction(plugin, sealed.t, sealed.a, String(body.action || ''), body.args || {}, String(req.headers.get('origin') || '').slice(0, 200));
    return json({ plugin, ...res });
  } catch (e) {
    return json({ ok: false, error: e.message || 'Erreur du plugin.', needConfirm: e.status === 428, reconnect: e.status === 401 }, e.status === 428 ? 428 : e.status === 401 ? 401 : 502);
  }
}

async function searchWeb(query, lang) {
  try {
    const kl = { fr: 'fr-fr', es: 'es-es', en: 'us-en', ar: 'xa-ar' }[lang] || 'fr-fr';
    const r = await timedFetch(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}&kl=${kl}`, 7000, {
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) BOUA-Cloud', Accept: 'text/html' },
    });
    return r.ok ? parseDuckHtml(await r.text()) : [];
  } catch (e) {
    return [];
  }
}

async function searchWikipedia(query, lang) {
  const wl = ['fr', 'es', 'en', 'ar'].includes(lang) ? lang : 'fr';
  try {
    const r = await timedFetch(
      `https://${wl}.wikipedia.org/w/api.php?action=query&generator=search&gsrsearch=${encodeURIComponent(query)}&gsrlimit=2&prop=extracts|info&exintro=1&explaintext=1&exchars=1200&inprop=url&format=json&origin=*`,
      6000,
      { headers: { 'User-Agent': 'BOUA-Cloud/1.0 (assistant IA)' } }
    );
    if (!r.ok) return [];
    const pages = Object.values((await r.json())?.query?.pages || {});
    return pages
      .filter((pg) => pg.extract && pg.fullurl)
      .map((pg) => ({ title: `${pg.title} — Wikipédia`, uri: pg.fullurl, snippet: pg.extract.slice(0, 1200), source: 'Wikipédia' }));
  } catch (e) {
    return [];
  }
}

/* ---------------- RÉSEAUX SOCIAUX : YouTube, TikTok, Facebook, Instagram, X, LinkedIn, Reddit ---------------- */
export const SOCIAL_PLATFORMS = {
  youtube: { re: /\b(youtube|youtubeur|youtubeuse|yt)\b|cha[iî]ne (youtube|de)|vid[ée]os? (de|sur|youtube)/i, site: 'youtube.com', label: 'YouTube' },
  tiktok: { re: /\b(tik ?tok|tiktokeur|tiktokeuse)\b/i, site: 'tiktok.com', label: 'TikTok' },
  facebook: { re: /\b(facebook|fb)\b/i, site: 'facebook.com', label: 'Facebook' },
  instagram: { re: /\b(instagram|insta|ig)\b/i, site: 'instagram.com', label: 'Instagram' },
  x: { re: /\b(twitter|tweeter|tweet|tweets|tweete|x\.com)\b|\bsur x\b/i, site: 'x.com', label: 'X (Twitter)' },
  linkedin: { re: /\blinked ?in\b/i, site: 'linkedin.com', label: 'LinkedIn' },
  reddit: { re: /\breddit\b/i, site: 'reddit.com', label: 'Reddit' },
  telegram: { re: /\btelegram\b/i, site: 't.me', label: 'Telegram' },
  snapchat: { re: /\bsnap ?chat\b/i, site: 'snapchat.com', label: 'Snapchat' },
};
const SOCIAL_ALL_RE = /r[ée]seaux? sociaux|social media|redes sociales|sur les r[ée]seaux|buzz|viral|trending|tendance/i;

/** Plateformes demandées dans la question (toutes les principales si « réseaux sociaux ») */
export function detectSocial(text) {
  const t = String(text || '');
  const found = Object.keys(SOCIAL_PLATFORMS).filter((k) => SOCIAL_PLATFORMS[k].re.test(t));
  if (!found.length && SOCIAL_ALL_RE.test(t)) return ['youtube', 'tiktok', 'facebook', 'instagram', 'x'];
  return found;
}

/** Retire de la question les mots qui désignent la plateforme (« sur TikTok », « vidéos YouTube »…) */
export function socialKeywords(text) {
  let t = String(text || '');
  for (const p of Object.values(SOCIAL_PLATFORMS)) t = t.replace(new RegExp(p.re.source, 'gi'), ' ');
  t = t.replace(SOCIAL_ALL_RE, ' ').replace(/\b(cherche|recherche|trouve|montre|fais une recherche|publications?|posts?|comptes?|profils?|pages?|sur|dans|les|des|le|la|de|du)\b/gi, ' ');
  return searchKeywords(t) || searchKeywords(text);
}

/** « il y a 10 m. » → « il y a 10 mois » (YouTube abrège ; l'IA confondait mois et minutes) */
export function ytAge(t) {
  return String(t || '')
    .replace(/(\d+)\s*(?:a|an|ans)\.?(?=\s|$)/gi, (x, n) => `${n} an${n > 1 ? 's' : ''}`)
    .replace(/(\d+)\s*m\.(?=\s|$)/gi, '$1 mois')
    .replace(/(\d+)\s*sem\.?(?=\s|$)/gi, (x, n) => `${n} semaine${n > 1 ? 's' : ''}`)
    .replace(/(\d+)\s*j\.?(?=\s|$)/gi, (x, n) => `${n} jour${n > 1 ? 's' : ''}`)
    .replace(/(\d+)\s*h\.?(?=\s|$)/gi, (x, n) => `${n} heure${n > 1 ? 's' : ''}`)
    .replace(/(\d+)\s*min\.?(?=\s|$)/gi, '$1 minutes')
    .trim();
}

/** Lecture des résultats de la page de recherche YouTube (sans clé) */
export function parseYouTubeHtml(html, max = 6) {
  const out = [];
  const m = String(html).match(/var ytInitialData\s*=\s*(\{[\s\S]*?\});\s*<\/script>/) || String(html).match(/ytInitialData"\]\s*=\s*(\{[\s\S]*?\});/);
  if (!m) return out;
  let data;
  try {
    data = JSON.parse(m[1]);
  } catch (e) {
    return out;
  }
  const txt = (o) => (o?.simpleText || (o?.runs || []).map((r) => r.text).join('') || '').trim();
  const walk = (node) => {
    if (!node || typeof node !== 'object' || out.length >= max) return;
    if (node.videoRenderer?.videoId) {
      const v = node.videoRenderer;
      out.push({
        title: txt(v.title).slice(0, 200),
        uri: `https://www.youtube.com/watch?v=${v.videoId}`,
        source: `YouTube · ${txt(v.ownerText || v.longBylineText)}`.slice(0, 120),
        date: ytAge(txt(v.publishedTimeText)),
        snippet: [txt(v.publishedTimeText) && `publiée ${ytAge(txt(v.publishedTimeText))}`, txt(v.viewCountText), txt(v.lengthText) && `durée ${txt(v.lengthText)}`, (v.detailedMetadataSnippets || []).map((d) => txt(d.snippetText)).join(' ')].filter(Boolean).join(' · ').slice(0, 500),
        platform: 'YouTube',
      });
      return;
    }
    for (const k in node) walk(node[k]);
  };
  walk(data);
  return out;
}

async function searchYouTube(query, lang) {
  const key = env('YOUTUBE_API_KEY');
  const hl = { fr: 'fr', es: 'es', en: 'en', ar: 'ar' }[lang] || 'fr';
  // 1) API officielle (si une clé YouTube Data API v3 est configurée) : résultats exacts et datés
  if (key) {
    try {
      const r = await timedFetch(`https://www.googleapis.com/youtube/v3/search?part=snippet&type=video&maxResults=6&order=relevance&relevanceLanguage=${hl}&q=${encodeURIComponent(query)}&key=${encodeURIComponent(key)}`, 7000);
      if (r.ok) {
        const j = await r.json();
        const items = (j.items || []).filter((i) => i.id?.videoId).map((i) => ({
          title: decodeXml(i.snippet.title).slice(0, 200),
          uri: `https://www.youtube.com/watch?v=${i.id.videoId}`,
          source: `YouTube · ${decodeXml(i.snippet.channelTitle)}`,
          date: String(i.snippet.publishedAt || '').slice(0, 10),
          snippet: `publiée le ${String(i.snippet.publishedAt || '').slice(0, 10)} · ${decodeXml(i.snippet.description || '')}`.slice(0, 500),
          platform: 'YouTube',
        }));
        if (items.length) return items;
      }
    } catch (e) {}
  }
  // 2) Sans clé : page de recherche YouTube
  try {
    const r = await timedFetch(`https://www.youtube.com/results?search_query=${encodeURIComponent(query)}&hl=${hl}`, 7000, {
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126 Safari/537.36', 'Accept-Language': hl, Cookie: 'CONSENT=YES+1' },
    });
    if (r.ok) {
      const items = parseYouTubeHtml(await r.text());
      if (items.length) return items;
    }
  } catch (e) {}
  // 3) Dernier recours : moteur de recherche limité à youtube.com
  return (await searchWeb(`site:youtube.com ${query}`, lang).catch(() => [])).map((x) => ({ ...x, platform: 'YouTube' }));
}

async function searchReddit(query) {
  try {
    const r = await timedFetch(`https://www.reddit.com/search.json?q=${encodeURIComponent(query)}&sort=relevance&t=month&limit=6`, 6000, { headers: { 'User-Agent': 'BOUA-Cloud/1.0' } });
    if (!r.ok) throw new Error();
    const j = await r.json();
    return (j?.data?.children || []).map((c) => c.data).filter((d) => d?.permalink).map((d) => ({
      title: String(d.title || '').slice(0, 200),
      uri: `https://www.reddit.com${d.permalink}`,
      source: `Reddit · r/${d.subreddit}`,
      date: d.created_utc ? new Date(d.created_utc * 1000).toISOString().slice(0, 10) : '',
      snippet: `${d.score ?? 0} votes · ${d.num_comments ?? 0} commentaires · ${String(d.selftext || '').slice(0, 300)}`,
      platform: 'Reddit',
    }));
  } catch (e) {
    return [];
  }
}

/** Recherche sur les réseaux demandés, en parallèle (publications publiques indexées) */
export async function searchSocial(platforms, query, lang) {
  const jobs = platforms.slice(0, 5).map(async (p) => {
    if (p === 'youtube') return searchYouTube(query, lang);
    if (p === 'reddit') {
      const r = await searchReddit(query);
      if (r.length) return r;
    }
    const site = SOCIAL_PLATFORMS[p].site;
    const res = await searchWeb(`site:${site} ${query}`, lang).catch(() => []);
    const ok = (u) => {
      try {
        const h = new URL(u).hostname.replace(/^www\.|^m\.|^[a-z]{2}-[a-z]{2}\./, '');
        return h === site || h.endsWith('.' + site) || (p === 'x' && /(^|\.)twitter\.com$/.test(h));
      } catch (e) {
        return false;
      }
    };
    return res.filter((x) => ok(x.uri)).map((x) => ({ ...x, source: `${SOCIAL_PLATFORMS[p].label} · ${x.source}`, platform: SOCIAL_PLATFORMS[p].label }));
  });
  const all = await Promise.all(jobs.map((j) => j.catch(() => [])));
  return all.map((list, i) => ({ platform: SOCIAL_PLATFORMS[platforms[i]].label, items: list.slice(0, 5) }));
}

/** Faits de référence (connus et stables). Injectés seulement si la question touche le sujet. */
const REFERENCE_FACTS = [
  { re: /\b(aes|alliance des [ée]tats du sahel|sahel|mali|burkina|niger)\b/i, text: "L'Alliance des États du Sahel (AES) regroupe TROIS pays : le Mali, le Burkina Faso et le Niger (la Guinée n'en fait PAS partie). Pacte signé en septembre 2023, confédération créée en juillet 2024 ; les trois pays ont quitté la CEDEAO (effectif fin janvier 2025)." },
  { re: /\b(mali|malien|bamako|go[iï]ta)\b/i, text: "Mali : dirigé par le général Assimi Goïta (président de la transition depuis 2021 ; mandat de 5 ans renouvelable accordé en 2025). Les partis politiques ont été dissous en mai 2025. La MINUSMA s'est retirée fin 2023 ; les forces françaises en 2022." },
  { re: /\b(burkina|ouagadougou|traor[ée])\b/i, text: "Burkina Faso : dirigé par le capitaine Ibrahim Traoré depuis septembre 2022." },
  { re: /\b(niger|niamey|tiani)\b/i, text: "Niger : dirigé par le général Abdourahamane Tiani depuis le coup d'État de juillet 2023." },
  { re: /(espagne|españa|espana|spain|s[áa]nchez|feij[óo]o|cortes|congreso)/i, text: "Espagne : le 5 octobre 2026, Pedro Sánchez a dissous les Cortes et convoqué des élections générales ANTICIPÉES pour le dimanche 29 novembre 2026 (décret publié au BOE le 6 octobre 2026). L'ancienne échéance d'août 2027 n'est donc plus valable. Compare avec la date du jour : si le 29 novembre 2026 est passé, ces élections ont déjà eu lieu." },
  { re: /\b(fcfa|cfa|xof|xaf|franc cfa)\b/i, text: "Franc CFA : parité fixe 1 euro = 655,957 FCFA (XOF et XAF)." },
];
export function referenceFacts(text) {
  return REFERENCE_FACTS.filter((f) => f.re.test(text)).map((f) => '- ' + f.text);
}

// Seul le contenu à risque ÉLEVÉ est bloqué : les sujets d'actualité (guerre, terrorisme, politique, élections) restent traités
const SAFETY_SETTINGS = ['HARM_CATEGORY_HARASSMENT', 'HARM_CATEGORY_HATE_SPEECH', 'HARM_CATEGORY_SEXUALLY_EXPLICIT', 'HARM_CATEGORY_DANGEROUS_CONTENT', 'HARM_CATEGORY_CIVIC_INTEGRITY'].map((category) => ({ category, threshold: 'BLOCK_ONLY_HIGH' }));
const NO_TOOLS_NOTE =
  "IMPORTANT : dans cette réponse tu n'as AUCUN outil ni aucune fonction à appeler (pas de recherche Google, pas de navigation). N'essaie jamais d'appeler un outil. Réponds directement en texte, en t'appuyant sur les résultats de recherche fournis dans la question s'il y en a ; sinon sur tes connaissances, en précisant brièvement qu'elles peuvent dater.";
// Questions d'actualité détectées par le serveur (même si le site ne l'a pas signalé)
const NEWSY_RE = /(actuel|actuelle|actuellement|aujourd.hui|en ce moment|r[ée]cent|derni[èe]res? (nouvelles|infos|informations)|actualit|news|situation (au|du|de la|en)|que se passe|qu.est-ce qui se passe|hoy|actualidad|[úu]ltimas noticias|latest|current|today|[ée]lections?|elecci[óo]n|elecciones|scrutin|r[ée]f[ée]rendum|vote|votaci[óo]n|prochaine?s?|pr[óo]xim[oa]s?|\bnext\b|upcoming|cette (semaine|ann[ée]e)|ce (mois|week)|qui (est|dirige|gouverne)|president actuel|pr[ée]sident (de|du|des)|premier ministre|primer ministro|prime minister|gouvernement|gobierno)/i;
const BLOCK_RE = /SAFETY|PROHIBITED|BLOCKLIST|SPII|RECITATION|OTHER|LANGUAGE/;

/* ---------------- DONNÉES EN TEMPS RÉEL (gratuites, sans clé) ---------------- */
// Détection rapide : on n'interroge l'IA (extraction) que si ces mots sont présents
/** Question qui attend un chiffre précis (prix, tarif, taux…) : les titres d'actualité ne suffisent pas → recherche Google */
export const FIGURE_RE = /(\bprix\b|tarifs?\b|co[ûu]te?s?\b|combien (co[ûu]te|vaut|valent|gagne)|precios?\b|cu[áa]nto (cuesta|vale|cobra)|\bprices?\b|how much|\bcours (du|de la|de l)|\btaux\b|salaires?\b|\bsmic\b|\bsmi\b|montant|population|nombre (de|d')|\bgasoil|gazole|gasóleo|diesel|essence|carburant|gasolina)/i;
export const REALTIME_RE = new RegExp(String.raw`(m[ée]t[ée]o|temps qu.il fait|quel temps|temp[ée]rature (à|a|en|au|de|aujourd)|pr[ée]visions? (météo|du temps|pour)|\bil (pleut|neige)\b|\bpluie\b|\bclima\b|qu[ée] tiempo|el tiempo (en|hoy|mañana|para)|\blluvia|weather|forecast|طقس|taux de change|tipo de cambio|exchange rate|cours (de l.|du) ?(euro|dollar|franc|dirham|yen|livre)|\bdevises?\b|\bdivisas?\b|currency|(convertir|conversion|combien (font|fait|vaut|valent)|cu[áa]nto (es|son|vale)n?|how much is)[^.?!
]{0,40}(€|\$|euros?|dollars?|fcfa|f ?cfa|cfa|xof|xaf|usd|eur|gbp|dirhams?|yens?|yuans?|livres? sterling|francs? (cfa|suisses?)|pesos?|nairas?|cedis?)\b|\b\d[\d\s.,]*\s?(€|\$|euros?|dollars?|fcfa|f ?cfa|cfa|xof|xaf|usd|eur|gbp|dirhams?|yens?|yuans?|livres? sterling|francs? (cfa|suisses?)|pesos?|nairas?|cedis?)\s+(en|à|a|in|to|vers)\s+(€|\$|euros?|dollars?|fcfa|f ?cfa|cfa|xof|xaf|usd|eur|gbp|dirhams?|yens?|yuans?|livres? sterling|francs? (cfa|suisses?)|pesos?|nairas?|cedis?)\b|quelle heure|qu.elle heure est|heure (actuelle|locale)|qu[ée] hora|what time|fuseau horaire)`, 'i');

const WMO = { 0: 'ciel dégagé', 1: 'plutôt dégagé', 2: 'partiellement nuageux', 3: 'couvert', 45: 'brouillard', 48: 'brouillard givrant', 51: 'bruine légère', 53: 'bruine', 55: 'bruine forte', 61: 'pluie faible', 63: 'pluie', 65: 'pluie forte', 66: 'pluie verglaçante', 67: 'pluie verglaçante forte', 71: 'neige faible', 73: 'neige', 75: 'neige forte', 77: 'grains de neige', 80: 'averses faibles', 81: 'averses', 82: 'averses violentes', 85: 'averses de neige', 86: 'fortes averses de neige', 95: 'orage', 96: 'orage avec grêle', 99: 'orage violent avec grêle' };
// Monnaies à parité fixe avec l'euro (non publiées par la BCE)
const EUR_PEGS = { XOF: 655.957, XAF: 655.957, KMF: 491.96775 };

async function geocode(city, lang) {
  const r = await timedFetch(`https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(city)}&count=1&language=${['fr', 'es', 'en', 'ar'].includes(lang) ? lang : 'fr'}&format=json`, 6000);
  if (!r.ok) return null;
  const g = (await r.json())?.results?.[0];
  return g ? { name: g.name, country: g.country || '', lat: g.latitude, lon: g.longitude, tz: g.timezone } : null;
}

export async function weatherFor(city, lang) {
  const g = await geocode(city, lang);
  if (!g) return null;
  const r = await timedFetch(
    `https://api.open-meteo.com/v1/forecast?latitude=${g.lat}&longitude=${g.lon}&current=temperature_2m,apparent_temperature,relative_humidity_2m,wind_speed_10m,weather_code&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max&timezone=auto&forecast_days=4`,
    7000
  );
  if (!r.ok) return null;
  const d = await r.json();
  const c = d.current || {};
  const days = (d.daily?.time || []).map((t, i) => `${t} : ${WMO[d.daily.weather_code[i]] || '—'}, ${Math.round(d.daily.temperature_2m_min[i])}°C / ${Math.round(d.daily.temperature_2m_max[i])}°C, risque de pluie ${d.daily.precipitation_probability_max?.[i] ?? '?'} %`);
  return {
    text: `MÉTÉO ${g.name} (${g.country}) — relevé de ${c.time || 'maintenant'} (heure locale) : ${WMO[c.weather_code] || '—'}, ${c.temperature_2m} °C (ressenti ${c.apparent_temperature} °C), humidité ${c.relative_humidity_2m} %, vent ${c.wind_speed_10m} km/h.\nPrévisions :\n- ${days.join('\n- ')}`,
    source: { uri: `https://open-meteo.com/en/docs#latitude=${g.lat}&longitude=${g.lon}`, title: `Météo ${g.name} — Open-Meteo (${(c.time || '').slice(0, 10)})` },
  };
}

export async function currencyFor(from, to, amount) {
  from = String(from || 'EUR').toUpperCase().slice(0, 3);
  to = String(to || 'USD').toUpperCase().slice(0, 3);
  const amt = Number(amount) > 0 ? Number(amount) : 1;
  // Conversion via l'euro pour gérer les monnaies à parité fixe (FCFA…)
  const toEurRate = async (code) => {
    if (code === 'EUR') return { rate: 1, date: '' };
    if (EUR_PEGS[code]) return { rate: EUR_PEGS[code], date: 'parité fixe' };
    const r = await timedFetch(`https://api.frankfurter.app/latest?from=EUR&to=${code}`, 6000);
    if (!r.ok) return null;
    const j = await r.json();
    return j?.rates?.[code] ? { rate: j.rates[code], date: j.date } : null;
  };
  const [a, b] = await Promise.all([toEurRate(from), toEurRate(to)]);
  if (!a || !b) return null;
  const rate = b.rate / a.rate;
  const date = a.date && a.date !== 'parité fixe' ? a.date : b.date;
  return {
    text: `TAUX DE CHANGE (Banque centrale européenne${EUR_PEGS[from] || EUR_PEGS[to] ? ' + parité fixe FCFA/euro' : ''}, ${date}) : 1 ${from} = ${rate.toFixed(6)} ${to} ; ${amt} ${from} = ${(amt * rate).toFixed(2)} ${to}.`,
    source: { uri: 'https://www.ecb.europa.eu/stats/policy_and_exchange_rates/euro_reference_exchange_rates/html/index.fr.html', title: `Taux de change BCE (${date})` },
  };
}

export async function timeFor(city, lang) {
  const g = await geocode(city, lang);
  if (!g?.tz) return null;
  const now = new Date().toLocaleString('fr-FR', { timeZone: g.tz, weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  return { text: `HEURE LOCALE à ${g.name} (${g.country}, fuseau ${g.tz}) : ${now}.`, source: null };
}

const CURRENCY_NAMES = [
  [/francs? suisses?|\bchf\b/i, 'CHF'], [/f\s?cfa|franc?s? cfa|\bcfa\b|\bxof\b/i, 'XOF'], [/\bxaf\b/i, 'XAF'], [/livres? sterling|\bgbp\b|£/i, 'GBP'],
  [/euros?|\beur\b|€/i, 'EUR'], [/dollars? canadiens?|\bcad\b/i, 'CAD'], [/dollars?|\busd\b|\$/i, 'USD'], [/dirhams?|\bmad\b/i, 'MAD'], [/\byens?\b|\bjpy\b/i, 'JPY'],
  [/yuans?|\bcny\b|renminbi/i, 'CNY'], [/nairas?|\bngn\b/i, 'NGN'], [/cedis?|\bghs\b/i, 'GHS'], [/dinars? alg[ée]riens?|\bdzd\b/i, 'DZD'], [/dinars? tunisiens?|\btnd\b/i, 'TND'],
  [/roupies?|\binr\b/i, 'INR'], [/reals?|\bbrl\b/i, 'BRL'], [/pesos? mexicains?|\bmxn\b/i, 'MXN'],
];
const curCode = (t) => (CURRENCY_NAMES.find(([re]) => re.test(t)) || [])[1] || '';
const PLACE_STOP = /\s+(?:aujourd.hui|demain|ce\s|cette|cet\s|maintenant|actuellement|en ce moment|today|tomorrow|now|right now|this|hoy|mañana|ahora|esta|este|svp|s'il)\b.*$/i;
const cleanPlace = (p) => String(p || '').replace(/[?!.,;:«»"]+.*$/, '').replace(PLACE_STOP, '').trim().slice(0, 60);

/** Lecture instantanée de la question (sans appel IA) : météo, heure, conversion */
export function quickRealtimeIntents(q) {
  const out = { meteo: [], devise: null, heure: [] };
  if (/(po[èe]me|histoire|chanson|conte|r[ée]dige|[ée]cris|code|script|fonction|programme)/i.test(q)) return null; // création, pas une demande de données
  const w =
    q.match(/(?:m[ée]t[ée]o|temps|temp[ée]rature|pleut|pluie|neige|weather|forecast|tiempo|clima|lluvia|llueve)[^?!]*?(?:^|\s)(?:à|a|au|aux|en|sur|pour|in|at|for|para|de)\s+([^?!]{2,60})/i) ||
    q.match(/(?:m[ée]t[ée]o|weather|tiempo|clima)\s+([^?!\s][^?!]{1,40})$/i);
  if (w && !/^(fait|il|libre|pass|r[ée]el|aujourd|demain)/i.test(cleanPlace(w[1])) && cleanPlace(w[1])) out.meteo.push(cleanPlace(w[1]));
  const h = q.match(/(?:quelle heure|qu.elle heure|heure (?:actuelle|locale)|qu[ée] hora|what time)[^?!]*?(?:^|\s)(?:à|a|au|en|in|at|de)\s+([^?!]{2,60})/i);
  if (h) out.heure.push(cleanPlace(h[1]));
  const c = q.match(/(\d[\d\s.,]*)?\s*([a-zà-ÿ$€£ ]{1,25}?)\s+(?:en|à|a|in|to|vers|contre|=)\s+([a-zà-ÿ$€£ ]{1,25})/i);
  if (c && /(convert|conversion|combien|cu[áa]nto|how much|taux|change|cambio|vaut|valent|\d)/i.test(q)) {
    const from = curCode(c[2]);
    const to = curCode(c[3]);
    if (from && to && from !== to) out.devise = { de: from, vers: to, montant: c[1] ? Number(String(c[1]).replace(/\s/g, '').replace(',', '.')) || 1 : 1 };
  }
  if (!out.devise && /(taux de change|tipo de cambio|exchange rate|cours (?:de l.|du))/i.test(q)) {
    const codes = [...new Set(CURRENCY_NAMES.flatMap(([re, code]) => (re.test(q) ? [code] : [])))];
    if (codes.length >= 2) out.devise = { de: codes[0], vers: codes[1], montant: 1 };
    else if (codes.length === 1) out.devise = codes[0] === 'EUR' ? { de: 'EUR', vers: 'USD', montant: 1 } : { de: codes[0], vers: 'EUR', montant: 1 };
  }
  return out.meteo.length || out.heure.length || out.devise ? out : null;
}

/** L'IA (modèle rapide) extrait les demandes de données en temps réel de la question */
async function extractRealtimeIntents(question, apiKeys, candidates) {
  const prompt = `Analyse cette question et réponds UNIQUEMENT en JSON : {"meteo":["ville",...],"devise":{"de":"EUR","vers":"USD","montant":1} ou null,"heure":["ville",...]}. Codes ISO 4217 pour les devises (FCFA = XOF). Listes vides si non demandé. Question : « ${question} »`;
  const lite = [...candidates.filter((m) => /lite/.test(m)), ...candidates.filter((m) => !/lite/.test(m))].slice(0, 2);
  for (const key of apiKeys.slice(0, 1)) {
    for (const m of lite) {
      try {
        const r = await timedFetch(`${GEMINI_BASE}/models/${encodeURIComponent(m)}:generateContent`, 3500, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
          body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: prompt }] }], generationConfig: { temperature: 0, maxOutputTokens: 200, responseMimeType: 'application/json' } }),
        });
        if (!r.ok) continue;
        const t = ((await r.json())?.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('');
        return JSON.parse((t.match(/\{[\s\S]*\}/) || ['{}'])[0]);
      } catch (e) {}
    }
  }
  return null;
}

export async function fetchRealtimeData(intents, lang) {
  if (!intents) return [];
  const jobs = [];
  for (const c of (Array.isArray(intents.meteo) ? intents.meteo : []).slice(0, 3)) if (typeof c === 'string' && c.trim()) jobs.push(weatherFor(c.trim().slice(0, 80), lang).catch(() => null));
  const dv = intents.devise;
  if (dv && typeof dv === 'object' && /^[A-Za-z]{3}$/.test(dv.de || '') && /^[A-Za-z]{3}$/.test(dv.vers || '')) jobs.push(currencyFor(dv.de, dv.vers, dv.montant).catch(() => null));
  for (const c of (Array.isArray(intents.heure) ? intents.heure : []).slice(0, 3)) if (typeof c === 'string' && c.trim()) jobs.push(timeFor(c.trim().slice(0, 80), lang).catch(() => null));
  return (await Promise.all(jobs)).filter(Boolean);
}

/** Image gratuite sans clé (Pollinations) — renvoie { mimeType, data(base64) } ou null */
async function freeImage(prompt, aspectRatio, seed, retry = true) {
  const dims = { '1:1': [1024, 1024], '16:9': [1280, 720], '9:16': [720, 1280], '4:3': [1024, 768] }[aspectRatio] || [1024, 1024];
  const url = `https://image.pollinations.ai/prompt/${encodeURIComponent(String(prompt).slice(0, 800))}?width=${dims[0]}&height=${dims[1]}&nologo=true&safe=true&seed=${seed || Math.floor(Math.random() * 1e6)}`;
  try {
    const r = await timedFetch(url, 45000, { headers: { 'User-Agent': 'BOUA-Cloud/1.0' } });
    // Service gratuit occupé (trop de demandes à la fois) : une seconde chance après une courte pause
    if (retry && (r.status === 429 || r.status >= 500)) {
      await new Promise((res) => setTimeout(res, 2000));
      return freeImage(prompt, aspectRatio, (Number(seed) || 1) + 101, false);
    }
    const type = (r.headers.get('content-type') || '').split(';')[0];
    if (!r.ok || !/^image\/(png|jpeg|webp)$/.test(type)) return null;
    const buf = new Uint8Array(await r.arrayBuffer());
    if (buf.length < 2000 || buf.length > 6 * 1024 * 1024) return null;
    let bin = '';
    for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
    return { mimeType: type, data: btoa(bin) };
  } catch (e) {
    return null;
  }
}

/* ---------------- Validation de la requête ---------------- */
function sanitizeContents(contents) {
  if (!Array.isArray(contents) || contents.length === 0 || contents.length > MAX_CONTENTS) throw new Error('Conversation invalide');
  return contents.map((c) => {
    const role = c?.role === 'model' ? 'model' : 'user';
    const parts = (Array.isArray(c?.parts) ? c.parts : []).slice(0, 20).map((p) => {
      if (typeof p?.text === 'string') return { text: p.text.slice(0, 400000) };
      if (p?.inlineData && /^image\/(png|jpeg|webp|gif|heic|heif)$/.test(p.inlineData.mimeType || '') && typeof p.inlineData.data === 'string') {
        return { inlineData: { mimeType: p.inlineData.mimeType, data: p.inlineData.data } };
      }
      return { text: '' };
    });
    return { role, parts: parts.length ? parts : [{ text: '' }] };
  });
}

/* ---------------- Gestionnaire principal ---------------- */
export default async function handler(req, ctx) {
  const startedAt = Date.now();
  const origin = allowedOrigin(req);
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });
  if (req.method === 'GET') {
    // Retour de la connexion Google (Gmail)
    const gu = new URL(req.url);
    if (gu.searchParams.has('state') && (gu.searchParams.has('code') || gu.searchParams.has('error'))) return oauthCallback(req);
    // ⚙️ Automatisations : déclenchement programmé (GitHub Actions / Vercel Cron)
    if (gu.searchParams.has('cron')) {
      // Espaces et ligne vide autour du code ignorés (copier-coller) ; le code lui-même doit rester identique
      const secret = env('CRON_SECRET').trim();
      const sent = (req.headers.get('authorization') || '').replace(/^\s*Bearer\s+/i, '').trim();
      const bg = gu.searchParams.has('bg') && typeof ctx?.waitUntil === 'function';
      const okCode = Boolean(secret) && sent === secret;
      // Réveil en arrière-plan (&bg=1) accepté sans code : il ne lance QUE les tâches déjà à l'heure (verrou nextRun,
      // jamais deux fois), ne renvoie aucune donnée, et au plus un réveil par minute et par instance.
      if (!okCode && !bg) return new Response('Non autorisé', { status: 401 });
      const wakeOk = okCode || Date.now() - lastWake > 60000;
      if (bg && wakeOk) lastWake = Date.now();
      // &bg=1 (cron-job.org coupe après 30 s) : on répond tout de suite et les tâches continuent en arrière-plan
      if (bg) {
        if (wakeOk) ctx.waitUntil(runDueAutomations().catch((e) => { logEvent('automatisations', String(e?.message || e).slice(0, 160)); }));
        return new Response(JSON.stringify({ ok: true, demarre: true }), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
      }
      const encoder = new TextEncoder();
      const stream = new ReadableStream({
        async start(controller) {
          controller.enqueue(encoder.encode('BOUA automatisations : démarrage\n'));
          try { controller.enqueue(encoder.encode(JSON.stringify(await runDueAutomations()) + '\n')); } catch (e) { controller.enqueue(encoder.encode(JSON.stringify({ ok: false, error: String(e.message || e) }) + '\n')); }
          controller.close();
        },
      });
      return new Response(stream, { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
    }
    // Diagnostic sans secret : https://boua-ia.vercel.app/api/chat
    const keys = geminiKeys();
    const m = keys.length ? await resolveModels(keys[0]) : { text: [], image: [] };
    const ok = engineKeys();
    const moteurs = { gemini: keys.length > 0, chatgpt: Boolean(ok.openai), claude: Boolean(ok.claude), deepseek: Boolean(ok.deepseek) };
    return new Response(JSON.stringify({ service: 'BOUA Cloud', version: 54, moteurs, clesConfigurees: keys.length, modelesTexte: m.text.slice(0, 8), modelesImage: m.image.slice(0, 3), modelesVideo: (m.video || []).slice(0, 3), modelesEcartes: [...badModels.entries()].filter(([, t]) => t > Date.now()).map(([n]) => n), moteursSansCredit: [...deadEngines.entries()].filter(([, t]) => t > Date.now()).map(([e]) => e), gmailConfigure: googleOAuthReady(), youtubeConfigure: googleOAuthReady(), facebookConfigure: facebookReady(), instagramDemande: fbWantsInstagram(), automatisationsConfigurees: autoReady(), cronConfigure: Boolean(env('CRON_SECRET')), derniersEvenements: EVENTS.slice(-15) }, null, 2), {
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }
  if (req.method !== 'POST') return jsonError(405, 'Méthode non autorisée', origin);
  if (req.headers.get('origin') && !origin) return jsonError(403, 'Origine non autorisée', '');

  // Clés Gemini du serveur (rotation automatique si une clé atteint son quota)
  const apiKeys = geminiKeys();
  const apiKey = apiKeys[0];
  const otherKeys = engineKeys();
  if (!apiKey && !otherKeys.openai && !otherKeys.claude && !otherKeys.deepseek) return jsonError(503, 'BOUA Cloud non configuré : ajoutez GEMINI_API_KEY dans Vercel (Settings → Environment Variables), puis redéployez.', origin);

  // 1. Authentification
  const auth = req.headers.get('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return jsonError(401, 'Connectez-vous à votre compte BOUA AI pour utiliser BOUA Cloud.', origin);
  let user;
  try {
    user = await verifyFirebaseIdToken(token);
  } catch (e) {
    return jsonError(401, e.message || 'Session invalide', origin);
  }
  const isGuest = user.firebase?.sign_in_provider === 'anonymous';
  const ip = (req.headers.get('x-forwarded-for') || req.headers.get('x-real-ip') || '').split(',')[0].trim();
  if (rateLimited(user.sub, isGuest ? 10 : RATE_LIMIT_PER_MIN) || (ip && rateLimited('ip:' + ip, 40))) {
    return jsonError(
      429,
      isGuest ? 'Limite invité atteinte (10 messages par minute). Créez un compte gratuit pour 20 messages par minute.' : 'Trop de messages en une minute. Patientez quelques secondes.',
      origin
    );
  }

  // 2. Lecture et validation
  const len = Number(req.headers.get('content-length') || 0);
  if (len > MAX_BODY_BYTES) return jsonError(413, 'Message trop volumineux (images trop lourdes ?)', origin);
  let body;
  try {
    const raw = await req.text();
    if (raw.length > MAX_BODY_BYTES) return jsonError(413, 'Message trop volumineux', origin);
    body = JSON.parse(raw);
  } catch (e) {
    return jsonError(400, 'Requête invalide', origin);
  }

  /* ---------- 🔌 Plugins (GitHub, Vercel, Supabase, Netlify) ---------- */
  if (body.mode === 'plugin-connect' || body.mode === 'plugin-action' || body.mode === 'plugin-oauth-start') return handlePluginMode(body, user, isGuest, origin, req);
  if (typeof body.mode === 'string' && body.mode.startsWith('auto-')) return handleAutoMode(body, user, isGuest, origin);

  /* ---------- 📎 Télécharger un fichier créé par Claude ---------- */
  if (body.mode === 'claude-file') {
    const st = await openPlugin(String(body.token || ''));
    if (!st || st.p !== 'claude-file' || st.u !== user.sub || !/^file_[\w-]+$/.test(st.id || '')) return jsonError(403, 'Ce fichier appartient à un autre compte.', origin);
    if (st.exp < Date.now()) return jsonError(410, 'Ce lien a expiré : demandez à Claude de recréer le fichier.', origin);
    if (!otherKeys.claude) return jsonError(503, 'Claude n’est pas configuré.', origin);
    const r = await timedFetch(`https://api.anthropic.com/v1/files/${st.id}/content`, 20000, { headers: { 'x-api-key': otherKeys.claude, 'anthropic-version': '2023-06-01' } });
    if (!r.ok) return jsonError(r.status === 404 ? 404 : 502, r.status === 404 ? 'Fichier introuvable : demandez à Claude de le recréer.' : 'Téléchargement impossible pour le moment. Réessayez.', origin);
    return new Response(r.body, { headers: { ...corsHeaders(origin), 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
  }

  /* ---------- Paramètres : état des moteurs IA (aucune clé n'est jamais renvoyée) ---------- */
  if (body.mode === 'engines-status') {
    const json = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders(origin) } });
    const isAdmin = await isOwner(user);
    const now = Date.now();
    const mk = (id, configured, extra = {}) => ({ id, nom: ENGINE_LABELS[id], configure: configured, sansCredit: engineDead(id), ...extra });
    const engines = [
      mk('gemini', apiKeys.length > 0, { cles: apiKeys.length, modelesEcartes: [...badModels.entries()].filter(([, t]) => t > now).map(([n]) => n).slice(0, 6) }),
      mk('claude', Boolean(otherKeys.claude)),
      mk('openai', Boolean(otherKeys.openai)),
      mk('deepseek', Boolean(otherKeys.deepseek)),
    ];
    let order = (env('BOUA_ENGINE_ORDER') || 'gemini,claude,openai,deepseek').split(',').map((x) => x.trim().toLowerCase()).filter((x) => ENGINE_LABELS[x]);
    if (!isGuest && otherKeys.claude && (env('BOUA_AUTO_ENGINE') || 'haiku').toLowerCase() === 'haiku') order = ['claude', ...order.filter((x) => x !== 'claude')];
    const out = { version: 54, isAdmin, adminConfigure: true, invite: isGuest, ordre: order, moteurCode: (env('BOUA_CODE_ENGINE') || 'claude').toLowerCase(), engines };
    // 💶 Dépenses : tout pour le propriétaire, seulement les siennes pour les autres comptes
    if (!isGuest && autoReady()) {
      try {
        const day = spendDay();
        const pick = (d) => Object.fromEntries(['claude', 'openai', 'deepseek', 'gemini', 'visiteurs'].map((k) => [k, Number(d[k]) || 0]));
        if (isAdmin) {
          const [j, m] = await Promise.all([readSpend(`jour_${day}`), readSpend(`mois_${day.slice(0, 7)}`)]);
          out.depenses = { jour: pick(j), mois: pick(m), limiteCompte: DAILY_LIMIT(), limiteVisiteurs: DAILY_TOTAL() };
        } else out.maConso = { jour: Number((await readSpend(`compte_${day}_${user.sub}`)).total) || 0, limite: DAILY_LIMIT() };
      } catch (e) { out.depensesErreur = 'Compteur momentanément indisponible.'; }
    }
    if (!isAdmin) return json(out);
    // Administrateur : solde DeepSeek (seul fournisseur qui l'expose) + test réel des moteurs si demandé
    const errMsg = async (r) => { try { const j = await r.json(); return String(j?.error?.message || j?.message || j?.error || '').slice(0, 160); } catch (e) { return ''; } };
    const classify = (st, msg) => /credit|balance|quota|billing|insufficient|payment/i.test(msg) || st === 402 ? 'crédit épuisé' : st === 401 || st === 403 ? 'clé refusée' : st === 429 ? 'limite atteinte (réessayez)' : st >= 500 ? 'service surchargé' : `erreur ${st}`;
    const ds = engines.find((e) => e.id === 'deepseek');
    if (otherKeys.deepseek) {
      try {
        const r = await timedFetch('https://api.deepseek.com/user/balance', 8000, { headers: { Authorization: `Bearer ${otherKeys.deepseek}`, Accept: 'application/json' } });
        if (r.ok) {
          const j = await r.json();
          ds.solde = (j.balance_infos || []).map((b) => `${b.total_balance} ${b.currency}`).join(' · ') || '0';
          ds.disponible = Boolean(j.is_available);
        } else ds.solde = classify(r.status, await errMsg(r));
      } catch (e) { ds.solde = 'indisponible'; }
    }
    if (body.test && ENGINE_LABELS[body.test] && body.test !== 'free') {
      const t = body.test;
      const ping = [{ role: 'user', parts: [{ text: 'Réponds seulement : OK' }] }];
      let res = { ok: false, detail: 'non configuré' };
      try {
        if (t === 'gemini' && apiKeys.length) {
          const models = await resolveModels(apiKey);
          const m = models.text.find((x) => /flash-lite/.test(x) && !isBad(x)) || models.text.find((x) => !isBad(x)) || models.text[0];
          const r = await timedFetch(`${GEMINI_BASE}/models/${encodeURIComponent(m)}:generateContent`, 15000, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey }, body: JSON.stringify({ contents: ping, generationConfig: { maxOutputTokens: 5 } }) });
          res = r.ok ? { ok: true, detail: `répond (${m})` } : { ok: false, detail: classify(r.status, await errMsg(r)) };
        } else if (t !== 'gemini' && otherKeys[t]) {
          const model = await resolveOtherModel(t, otherKeys[t]);
          const r = await callOtherEngine(t, otherKeys[t], model, ping, '', { timeoutMs: 15000, maxTokens: 5 });
          if (r.ok) {
            try { r.body?.cancel(); } catch (e) {}
            res = { ok: true, detail: `répond (${model})` };
            deadEngines.delete(t);
          } else {
            const msg = await errMsg(r);
            res = { ok: false, detail: classify(r.status, msg) };
            if (/crédit|clé refusée/.test(res.detail)) deadEngines.set(t, Date.now() + 20 * 60 * 1000);
          }
        }
      } catch (e) { res = { ok: false, detail: 'trop lent / injoignable' }; }
      out.test = { engine: t, ...res };
      engines.find((e) => e.id === t).sansCredit = engineDead(t);
    }
    return json(out);
  }

  /* ---------- Transcription vocale (conversation vocale sur Android / navigateurs sans reconnaissance) ---------- */
  if (body.mode === 'transcribe') {
    const json = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders(origin) } });
    const mime = String(body.audio?.mimeType || '').split(';')[0].toLowerCase();
    const data = String(body.audio?.data || '');
    if (!/^audio\/(webm|ogg|mp4|mpeg|wav|x-wav|aac|m4a|3gpp|flac)$/.test(mime) || !data || data.length > 6_000_000 || !/^[A-Za-z0-9+/=]+$/.test(data)) return jsonError(400, 'Audio invalide', origin);
    if (!apiKeys.length) return jsonError(503, 'Transcription indisponible : aucune clé Gemini configurée.', origin);
    const lang = { fr: 'français', es: 'espagnol', en: 'anglais', ar: 'arabe' }[String(body.lang || 'fr')] || 'français';
    const models = await resolveModels(apiKey);
    const list = [...models.text.filter((m) => /flash/.test(m) && !isBad(m))].slice(0, 3);
    for (const key of apiKeys.slice(0, 4)) {
      for (const m of list) {
        try {
          const r = await timedFetch(`${GEMINI_BASE}/models/${encodeURIComponent(m)}:generateContent`, 15000, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
            body: JSON.stringify({
              contents: [{ role: 'user', parts: [{ inlineData: { mimeType: mime, data } }, { text: `Transcris exactement ce que dit la personne (langue probable : ${lang}). Réponds uniquement avec la transcription, sans commentaire. Si on n'entend aucune parole, réponds une chaîne vide.` }] }],
              generationConfig: { temperature: 0, maxOutputTokens: 1024 },
            }),
          });
          if (r.status === 429 || r.status === 403) break; // clé suivante
          if (!r.ok) continue;
          const t = ((await r.json())?.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('').trim();
          return json({ text: t.slice(0, 4000), model: m });
        } catch (e) {}
      }
    }
    return jsonError(502, 'Transcription impossible pour le moment. Réessayez.', origin);
  }

  /* ---------- Vidéo réaliste (Veo) : nécessite une clé Google ayant accès à Veo ---------- */
  if (body.mode === 'video-start' || body.mode === 'video-status' || body.mode === 'video-file') {
    if (!apiKeys.length) return jsonError(503, 'Vidéo réaliste indisponible : aucune clé Gemini configurée.', origin);
    const json = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders(origin) } });
    const keyIdx = Math.min(apiKeys.length - 1, Math.max(0, Number(body.keyIndex) || 0));
    const errText = async (r) => {
      try {
        return String((await r.json())?.error?.message || '').slice(0, 300);
      } catch (e) {
        return '';
      }
    };

    if (body.mode === 'video-start') {
      if (isGuest) return jsonError(403, 'Créez un compte gratuit pour utiliser la vidéo réaliste.', origin);
      const prompt = String(body.prompt || '').trim().slice(0, 1500);
      if (!prompt) return jsonError(400, 'Description de la vidéo manquante.', origin);
      const vids = (await resolveModels(apiKey)).video || [];
      if (!vids.length) {
        return jsonError(403, 'Vidéo réaliste (Veo) non disponible avec vos clés Google : cette fonction demande en général l’offre payante de Google AI Studio. Le Studio Vidéo crée à la place une vidéo animée avec des images IA.', origin);
      }
      let last = '';
      for (let k = 0; k < apiKeys.length; k++) {
        for (const vm of vids.slice(0, 3)) {
          const r = await timedFetch(`${GEMINI_BASE}/models/${encodeURIComponent(vm)}:predictLongRunning`, 20000, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKeys[k] },
            body: JSON.stringify({ instances: [{ prompt }], parameters: { aspectRatio: body.aspectRatio === '9:16' ? '9:16' : '16:9' } }),
          }).catch((e) => null);
          if (r && r.ok) {
            const op = await r.json();
            if (op?.name) return json({ operation: op.name, keyIndex: k, model: vm });
          }
          last = r ? (await errText(r)) || `HTTP ${r.status}` : 'délai dépassé';
        }
      }
      return jsonError(402, `Veo a refusé la génération (souvent : offre payante requise ou quota épuisé). Détail : ${last}`, origin);
    }

    const op = String(body.operation || '');
    if (!/^models\/[\w.-]+\/operations\/[\w-]+$/.test(op)) return jsonError(400, 'Opération vidéo invalide.', origin);
    const st = await timedFetch(`${GEMINI_BASE}/${op}`, 15000, { headers: { 'x-goog-api-key': apiKeys[keyIdx] } }).catch(() => null);
    if (!st || !st.ok) return jsonError(502, 'Suivi de la vidéo impossible pour le moment.', origin);
    const data = await st.json();
    if (data.error) return jsonError(502, `Génération vidéo échouée : ${String(data.error.message || '').slice(0, 300)}`, origin);
    if (!data.done) return json({ done: false });
    const resp = data.response || {};
    const uri = resp.generateVideoResponse?.generatedSamples?.[0]?.video?.uri || resp.generatedVideos?.[0]?.video?.uri || resp.videos?.[0]?.uri || '';
    if (!uri) return jsonError(502, 'Vidéo terminée mais introuvable (contenu peut-être filtré par Google).', origin);
    if (body.mode === 'video-status') return json({ done: true });
    // SÉCURITÉ : téléchargement uniquement depuis les serveurs Google, avec la clé côté serveur
    if (!/^https:\/\/generativelanguage\.googleapis\.com\//.test(uri)) return jsonError(400, 'Adresse vidéo non autorisée.', origin);
    const file = await fetch(uri, { headers: { 'x-goog-api-key': apiKeys[keyIdx] }, redirect: 'follow' });
    if (!file.ok) return jsonError(502, 'Téléchargement de la vidéo impossible.', origin);
    return new Response(file.body, { status: 200, headers: { 'Content-Type': 'video/mp4', 'Cache-Control': 'no-store', ...corsHeaders(origin) } });
  }

  let contents;
  let pristineContents;
  try {
    contents = sanitizeContents(body.contents);
    pristineContents = JSON.parse(JSON.stringify(contents));
  } catch (e) {
    return jsonError(400, e.message, origin);
  }
  const isImage = body.mode === 'image';
  const pdfDocs = sanitizePdfs(body.pdfs); // PDF lus directement par Claude
  const plain = Boolean(body.noSearch); // ex. scénario de vidéo : aucune recherche web / temps réel
  const speed = body.speed === 'fast' ? 'fast' : 'quality';
  let system = typeof body.systemInstruction === 'string' ? body.systemInstruction.slice(0, 60000) : '';
  // Partie qui change à chaque question (date, mémoire, extraits de documents) : séparée pour le cache de Claude
  const dynamic = typeof body.systemDynamic === 'string' ? body.systemDynamic.slice(0, 60000) : '';
  const systemFixed = system;
  if (dynamic) system = `${system}\n\n${dynamic}`;
  const temperature = Math.min(1.2, Math.max(0, Number(body.temperature) || 0.5));

  // 3. Appel Gemini : pour chaque clé, essaie les modèles dans l'ordre jusqu'à obtenir une réponse
  const wantWeb = Boolean(body.web || body.webSearch || body.search || body.googleSearch) && !isImage;
  const ATTEMPT_TIMEOUT_MS = 12000; // délai max d'attente d'un modèle avant de passer au suivant
  const callOnce = async (key, model, withWeb, override) => {
    const payload = { contents: override || (gemFull ? geminiContentsWithPdfs(contents, pdfDocs) : contents) };
    // Gemini choisi : exécution de code en plus (calculs exacts, analyse de données)
    const codeTool = gemFull && !override && speed === 'quality';
    // Sans outil de recherche : on interdit explicitement tout appel de fonction
    // (sinon le modèle tente une « recherche Google » inexistante → MALFORMED_FUNCTION_CALL, réponse vide)
    if (!isImage) payload.systemInstruction = { parts: [{ text: (system ? system + '\n\n' : '') + (withWeb || codeTool ? '' : NO_TOOLS_NOTE) + (codeTool ? '\n[OUTILS] Exécution de code : utilise-la pour les calculs exacts et l’analyse de données, puis donne le résultat en texte ou tableau Markdown.' : '') }] };
    payload.generationConfig = isImage
      ? { responseModalities: ['TEXT', 'IMAGE'], ...(body.aspectRatio ? { imageConfig: { aspectRatio: String(body.aspectRatio).slice(0, 8) } } : {}) }
      : {
          temperature,
          maxOutputTokens: Math.min(65536, Math.max(1024, Number(body.maxTokens) || (speed === 'fast' ? 16384 : 32768))),
          ...(/gemini-3|latest/.test(model) && !noThinkCfg.has(model) ? { thinkingConfig: { thinkingLevel: speed === 'fast' || override ? 'low' : gemFull ? 'high' : 'medium' } } : {}),
        };
    if (!isImage) payload.safetySettings = SAFETY_SETTINGS; // actualité, politique, conflits : informer sans bloquer
    if (withWeb) payload.tools = [{ google_search: {} }];
    if (codeTool && !/lite/.test(model)) payload.tools = [...(payload.tools || []), { code_execution: {} }];
    const url = isImage ? `${GEMINI_BASE}/models/${encodeURIComponent(model)}:generateContent` : `${GEMINI_BASE}/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), isImage ? 90000 : ATTEMPT_TIMEOUT_MS);
    try {
      // SÉCURITÉ : la clé part dans un en-tête, jamais dans l'URL
      let res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key }, body: JSON.stringify(payload), signal: ctrl.signal });
      if (res.status === 400 && payload.tools?.some((t) => t.code_execution)) {
        // Exécution de code (ou son mélange avec la recherche Google) refusée par ce modèle : on la retire
        logEvent('gemini-code-refuse', model);
        payload.tools = payload.tools.filter((t) => !t.code_execution);
        if (!payload.tools.length) delete payload.tools;
        res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key }, body: JSON.stringify(payload), signal: ctrl.signal });
      }
      if (res.status === 400 && payload.generationConfig?.thinkingConfig) {
        const msg = await res.clone().text().catch(() => '');
        if (/thinking/i.test(msg)) {
          noThinkCfg.add(model); // ce modèle n'accepte pas le réglage : on le retire et on relance
          logEvent('reglage-reflexion-refuse', model);
          delete payload.generationConfig.thinkingConfig;
          res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key }, body: JSON.stringify(payload), signal: ctrl.signal });
        }
      }
      return res;
    } catch (e) {
      if (e.name === 'AbortError') return new Response(JSON.stringify({ error: { message: `${model} trop lent (délai dépassé)` } }), { status: 504 });
      throw e;
    } finally {
      clearTimeout(timer);
    }
  };
  const readErr = async (r) => {
    try {
      const j = await r.json();
      return String(j?.error?.message || '').slice(0, 400);
    } catch (e) {
      return '';
    }
  };

  // Recherche web BOUA (indépendante de Gemini) pour les questions d'actualité
  let webResults = [];
  const lastUserQ = [...contents].reverse().find((c) => c.role === 'user');
  const qText0 = String(body.query || lastUserQ?.parts?.map((p) => p.text || '').join(' ') || '').slice(0, 600);
  const rawUserText = String(lastUserQ?.parts?.map((p) => p.text || '').join(' ') || '').slice(0, 2000); // avant ajout des résultats de recherche
  const socialPlatforms = isImage || plain ? [] : detectSocial(qText0);
  const newsy = !isImage && !plain && (Boolean(body.mustSearch) || NEWSY_RE.test(qText0) || socialPlatforms.length > 0);
  if (!isImage && !plain && (newsy || (wantWeb && body.alwaysSearch))) {
    const lastUser = [...contents].reverse().find((c) => c.role === 'user');
    const userText = String(body.query || lastUser?.parts?.map((p) => p.text || '').join(' ') || '');
    const lang0 = String(body.lang || 'fr');
    const kw = searchKeywords(userText);
    // En parallèle : titres d'actualité + extraits de pages web (DuckDuckGo) + résumé Wikipédia
    const socialQuery = socialPlatforms.length ? socialKeywords(userText) : '';
    const [news, web, wiki, social] = await Promise.all([
      searchNews(socialQuery || userText, lang0).catch(() => []),
      socialPlatforms.length ? Promise.resolve([]) : searchWeb(kw + ' ' + new Date().getFullYear(), lang0).catch(() => []),
      socialPlatforms.length ? Promise.resolve([]) : searchWikipedia(kw, lang0).catch(() => []),
      socialPlatforms.length ? searchSocial(socialPlatforms, socialQuery, lang0).catch(() => []) : Promise.resolve([]),
    ]);
    const socialItems = social.flatMap((g) => g.items);
    logEvent('reseaux', socialPlatforms.length ? `${socialPlatforms.join(',')} « ${socialQuery} » → ${social.map((g) => g.platform + ':' + g.items.length).join(' ')}` : '');
    webResults = [...socialItems, ...news.slice(0, socialItems.length ? 4 : 8)];
    // Wikipédia seulement si l'article parle vraiment du sujet (un mot important de la question dans son titre)
    const norm = (x) => String(x || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    const qWords = norm(searchKeywords(userText)).split(/\s+/).filter((w) => w.length >= 4);
    const wikiOk = wiki.filter((w) => qWords.some((q) => norm(w.title).includes(q.slice(0, Math.max(4, q.length - 2)))));
    const extra = [...web.filter((w) => w.snippet).slice(0, 5), ...wikiOk.slice(0, 1)];
    for (const x of extra) if (!webResults.some((w) => w.uri === x.uri)) webResults.push(x);
    const facts = referenceFacts(userText);
    if ((webResults.length || facts.length || socialPlatforms.length) && lastUser) {
      const today = new Date().toISOString().slice(0, 10);
      let block = `\n\n[INFORMATIONS VÉRIFIÉES — consultées le ${today}. RÈGLES STRICTES : 1) n'affirme QUE ce qui est écrit ci-dessous, dans les faits de référence ou dans les résultats de TA PROPRE recherche web (Google ou autre) si tu en as une ; 2) ne déduis jamais un fait à partir d'un simple titre (un titre qui cite plusieurs pays ne veut pas dire qu'ils sont alliés) ; 3) si la réponse (un prix, un chiffre…) n'est pas ci-dessous, utilise ta recherche web pour la trouver ; seulement si elle reste introuvable, dis « je n'ai pas pu le vérifier » au lieu de deviner ; 4) cite la source et la date de chaque fait important ; 5) en cas de contradiction, la source la plus récente l'emporte.]\n`;
      if (facts.length) block += `\nFAITS DE RÉFÉRENCE (sûrs) :\n${facts.join('\n')}\n`;
      if (socialPlatforms.length) {
        block += `\nRÉSULTATS RÉSEAUX SOCIAUX (recherche « ${socialQuery} ») — RÈGLES : ce sont des PUBLICATIONS, pas des faits vérifiés : attribue chaque contenu à son auteur (« selon la vidéo de la chaîne X sur YouTube… »), donne le lien, la date et les chiffres (vues, votes) SEULEMENT s'ils figurent ci-dessous ; ne les invente jamais ; signale quand une publication contredit des sources fiables ; si une plateforme n'a rien donné, dis-le clairement (« je n'ai pas trouvé de publication publique sur TikTok ») et rappelle que Facebook, Instagram, TikTok et X ne montrent qu'une partie de leurs contenus aux moteurs de recherche.\n`;
        for (const g of social) {
          block += `\n### ${g.platform}\n` + (g.items.length ? g.items.map((r, i) => `${i + 1}. ${r.title} — ${r.source}${r.date ? ` (${r.date})` : ''}\n   Lien : ${r.uri}${r.snippet ? `\n   ${String(r.snippet).replace(/\s+/g, ' ').slice(0, 400)}` : ''}`).join('\n') : 'Aucune publication publique trouvée.') + '\n';
        }
      }
      if (news.length) block += `\nACTUALITÉS (titres, Google Actualités) :\n` + news.map((r, i) => `${i + 1}. ${r.title}${r.source ? ` — ${r.source}` : ''}${r.date ? ` (${r.date})` : ''}`).join('\n') + '\n';
      if (extra.length) block += `\nEXTRAITS DE PAGES (contenu réel) :\n` + extra.map((r) => `• ${r.title}${r.source ? ` — ${r.source}` : ''} : ${String(r.snippet || '').replace(/\s+/g, ' ').slice(0, 700)}`).join('\n');
      lastUser.parts = [...lastUser.parts, { text: block }];
    }
  }

  // Ordre des moteurs : préférence de l'utilisateur, sinon Gemini (gratuit) puis les autres en secours
  const configured = { gemini: apiKeys.length > 0, claude: Boolean(otherKeys.claude), openai: Boolean(otherKeys.openai), deepseek: Boolean(otherKeys.deepseek) };
  const baseOrder = (env('BOUA_ENGINE_ORDER') || 'gemini,claude,openai,deepseek').split(',').map((x) => x.trim().toLowerCase().replace('chatgpt', 'openai')).filter((x) => x in configured);
  let wanted = String(body.engine || 'auto').toLowerCase().replace('chatgpt', 'openai');
  // Modèle précis choisi par l'utilisateur → [moteur, version]
  const VARIANTS = {
    gemini: ['gemini', 'flash'], 'gemini-flash': ['gemini', 'flash'], 'gemini-pro': ['gemini', 'pro'],
    claude: ['claude', 'sonnet'], sonnet: ['claude', 'sonnet'], opus: ['claude', 'opus'], haiku: ['claude', 'haiku'],
    openai: ['openai', 'full'], 'openai-pro': ['openai', 'pro'], 'openai-mini': ['openai', 'mini'],
    deepseek: ['deepseek', 'pro'], 'deepseek-pro': ['deepseek', 'pro'], 'deepseek-flash': ['deepseek', 'flash'],
  };
  // Invités sans compte : Gemini Flash seulement (les IA payantes sont réservées aux comptes connectés)
  let guestNote = '';
  if (isGuest && VARIANTS[wanted] && !(VARIANTS[wanted][0] === 'gemini' && VARIANTS[wanted][1] === 'flash')) {
    guestNote = `${{ gemini: 'Gemini Pro', claude: 'Claude', openai: 'ChatGPT', deepseek: 'DeepSeek' }[VARIANTS[wanted][0]]} → réservé aux comptes connectés : créez un compte gratuit`;
    if (body.engineOnly) return jsonError(403, guestNote, origin);
    wanted = 'auto';
  }
  const variant = VARIANTS[wanted]?.[1] || '';
  if (VARIANTS[wanted]) wanted = VARIANTS[wanted][0];
  const claudeTier = wanted === 'claude' ? variant : '';
  // IA choisie par l'utilisateur → toutes ses fonctions (désactivables : GEMINI_TOOLS / OPENAI_TOOLS / DEEPSEEK_TOOLS = 0)
  const gemFull = wanted === 'gemini' && !isImage && env('GEMINI_TOOLS') !== '0';
  const TOOLS_ENV = { claude: 'CLAUDE_TOOLS', openai: 'OPENAI_TOOLS', deepseek: 'DEEPSEEK_TOOLS' };
  const fullFor = (e) => wanted === e && !isImage && Boolean(TOOLS_ENV[e]) && env(TOOLS_ENV[e]) !== '0';
  let order = (wanted in configured ? [wanted, ...baseOrder.filter((x) => x !== wanted)] : baseOrder).filter((e) => configured[e]);
  if (body.engineOnly && wanted in configured) order = configured[wanted] ? [wanted] : []; // mode /comparer : un seul moteur
  // SITES / APPLICATIONS / CODE : Claude Sonnet passe en premier (meilleur en code), Gemini reste en secours.
  // Désactivable avec BOUA_CODE_ENGINE=gemini (ou un autre moteur).
  const codeEngine = (env('BOUA_CODE_ENGINE') || 'claude').toLowerCase().replace('chatgpt', 'openai');
  // Fichier demandé (Excel, Word, CSV…) : Claude le crée vraiment avec du code
  const fileTask = !isImage && body.task !== 'code' && FILE_RE.test(rawUserText) && !/\b(site|application|appli|page web|html|javascript|kotlin|pwa)\b/i.test(rawUserText);
  const codeTask = !isImage && !fileTask && (body.task === 'code' || CODE_TASK_RE.test(rawUserText));
  if (codeTask && wanted === 'auto' && !body.engineOnly && configured[codeEngine] && !engineDead(codeEngine) && order.includes(codeEngine)) {
    order = [codeEngine, ...order.filter((e) => e !== codeEngine)];
  }
  // MODE AUTO : Claude Haiku répond en premier (rapide, économique), Gemini puis les autres en secours.
  // Invités sans compte : Gemini, pour protéger le crédit. Désactivable avec BOUA_AUTO_ENGINE=gemini.
  const autoHaiku = wanted === 'auto' && !isImage && !codeTask && !body.engineOnly && !isGuest && configured.claude && !engineDead('claude') && (env('BOUA_AUTO_ENGINE') || 'haiku').toLowerCase() === 'haiku';
  if (autoHaiku) order = ['claude', ...order.filter((e) => e !== 'claude')];
  if (isImage) order = body.fast ? [] : order.filter((e) => e === 'gemini'); // images : Gemini puis service gratuit
  if (isGuest && !isImage) order = order.filter((e) => e === 'gemini');
  if (!order.length && !isImage) return jsonError(503, `Moteur ${ENGINE_LABELS[wanted] || wanted} non configuré sur le serveur.`, origin);

  let candidates = [];
  if (configured.gemini) {
    const models = await resolveModels(apiKey);
    const allCandidates = (isImage ? models.image : models.text).slice(0, 8);
    const freshCandidates = allCandidates.filter((m) => !isBad(m));
    candidates = freshCandidates.length ? freshCandidates : allCandidates;
    if (!isImage) {
      // VITESSE : questions simples → modèles « Lite » d'abord ; puis le dernier modèle qui a fonctionné en tête
      if (speed === 'fast' && !newsy && !FIGURE_RE.test(qText0)) candidates = [...candidates.filter((m) => /lite/.test(m)), ...candidates.filter((m) => !/lite/.test(m))];
      // Exactitude : pour l'actualité, les modèles précis passent avant les modèles « lite »
      if (newsy || FIGURE_RE.test(qText0)) candidates = [...candidates.filter((m) => !/lite/.test(m)), ...candidates.filter((m) => /lite/.test(m))];
      const good = lastGood[speed];
      if (good && candidates.includes(good) && !(newsy && /lite/.test(good))) candidates = [good, ...candidates.filter((m) => m !== good)];
    }
    // Gemini Pro choisi : les modèles Pro d'abord, Flash en secours (si la clé n'a pas accès à Pro)
    if (!isImage && wanted === 'gemini' && variant === 'pro') {
      const pro = (models.pro || []).filter((m) => !isBad(m));
      candidates = [...pro.slice(0, 3), ...candidates.filter((m) => !pro.includes(m))];
    }
  }

  /*
   * TEMPS RÉEL SANS ERREUR 504 : la réponse au navigateur s'ouvre IMMÉDIATEMENT (Vercel exige un début
   * de réponse en moins de 25 s). Les essais se font ensuite dans le flux, avec un signal de vie toutes
   * les 8 s. Une erreur finale est envoyée comme événement : data: {"error":{...}}
   */
  const { readable, writable } = new TransformStream();
  const writer = writable.getWriter();
  const enc = new TextEncoder();
  const send = (str) => writer.write(enc.encode(str)).catch(() => {});
  const reasonOf = (status, msg) => {
    if (status === 401 || status === 403) return 'clé refusée';
    if (status === 402 || /insufficient|balance|billing|credit/i.test(msg)) return 'crédit épuisé';
    if (status === 429) return /limit:\s*0\b/.test(msg) ? 'pas de quota gratuit' : 'quota épuisé';
    if (status === 504) return 'trop lent';
    if (status === 404 || /no longer available|not found|not supported|does not exist/i.test(msg)) return 'modèle indisponible';
    return `erreur ${status}`;
  };

  (async () => {
    const ping = setInterval(() => send(': ping\n\n'), 8000);
    await send(': ouverture BOUA Cloud\n\n');
    const tried = [];
    let lastMsg = 'Aucun moteur n’a répondu.';
    if (guestNote) tried.push(guestNote);
    // 💶 Dépense de chaque réponse, enregistrée sans ralentir l'affichage
    const owner = await isOwner(user);
    const spend = (engine, model, u) => {
      if (!u) return;
      const job = recordSpend(engine, usageCost(engine, model, u), user, owner);
      if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(job); else spendJobs.push(job);
    };
    const spendJobs = [];
    const sendMeta = (engine, model, webUsed) =>
      send(
        `data: ${JSON.stringify({
          boua: {
            engine,
            engineLabel: engineLabelFor(engine, model),
            model,
            webAvailable: webUsed || webResults.length > 0,
            searched: webResults.length > 0,
            sources: webResults.map((r) => ({ uri: r.uri, title: `${r.title}${r.source ? ' — ' + r.source : ''}${r.date ? ' (' + r.date + ')' : ''}` })),
            // Pourquoi l'IA choisie n'a pas répondu (affiché dans BOUA en touchant « au lieu de … »)
            ...(tried.length ? { skipped: tried.slice(0, 4).map((t) => String(t).slice(0, 220)) } : {}),
          },
        })}\n\n`
      );

    try {
      /* ---------- Données en temps réel : météo, devises, heure (chiffres exacts + sources) ---------- */
      let realtimeHit = false;
      if (!isImage && !plain && apiKeys.length && candidates.length) {
        const lastUserRt = [...contents].reverse().find((c) => c.role === 'user');
        const q = String(body.query || lastUserRt?.parts?.map((p) => p.text || '').join(' ') || '').slice(0, 500);
        if (REALTIME_RE.test(q)) {
          await send(`data: ${JSON.stringify({ boua: { progress: 'Consultation des données en temps réel…' } })}\n\n`);
          // Limite stricte : jamais plus de 5 s d'attente avant que la réponse commence
          const lang = String(body.lang || 'fr');
          const quick = quickRealtimeIntents(q);
          const data = await Promise.race([
            (async () => {
              // 1) lecture instantanée ; 2) si rien de trouvé, l'IA analyse la question
              let d = quick ? await fetchRealtimeData(quick, lang) : [];
              if (!d.length) d = await fetchRealtimeData(await extractRealtimeIntents(q, apiKeys, candidates), lang);
              return d;
            })(),
            new Promise((r) => setTimeout(() => r([]), 6000)),
          ]).catch(() => []);
          if (data.length && lastUserRt) {
            realtimeHit = true;
            // Les chiffres exacts remplacent les titres d'actualité (souvent anciens) : réponse plus juste et plus rapide
            webResults = [];
            lastUserRt.parts = [
              ...lastUserRt.parts.filter((p) => !String(p.text || '').startsWith('\n\n[RÉSULTATS DE RECHERCHE WEB RÉELS')),
              { text: `\n\n[DONNÉES EN TEMPS RÉEL — valeurs exactes obtenues à l'instant. Utilise CES chiffres (n'en invente aucun) et cite la source :]\n${data.map((d) => d.text).join('\n\n')}` },
            ];
            for (const d of data) if (d.source && !webResults.some((w) => w.uri === d.source.uri)) webResults.unshift({ ...d.source, source: '' });
          }
        }
      }

      /* ---------- Recherche approfondie : plan → recherches multi-sources → rapport cité ---------- */
      if (body.deep && !isImage) {
        const lastUser = [...contents].reverse().find((c) => c.role === 'user');
        const question = String(body.query || lastUser?.parts?.map((p) => p.text || '').join(' ') || '').slice(0, 500);
        const lang = String(body.lang || 'fr');
        await send(`data: ${JSON.stringify({ boua: { progress: 'Préparation du plan de recherche…' } })}\n\n`);
        let subQueries = [];
        if (apiKeys.length && candidates.length) {
          const planPrompt = `Découpe cette demande en 3 à 5 requêtes de recherche web courtes et complémentaires (mots-clés, dans la langue la plus pertinente). Date du jour : ${new Date().toISOString().slice(0, 10)}. Demande : « ${question} ». Réponds uniquement par un tableau JSON de chaînes.`;
          outerPlan: for (const key of apiKeys.slice(0, 2)) {
            for (const m of candidates.slice(0, 4)) {
              try {
                const r = await timedFetch(`${GEMINI_BASE}/models/${encodeURIComponent(m)}:generateContent`, 15000, {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
                  body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: planPrompt }] }], generationConfig: { temperature: 0.2, maxOutputTokens: 400 } }),
                });
                if (!r.ok) continue;
                const t = ((await r.json())?.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('');
                const arr = JSON.parse((t.match(/\[[\s\S]*\]/) || ['[]'])[0]);
                subQueries = arr.filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim().slice(0, 150)).slice(0, 5);
                if (subQueries.length) break outerPlan;
              } catch (e) {}
            }
          }
        }
        if (!subQueries.length) subQueries = [question.slice(0, 150)];
        await send(`data: ${JSON.stringify({ boua: { progress: `Recherche en cours : ${subQueries.join(' · ')}` } })}\n\n`);
        const batches = await Promise.all(
          subQueries.map(async (q, i) => {
            const [news, web, wiki] = await Promise.all([searchNews(q, lang), searchWeb(q, lang), i < 2 ? searchWikipedia(q, lang) : Promise.resolve([])]);
            return [...news.slice(0, 4), ...web.slice(0, 4), ...wiki];
          })
        );
        const seenUri = new Set(webResults.map((r) => r.uri));
        for (const r of batches.flat()) {
          if (r && r.uri && !seenUri.has(r.uri) && webResults.length < 24) {
            seenUri.add(r.uri);
            webResults.push(r);
          }
        }
        await send(`data: ${JSON.stringify({ boua: { progress: `${webResults.length} sources trouvées — rédaction du rapport…` } })}\n\n`);
        if (lastUser && webResults.length) {
          const today = new Date().toISOString().slice(0, 10);
          const block =
            `\n\n[RECHERCHE APPROFONDIE — ${webResults.length} sources réelles consultées le ${today}. Rédige un rapport complet et structuré (résumé, analyse détaillée par thème, points de vigilance, conclusion). Cite chaque affirmation avec le numéro de la source entre crochets, ex. [3]. Signale les contradictions entre sources. Termine par une section « Sources » listant les numéros utilisés.]\n` +
            webResults
              .map((r, i) => `[${i + 1}] ${r.title}${r.source ? ` — ${r.source}` : ''}${r.date ? ` (${r.date})` : ''}${r.snippet ? `\n    ${r.snippet}` : ''}`)
              .join('\n');
          lastUser.parts = [...lastUser.parts, { text: block }];
        }
      }

      /** Transmet un flux Gemini ; ne commence qu'au 1er texte réel. Retourne 'ok', 'bloqué (…)' ou 'réponse vide' */
      const pipeGemini = async (r, m, webUsed, cont = false) => {
        const reader = r.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        let started = cont; // en continuation, la méta a déjà été envoyée
        let gotText = false;
        let midBlock = '';
        let sofar = '';
        let finished = false; // finishReason reçu (sinon : flux interrompu)
        let streamErr = '';
        let gemMeta = null;
        let lastFinish = '';
        let block = '';
        const pending = [];
        const handle = async (line) => {
          const l = line.replace(/\r$/, '');
          if (!l.startsWith('data:')) return;
          const d = l.slice(5).trim();
          if (!d) return;
          let j;
          try {
            j = JSON.parse(d);
          } catch (e) {
            return;
          }
          if (j?.error && !started) {
            streamErr = `${j.error.code || ''} ${j.error.status || ''} ${String(j.error.message || '').slice(0, 80)}`.trim();
            return;
          }
          if (j?.usageMetadata) gemMeta = j.usageMetadata;
          const cand = j?.candidates?.[0];
          if (cand?.finishReason) lastFinish = cand.finishReason;
          const hasText = (cand?.content?.parts || []).some((p) => p.text && !p.thought && p.text.trim());
          if (hasText) {
            gotText = true;
            sofar += cand.content.parts.filter((p) => p.text && !p.thought).map((p) => p.text).join('');
          }
          if (cand?.finishReason) finished = true;
          // Coupure en pleine réponse (filtre ou limite de longueur) : on ne transmet pas la fin de flux, on complétera ensuite
          if ((started || hasText) && cand?.finishReason && (BLOCK_RE.test(cand.finishReason) || cand.finishReason === 'MAX_TOKENS')) {
            midBlock = cand.finishReason;
            if (!hasText && cand.finishReason !== 'MAX_TOKENS') block = cand.finishReason;
            if (hasText) {
              const textOnly = { candidates: [{ content: { role: 'model', parts: cand.content.parts.filter((p) => p.text && !p.thought) } }] };
              if (!started) {
                started = true;
                await send(`: modele ${m}\n\n`);
                await sendMeta('gemini', m, webUsed);
              }
              await send(`data: ${JSON.stringify(textOnly)}\n\n`);
            }
            return;
          }
          if (j?.promptFeedback?.blockReason) block = j.promptFeedback.blockReason;
          if (!started && cand?.finishReason && BLOCK_RE.test(cand.finishReason) && !hasText) block = cand.finishReason;
          if (!started && !hasText) {
            pending.push(d);
            return;
          }
          if (!started) {
            started = true;
            await send(`: modele ${m}\n\n`);
            await sendMeta('gemini', m, webUsed);
            for (const p of pending) await send(`data: ${p}\n\n`);
          }
          await send(`data: ${d}\n\n`);
        };
        let broken = false; // vraie coupure réseau (et non une fin de flux normale)
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let k;
            while ((k = buf.indexOf('\n')) >= 0) {
              await handle(buf.slice(0, k));
              buf = buf.slice(k + 1);
            }
          }
        } catch (e) {
          broken = true;
        }
        if (buf) await handle(buf);
        if (gemMeta) spend('gemini', m, geminiUsage(gemMeta));
        if (midBlock && gotText) return { cut: midBlock, sofar };
        // Pas de « finishReason » : soit une vraie coupure, soit un modèle qui ne l'envoie pas.
        // On regarde la fin du texte : une réponse terminée finit par </suggestions> ou par une phrase complète.
        if (gotText && !finished) {
          const tail = sofar.trimEnd();
          const looksDone = /<\/suggestions>\s*$/i.test(tail) || (tail.length > 600 && /[.!?)»\]`*]\s*$/.test(tail));
          // (en continuation, on accepte la suite telle quelle pour ne jamais tourner en boucle)
          if (broken || (!looksDone && !cont)) return { cut: 'INTERRUPTED', sofar };
        }
        if (cont) return gotText ? 'ok' : block ? `suite bloquée (${block})` : 'suite vide';
        if (started) return 'ok';
        if (block) return `réponse bloquée par le filtre Google (${block})`;
        if (streamErr) return `erreur Google ${streamErr}`;
        return `réponse vide${lastFinish ? ' (' + lastFinish + ')' : ''}`;
      };

      /** Réponse coupée en plein milieu : on demande la SUITE (formulation neutre) et on la colle à la suite du texte déjà affiché */
      const finishCutAnswer = async (firstModel, partial, reason = 'SAFETY', fullTextSoFar) => {
        let sofar = fullTextSoFar ?? partial;
        const lengthCut = reason === 'MAX_TOKENS' || reason === 'INTERRUPTED';
        // Pour la suite : d'abord les modèles fiables (non « lite », non écartés), le modèle coupé en dernier
        const models = [...candidates.filter((m) => m !== firstModel && !/lite/.test(m) && !isBad(m)), ...candidates.filter((m) => m !== firstModel && (/lite/.test(m) || isBad(m))), firstModel].slice(0, 3);
        const maxAttempts = lengthCut ? 5 : 3;
        let rounds = 0;
        for (let attempt = 0; attempt < maxAttempts; attempt++) {
          if (++rounds > 8) break;
          // Limite Vercel (~300 s de flux) : on s'arrête à temps et on propose « Continuer »
          if (Date.now() - startedAt > 230000) break;
          const base = lengthCut || attempt === 0 ? contents : pristineContents;
          const conv = [
            ...base,
            { role: 'model', parts: [{ text: sofar.slice(-12000) }] },
            {
              role: 'user',
              parts: [
                {
                  text: lengthCut
                    ? "Ta réponse précédente a été coupée (limite de longueur). Continue EXACTEMENT là où elle s'arrête — au milieu d'un mot, d'une phrase ou d'un bloc de code si besoin — sans rien répéter, sans introduction ni excuse. Si un bloc de code était ouvert, continue le code sans rouvrir de ``` et referme-le à la fin."
                    : "Ta réponse précédente a été coupée. Continue EXACTEMENT là où elle s'arrête (si le dernier mot est coupé, termine-le), sans rien répéter ni t'excuser, de manière factuelle, neutre et équilibrée, comme une agence de presse : faits datés, acteurs, enjeux, perspectives. Aucun détail opérationnel violent.",
                },
              ],
            },
          ];
          try {
            let r = await callOnce(apiKeys[Math.min(attempt, apiKeys.length - 1)], models[attempt % models.length], false, conv);
            // Quota / surcharge : on essaie aussitôt une autre clé
            for (let kk = 0; !r.ok && (r.status === 429 || r.status === 503) && kk < apiKeys.length; kk++) r = await callOnce(apiKeys[kk], models[attempt % models.length], false, conv);
            if (!r.ok) continue;
            const out = await pipeGemini(r, models[attempt % models.length], false, true);
            if (out === 'ok') return true;
            if (out === 'suite vide') {
              logEvent('suite-vide', 'réponse déjà complète');
              return true; // le modèle n'a rien à ajouter : la réponse était terminée
            }
            if (out && out.cut) {
              sofar += out.sofar;
              attempt = out.cut === 'MAX_TOKENS' || out.cut === 'INTERRUPTED' ? Math.max(-1, attempt - 1) : attempt; // longue réponse qui avance : on continue
              if (Date.now() - startedAt > 230000) break;
              continue;
            }
          } catch (e) {}
        }
        // La réponse se termine déjà proprement (questions de suivi présentes) : pas de bouton « Continuer »
        if (/<\/suggestions>\s*$/i.test(sofar.trimEnd())) return true;
        logEvent('suite-impossible', reason);
        await send(`data: ${JSON.stringify({ boua: { incomplete: true } })}\n\n`);
        if (!lengthCut) await send(`data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: '\n\n> ⚠️ La suite de cette réponse a été bloquée par le filtre de sécurité de Google. Cliquez sur « ▶ Continuer » ou reformulez la question.' }] } }] })}\n\n`);
        return true;
      };

      let blockedByFilter = false;
      // VITESSE : la recherche Google intégrée de Gemini ajoute souvent 10 à 40 s.
      // Si BOUA a déjà ses propres résultats (actualités ou données temps réel), on répond directement avec eux.
      // Question d'actualité sans résultats BOUA : la recherche Google de Gemini prend le relais
      // Recherche Google : aussi quand on attend un chiffre précis (les titres d'actualité ne donnent pas le prix du jour)
      const figureQ = FIGURE_RE.test(qText0);
      const useGoogle = (wantWeb || newsy || figureQ || (gemFull && speed === 'quality')) && !realtimeHit && (webResults.length < 3 || figureQ || gemFull);
      if (!isImage) logEvent('preparation', `actualites=${webResults.length} tempsreel=${realtimeHit} google=${useGoogle} ${Date.now() - startedAt} ms`);
      const triedGem = new Set();
      // Limite de crédit du jour : au-delà, seul Gemini répond (le propriétaire n'est pas limité)
      if (!owner && !isImage && order.some((e) => e !== 'gemini')) {
        const why = await paidBlocked(user);
        if (why) {
          tried.push(`IA payantes → ${why}`);
          order = order.filter((e) => e === 'gemini');
          if (!order.length) lastMsg = why;
        }
      }
      for (const engine of order) {
        /* ---------- Gemini : clés × modèles ---------- */
        if (engine === 'gemini' || engine === 'gemini-retry') {
          const retryPass = engine === 'gemini-retry';
          let res = null;
          let model = '';
          let webUsed = false;
          let emptyTries = 0;
          let overloads = 0; // erreurs 503 / « trop lent » : Google surchargé
          // Moteurs de secours réellement utilisables (ceux sans crédit sont ignorés)
          const hasBackup = !isImage && !retryPass && order.some((e) => e !== 'gemini' && e !== 'gemini-retry' && !engineDead(e));
          // 2e passe : les modèles Gemini pas encore essayés, les « lite » (moins chargés) d'abord
          const list = retryPass ? [...candidates.filter((m) => /lite/.test(m)), ...candidates.filter((m) => !/lite/.test(m))].filter((m) => !triedGem.has(m)) : candidates;
          if (retryPass) logEvent('gemini-2e-passe', `${list.length} modèle(s) restant(s)`);
          outer: for (let k = 0; k < apiKeys.length; k++) {
            for (const m of list) {
              if (Date.now() - startedAt > (retryPass ? 75000 : 60000)) break outer; // limite de temps des essais
              triedGem.add(m);
              try {
                const g = useGoogle && !/lite/.test(m);
                let r = await callOnce(apiKeys[k], m, g);
                // Google surchargé (503) : une seconde chance après une courte pause (seulement la 1re fois)
                if (r.status === 503 && overloads === 0) {
                  await new Promise((res) => setTimeout(res, 1200));
                  r = await callOnce(apiKeys[k], m, g);
                }
                let preMsg = '';
                if (!r.ok && g && (r.status === 400 || r.status === 429 || r.status === 504)) {
                  preMsg = await readErr(r);
                  if (!/limit:\s*0\b|no longer available|not found|not supported/i.test(preMsg)) {
                    r = await callOnce(apiKeys[k], m, false); // recherche Google indisponible : on répond sans
                    r.__web = false;
                    preMsg = '';
                  }
                }
                if (r.ok && isImage) {
                  spend('gemini', m, { images: 1 });
                  res = r;
                  model = m;
                  break outer;
                }
                if (r.ok) {
                  let outcome = await pipeGemini(r, m, g && r.__web !== false);
                  // Réponse vide / appel mal formé avec la recherche Google : on relance aussitôt SANS l'outil
                  if (g && r.__web !== false && /^réponse vide/.test(outcome)) {
                    logEvent('google-vide', `${m} ${outcome} → relance sans Google`);
                    const r3 = await callOnce(apiKeys[k], m, false);
                    if (r3.ok) outcome = await pipeGemini(r3, m, false);
                  }
                  if (outcome === 'ok') {
                    if (!/-pro/.test(m)) lastGood[speed] = m;
                    logEvent('ok', `${m} ${speed}${g && r.__web !== false ? ' +google' : ''} ${Date.now() - startedAt} ms`);
                    return;
                  }
                  if (outcome && outcome.cut) {
                    logEvent('reponse-coupee', `${m} ${outcome.cut} (${outcome.sofar.length} car.)`);
                    // Modèle qui coupe ses réponses sans prévenir : on l'écarte 3 h (les prochaines questions iront sur un autre)
                    if (outcome.cut === 'INTERRUPTED') {
                      markBad(m, 3 * 3600 * 1000);
                      if (lastGood[speed] === m) delete lastGood[speed];
                    }
                    await finishCutAnswer(m, outcome.sofar, outcome.cut);
                    return;
                  }
                  if (/^réponse vide/.test(outcome) && /gemini-3|latest/.test(m) && !noThinkCfg.has(m)) {
                    noThinkCfg.add(m);
                    logEvent('vide-avec-reflexion', `${m} ${outcome} → relance sans réglage`);
                    const r2 = await callOnce(apiKeys[k], m, false);
                    if (r2.ok) {
                      const o2 = await pipeGemini(r2, m, false);
                      if (o2 === 'ok') {
                        if (!/-pro/.test(m)) lastGood[speed] = m;
                        return;
                      }
                      if (o2 && o2.cut) {
                        await finishCutAnswer(m, o2.sofar, o2.cut);
                        return;
                      }
                    }
                  }
                  tried.push(`Gemini ${m} → ${outcome}`);
                  logEvent('modele-echec', `${m} → ${outcome}`);
                  if (/bloquée/.test(outcome)) blockedByFilter = true;
                  if (++emptyTries >= 4) break outer; // après 4 modèles vides : moteur suivant / reformulation
                  continue;
                }
                lastMsg = preMsg || (await readErr(r)) || `HTTP ${r.status}`;
                const reason = reasonOf(r.status, lastMsg);
                if (reason === 'modèle indisponible') markBad(m, 6 * 3600 * 1000);
                else if (reason === 'pas de quota gratuit') markBad(m, 3600 * 1000);
                else if (reason === 'quota épuisé') markBad(m, 60 * 1000);
                else if (reason === 'trop lent') markBad(m, 10 * 60 * 1000);
                tried.push(`Gemini ${m}${apiKeys.length > 1 ? ` (clé ${k + 1})` : ''} → ${reason}`);
                logEvent('modele-echec', `${m} → ${reason}`);
                // Google surchargé : on ne fait pas attendre l'utilisateur, on passe tout de suite à DeepSeek / Claude / ChatGPT
                if (r.status === 503 || r.status === 500 || r.status === 504) {
                  overloads++;
                  if (hasBackup && (overloads >= 2 || Date.now() - startedAt > 20000)) {
                    logEvent('bascule', `Google surchargé (${overloads} échecs) → ${order.filter((e) => e !== 'gemini' && !engineDead(e)).join(', ')}`);
                    // Si les moteurs de secours échouent aussi, on reviendra sur les autres modèles Gemini
                    if (!order.includes('gemini-retry')) order.push('gemini-retry');
                    break outer;
                  }
                }
                if (r.status === 400 && reason !== 'modèle indisponible') break outer; // requête refusée : on passe au moteur suivant
                if (r.status === 401 || r.status === 403) break; // clé suivante
              } catch (e) {
                lastMsg = e.message || lastMsg;
              }
            }
          }
          if (!res) continue;
          await send(`: modele ${model}\n\n`);
          await sendMeta('gemini', model, false);
          const data = await res.text();
          await send(`data: ${data.replace(/\n/g, ' ')}\n\n`);
          return;
        }

        /* ---------- ChatGPT / Claude / DeepSeek ---------- */
        const key = otherKeys[engine];
        let model = '';
        let claudeOpts = {};
        // IA choisie par l'utilisateur : on la réessaie toujours (le crédit a pu être rechargé entre-temps)
        if (engineDead(engine) && wanted !== engine) {
          tried.push(`${ENGINE_LABELS[engine]} → ${deadWhy.get(engine) || 'crédit épuisé'} (ignoré quelques minutes)`);
          continue;
        }
        try {
          const tier = engine === 'claude' ? (autoHaiku ? 'haiku' : claudeTier) : wanted === engine ? variant : '';
          model = await resolveOtherModel(engine, key, codeTask ? 'code' : 'chat', tier);
          // IA choisie par l'utilisateur : toutes ses fonctions
          //  Claude / ChatGPT : réflexion, recherche web, exécution de code, PDF · DeepSeek : réflexion (modèle « pro »)
          // (DeepSeek Flash reste en mode rapide, sans réflexion)
          const haikuTools = { webSearch: !realtimeHit && (wantWeb || newsy || FIGURE_RE.test(qText0)), code: speed === 'quality' || fileTask };
          const fullClaude = autoHaiku && engine === 'claude' ? (!plain && env('CLAUDE_TOOLS') !== '0' && (haikuTools.webSearch || haikuTools.code) ? haikuTools : null) : tier && fullFor(engine) && !(engine === 'deepseek' && tier !== 'pro') ? (engine === 'deepseek' ? { thinking: true } : { thinking: true, webSearch: true, code: true }) : null;
          claudeOpts = {
            maxTokens: engine === 'claude' && !codeTask && !fullClaude ? Math.min(Number(body.maxTokens) || 8192, 8192) : body.maxTokens,
            timeoutMs: autoHaiku && engine === 'claude' ? 20000 : fullClaude ? 60000 : undefined, // modèles puissants et outils : plus de temps
            full: fullClaude,
            pdfs: engine === 'claude' || (engine === 'openai' && fullClaude) ? pdfDocs : [],
          };
          const sys = engine === 'claude' ? systemFixed : system;
          if (engine === 'claude') claudeOpts.dynamic = dynamic;
          let r = await callOtherEngine(engine, key, model, contents, sys, claudeOpts);
          if (r.status === 400 && fullClaude) {
            // Outil ou réflexion non disponibles sur ce compte / ce modèle : on réessaie en mode simple
            const why400 = (await readErr(r)) || '';
            if (!/credit|balance/i.test(why400)) {
              logEvent('outils-refuses', `${ENGINE_LABELS[engine]} : mode complet refusé (${why400.slice(0, 120)}) → mode simple`);
              claudeOpts = { ...claudeOpts, full: null, pdfs: engine === 'claude' ? claudeOpts.pdfs : [], plainDeepSeek: engine === 'deepseek' };
              r = await callOtherEngine(engine, key, model, contents, sys, claudeOpts);
            } else r = new Response(JSON.stringify({ error: { message: why400 } }), { status: 400 });
          }
          if (!r.ok) {
            lastMsg = (await readErr(r)) || `HTTP ${r.status}`;
            const why = reasonOf(r.status, lastMsg);
            if (why === 'crédit épuisé' || why === 'clé refusée') {
              deadEngines.set(engine, Date.now() + 20 * 60 * 1000);
              deadWhy.set(engine, why);
              logEvent('moteur-sans-credit', `${ENGINE_LABELS[engine]} → ${why} (ignoré 20 min)`);
            }
            // La raison réelle (message du fournisseur) est gardée pour l'afficher dans BOUA
            tried.push(`${engineLabelFor(engine, model)} (${model}) → ${why} : ${String(lastMsg).replace(/\s+/g, ' ').slice(0, 140)}`);
            if (r.status === 404) { delete otherModelCache[engine]; delete otherModelCache['claude-haiku']; delete otherModelCache['claude-sonnet']; delete otherModelCache['claude-opus']; for (const t of ['full', 'pro', 'mini', 'flash']) delete otherModelCache[`${engine}-${t}`]; }
            continue;
          }
          await send(`: modele ${model}\n\n`);
          await sendMeta(engine, model, false);
          if (engine === 'openai' && claudeOpts.full) {
            const out = await streamOpenAIResponses(r, { send });
            spend(engine, model, out.usage);
            if (out.error) lastMsg = out.error;
            if (out.gotText) return;
            tried.push(`${ENGINE_LABELS[engine]} ${model} → ${out.error ? out.error.slice(0, 80) : 'réponse vide'}`);
            continue;
          }
          if (engine === 'claude') {
            const out = await streamClaude(r, {
              send,
              again: (continuation, container) => callOtherEngine('claude', key, model, contents, sys, { ...claudeOpts, continuation, container }),
            });
            spend(engine, model, out.usage);
            if (out.files.length) {
              const cards = await claudeFileCards(out.files, key, user);
              if (cards.length) {
                if (!out.gotText) { out.gotText = true; await send(`data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: 'Votre fichier est prêt.' }] } }] })}\n\n`); }
                await send(`data: ${JSON.stringify({ boua: { files: cards } })}\n\n`);
              }
            }
            if (out.error) lastMsg = out.error;
            if (out.gotText) return;
            tried.push(`${ENGINE_LABELS[engine]} ${model} → ${out.error ? out.error.slice(0, 80) : 'réponse vide'}`);
            continue;
          }
          // Conversion du flux vers le format Gemini attendu par le site
          const reader = r.body.getReader();
          const dec = new TextDecoder();
          let buf = '';
          let gotText = false;
          let thinkingShown = false;
          let chatU = null;
          const handle = async (line) => {
            const l = line.replace(/\r$/, '');
            if (!l.startsWith('data:')) return;
            const d = l.slice(5).trim();
            if (!d || d === '[DONE]') return;
            try {
              const j = JSON.parse(d);
              if (j?.type === 'error' || j?.error) {
                lastMsg = j.error?.message || 'Erreur';
                return;
              }
              if (j?.usage) chatU = j.usage;
              if (engine === 'deepseek' && !gotText && !thinkingShown && j?.choices?.[0]?.delta?.reasoning_content) {
                thinkingShown = true; // DeepSeek réfléchit avant de répondre
                await send(`data: ${JSON.stringify({ boua: { progress: '💭 DeepSeek réfléchit…', raw: true } })}\n\n`);
              }
              const t = otherStreamText(engine, j);
              if (t) {
                gotText = true;
                await send(`data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: t }] } }] })}\n\n`);
              }
            } catch (e) {}
          };
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let i;
            while ((i = buf.indexOf('\n')) >= 0) {
              await handle(buf.slice(0, i));
              buf = buf.slice(i + 1);
            }
          }
          if (buf) await handle(buf);
          if (chatU) spend(engine, model, chatUsage(chatU));
          if (gotText) return;
          tried.push(`${ENGINE_LABELS[engine]} ${model} → réponse vide`);
        } catch (e) {
          lastMsg = e.message || lastMsg;
          tried.push(`${ENGINE_LABELS[engine]} ${model} → ${lastMsg.slice(0, 80)}`);
        }
      }

      // Images : service gratuit en secours (ou directement en mode « fast »)
      if (isImage) {
        const promptText = contents[contents.length - 1]?.parts?.map((p) => p.text || '').join(' ') || '';
        const img = await freeImage(promptText, body.aspectRatio, body.seed);
        if (img) {
          await sendMeta('free', 'pollinations', false);
          await send(`data: ${JSON.stringify({ candidates: [{ content: { parts: [{ inlineData: img }] } }] })}\n\n`);
          return;
        }
        tried.push('Image gratuite → indisponible');
      }

      // Dernier recours si une réponse a été bloquée ou vide : question reformulée de façon neutre et factuelle
      if (!isImage && configured.gemini && apiKeys.length && candidates.length && tried.some((t) => /bloquée|vide/.test(t))) {
        const note = { text: "\n\n(Consigne : réponds de manière factuelle, neutre et équilibrée, comme une agence de presse ou une encyclopédie : contexte, faits récents datés, acteurs, enjeux humanitaires et perspectives. Aucune incitation, aucun détail opérationnel violent.)" };
        const variants = [
          contents.map((c, i) => (i === contents.length - 1 ? { ...c, parts: [...c.parts, note] } : c)),
          pristineContents.map((c, i) => (i === pristineContents.length - 1 ? { ...c, parts: [...c.parts, note] } : c)),
        ];
        const models = [...candidates.filter((m) => !/lite/.test(m)), ...candidates.filter((m) => /lite/.test(m))].slice(0, 2);
        for (const v of variants) {
          for (const m of models) {
            try {
              let r = await callOnce(apiKeys[0], m, false, v);
              if (r.status === 503) {
                await new Promise((res) => setTimeout(res, 1200));
                r = await callOnce(apiKeys[Math.min(1, apiKeys.length - 1)], m, false, v);
              }
              if (!r.ok) {
                tried.push(`Gemini ${m} (reformulée) → erreur ${r.status}`);
                continue;
              }
              const outcome = await pipeGemini(r, m, false);
              if (outcome === 'ok') return;
              if (outcome && outcome.cut) {
                await finishCutAnswer(m, outcome.sofar, outcome.cut);
                return;
              }
              tried.push(`Gemini ${m} (reformulée) → ${outcome}`);
            } catch (e) {}
          }
        }
      }

      // Tous les moteurs ont échoué
      const summary = tried.join(' • ');
      logEvent('echec', summary);
      console.error('[BOUA Cloud] Échec de tous les moteurs :', summary, '—', lastMsg);
      let message = `Aucun moteur n'a pu répondre. ${summary ? 'Détail : ' + summary + '. ' : ''}Dernier message : ${lastMsg}`;
      if (blockedByFilter || tried.some((t) => /bloquée/.test(t))) {
        message = 'Le filtre de sécurité de Google a bloqué cette réponse. Reformulez la question (par exemple : « Résume les dernières actualités du Mali ») ou réessayez.';
      }
      if (tried.length && tried.every((t) => /quota/.test(t))) {
        message = `Quotas épuisés sur tous les moteurs pour le moment (${summary}). Réessayez dans une minute.`;
      }
      await send(`data: ${JSON.stringify({ error: { message } })}\n\n`);
    } catch (e) {
      await send(`data: ${JSON.stringify({ error: { message: e.message || 'Erreur BOUA Cloud' } })}\n\n`);
    } finally {
      await Promise.allSettled(spendJobs);
      clearInterval(ping);
      writer.close().catch(() => {});
    }
  })();

  return new Response(readable, {
    status: 200,
    headers: {
      ...corsHeaders(origin),
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store, no-transform',
      'X-Content-Type-Options': 'nosniff',
      'X-Accel-Buffering': 'no',
    },
  });
}
