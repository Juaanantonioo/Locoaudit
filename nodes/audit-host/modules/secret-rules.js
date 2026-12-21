"use strict";

/**
 * secret-rules.js — credenciales que las reglas integradas de Trivy no detectan.
 *
 * En el corpus de pruebas (experiments E2a) Trivy deja pasar tres tipos: tokens de npm, claves de la API de
 * Google y el campo `auth` de ~/.docker/config.json. Este módulo añade esas reglas, más .netrc y
 * .git-credentials, y devuelve los aciertos con la misma forma que un resultado de Trivy
 * ({ Target, Secrets: [{ RuleID, Severity, StartLine, Match }] }) para que el normalizador los trate igual:
 * misma clasificación por ubicación (ruido, almacenes, carpetas sincronizadas) y mismo enmascarado.
 *
 * Reglas deliberadamente estrictas (formato fijo del proveedor o fichero de credenciales conocido): es mejor
 * perder un secreto raro que llenar el informe de falsos positivos. Nunca devuelve el valor: `Match` sale con
 * el secreto sustituido por asteriscos.
 */

const fs = require("fs");
const path = require("path");

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_FILES = 150000;
const DEADLINE_MS = 60000;

/** Ficheros donde las reglas genéricas darían más ruido que información: dependencias bloqueadas, minificados, mapas, datos. */
const SIN_GENERICAS = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|go\.sum)$|\.(min\.js|map|svg|csv|tsv|log|lock|ipynb|sql|dump|po|pot|xml)$/i;

/** @type {{id:string, severity:string, only?:RegExp, re:RegExp, group?:number}[]} */
const RULES = [
  { id: "npm-access-token", severity: "CRITICAL", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: "npm-access-token", severity: "CRITICAL", only: /(^|\/)\.npmrc$/,
    re: /_authToken\s*=\s*(?!\$\{)([A-Za-z0-9\-_.=+/]{16,})/g, group: 1 },
  { id: "google-api-key", severity: "HIGH", re: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g },
  { id: "docker-config-auth", severity: "HIGH", only: /(^|\/)\.docker\/config\.json$/,
    re: /"auth"\s*:\s*"([A-Za-z0-9+/=]{8,})"/g, group: 1 },
  { id: "netrc-password", severity: "HIGH", only: /(^|\/)\.netrc$/,
    re: /\bpassword\s+(\S{4,})/g, group: 1 },
  { id: "git-credentials", severity: "HIGH", only: /(^|\/)\.git-credentials$/,
    re: /\/\/[^/\s:@]+:([^@\s]{4,})@/g, group: 1 },
  // Genéricas: severidad media, y solo en ficheros que suelen contener configuración o código.
  { id: "pgpass-entry", severity: "HIGH", only: /(^|\/)\.pgpass$/, detect: (l) => detectarPgpass(l) },
  { id: "url-credentials", severity: "MEDIUM", skip: SIN_GENERICAS, detect: (l) => detectarUrlConCredenciales(l) },
  { id: "generic-secret-assignment", severity: "MEDIUM", skip: SIN_GENERICAS, detect: (l, rel) => detectarAsignacion(l, rel) },
];


// ── Reglas genéricas: "palabra clave = valor" y credenciales en URL ───────────────────────────────────────────────
// Menos precisas que las de formato fijo (severidad media), así que filtran por nombre de la clave, por valor
// que no sea un marcador de posición ni una referencia, y por entropía.

/** Nombre de clave que termina en una palabra de credencial: `db_password`, `apiKey`, `CLIENT_SECRET`…
 *  El nombre tiene que acabar ahí: `token_type` o `secretName` no cuentan. */
const CLAVE_FUERTE = "(?:pass(?:word|wd|phrase)?|pwd|secret|passw)";
const CLAVE_TOKEN = "(?:token|api[_-]?key|apikey|access[_-]?key|auth[_-]?key|private[_-]?key|client[_-]?secret|credentials?)";
const ASIGNACION_RE = new RegExp(
  "(?:^|[^A-Za-z0-9])([A-Za-z0-9_.-]*?(" + CLAVE_FUERTE + "|" + CLAVE_TOKEN + "))s?[\"']?\\s*(?:=(?![=>~])|:(?![:=]))\\s*" +
  "(?:\"([^\"\\n]{6,200})\"|'([^'\\n]{6,200})'|([^\\s\"'#;,{}()\\[\\]<>]{6,200})(?![(<.\\[]|->|::))", "i");
const FUERTE_RE = new RegExp("^" + CLAVE_FUERTE + "$", "i");

const MARCADOR_RE = /\$\{|\$\(|\{\{|<[^>]*>|%[sd]|%\(|^\$[A-Za-z_]|\bprocess\.env\b|\bos\.environ\b|\bgetenv\b|\benv\[|\bENV\[|^\*+$|^x{4,}$|^\.{3,}$|^\[|^null$|^none$|^true$|^false$/i;
const PALABRA_RE = /your|example|sample|placeholder|changeme|change_me|change-me|dummy|fake|redacted|replace|todo|secret_here|password_here|insert|enter[_-]|xxxx|0000|1234|test(?:ing)?$|^(?:password|passwd|secret|token|admin|root|user|username|default)$/i;

function entropia(v) {
  const n = new Map();
  for (const c of v) n.set(c, (n.get(c) || 0) + 1);
  let h = 0;
  for (const k of n.values()) { const p = k / v.length; h -= p * Math.log2(p); }
  return h;
}
function clases(v) { return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length; }

/** Devuelve el valor sospechoso de una línea de asignación, o null. */
/** Ficheros de configuración, donde `clave = valor` sin comillas es una asignación real y no código. */
const CONFIG_RE = /(^|\/)(\.env[^/]*|Dockerfile[^/]*|[^/]*\.(?:ya?ml|ini|conf|cfg|properties|toml|json|sh|bash|zsh|env|tfvars|txt|cnf|rc)|[^/.]+)$/i;

function detectarAsignacion(linea, rel) {
  const m = ASIGNACION_RE.exec(linea);
  if (!m) return null;
  const palabra = m[2];
  const valor = m[3] || m[4] || m[5];
  if (m[5] && !CONFIG_RE.test(rel || "")) return null;       // sin comillas, en un fichero de código: casi siempre una expresión
  if (!valor || MARCADOR_RE.test(valor) || PALABRA_RE.test(valor)) return null;
  if (/^(?:https?|file|ftp):\/\/[^:@\s]*$/i.test(valor)) return null;       // URL sin credenciales
  if (/^[./~][\w./-]*$/.test(valor) || /^[\w.-]+\.(?:pem|key|json|txt|yml|yaml|pub|crt|conf|ini)$/i.test(valor)) return null;  // ruta o nombre de fichero
  if (/\s/.test(valor) && valor.split(/\s+/).length > 2) return null;          // frase, no credencial
  if (/^(?:[a-z]+(?:[A-Z][a-z]+)+|[a-z]+(?:_[a-z]+)+)$/.test(valor)) return null; // identificador (camelCase / snake_case)
  if (/^[A-Za-z_][A-Za-z_.:/\-\u00C0-\u017F]*$/.test(valor)) return null;       // solo letras y separadores: expresión de código o texto, no una credencial
  if (/\(\?|\\[dwsb]|\[[^\]]*\]|\|/.test(valor)) return null;                 // expresión regular
  const fuerte = FUERTE_RE.test(palabra);
  const e = entropia(valor);
  if (fuerte) return valor.length >= 8 && e >= 2.8 && clases(valor) >= 2 ? valor : null;
  return valor.length >= 16 && e >= 3.4 && clases(valor) >= 2 ? valor : null;
}

const URL_CRED_RE = /\b[a-z][a-z0-9+.-]{1,15}:\/\/([^\s:@/"'<>]{1,64}):([^\s@/"'<>]{4,100})@[A-Za-z0-9._-]+/i;
function detectarUrlConCredenciales(linea) {
  const m = URL_CRED_RE.exec(linea);
  if (!m) return null;
  const pass = m[2];
  if (MARCADOR_RE.test(pass) || PALABRA_RE.test(pass) || /^(?:pass|password|pwd|secret|user|\*+)$/i.test(pass)) return null;
  if (/^(?:user|usuario|username|youruser|user(?:name)?)$/i.test(m[1]) && /^(?:pass|password)/i.test(pass)) return null;
  return pass;
}

/** Líneas de ~/.pgpass: host:puerto:base:usuario:contraseña. */
function detectarPgpass(linea) {
  const m = /^[^:#\s]+:(?:\d+|\*):[^:\s]+:[^:\s]+:(\S{4,})$/.exec(linea.trim());
  return m && !MARCADOR_RE.test(m[1]) && !PALABRA_RE.test(m[1]) ? m[1] : null;
}

/** Misma semántica que --skip-dirs de Trivy en lo que usa SECRET_SKIP_DIRS: ruta relativa al raíz, o "**\/nombre". */
function crearExcluidor(skipDirs) {
  const rutas = [];
  const nombres = new Set();
  for (const s of skipDirs || []) {
    if (s.startsWith("**/")) nombres.add(s.slice(3));
    else rutas.push(s.replace(/\\/g, "/").replace(/\/+$/, ""));
  }
  return (rel, nombre) => nombres.has(nombre) || rutas.some((r) => rel === r || rel.startsWith(r + "/"));
}

function pareceTexto(buf) {
  const n = Math.min(buf.length, 1024);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return false;
  return true;
}

function ocultar(linea, valor) {
  return linea.replace(valor, "*".repeat(Math.min(valor.length, 40)));
}

function revisarFichero(abs, rel) {
  let buf;
  try { buf = fs.readFileSync(abs); } catch (_) { return []; }
  if (!pareceTexto(buf)) return [];
  const texto = buf.toString("utf8");
  const relNorm = rel.replace(/\\/g, "/");
  const lineas = texto.split(/\r?\n/);
  const out = [];
  for (const rule of RULES) {
    if (rule.only && !rule.only.test(relNorm)) continue;
    if (rule.skip && rule.skip.test(relNorm)) continue;
    for (let i = 0; i < lineas.length; i++) {
      const linea = lineas[i];
      if (linea.length > 4000) continue;
      let valor;
      if (rule.detect) {
        valor = rule.detect(linea, relNorm);
        if (!valor) continue;
      } else {
        rule.re.lastIndex = 0;
        const m = rule.re.exec(linea);
        if (!m) continue;
        valor = rule.group ? m[rule.group] : m[0];
      }
      out.push({ RuleID: rule.id, Severity: rule.severity, StartLine: i + 1, EndLine: i + 1, Match: ocultar(linea.trim(), valor) });
    }
  }
  // Una misma regla y línea cuenta una vez, aunque dos expresiones la reconozcan.
  const vistos = new Set();
  const especificas = new Set(out.filter((x) => !/^(generic-secret-assignment|url-credentials)$/.test(x.RuleID)).map((x) => x.StartLine));
  return out.filter((s) => { if (/^(generic-secret-assignment|url-credentials)$/.test(s.RuleID) && especificas.has(s.StartLine)) return false; const k = `${s.RuleID}|${s.StartLine}`; if (vistos.has(k)) return false; vistos.add(k); return true; });
}

/**
 * Recorre `root` sin seguir enlaces simbólicos.
 * @returns {{ Results: object[], filesScanned: number, truncated: string|null }}
 */
function escanearReglasExtra(root, skipDirs, opts = {}) {
  const excluir = crearExcluidor(skipDirs);
  const deadline = Date.now() + (opts.deadlineMs || DEADLINE_MS);
  const maxFiles = opts.maxFiles || MAX_FILES;
  const Results = [];
  let filesScanned = 0;
  let truncated = null;

  const pila = [""];
  while (pila.length && !truncated) {
    const rel = pila.pop();
    let entradas;
    try { entradas = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch (_) { continue; }
    for (const e of entradas) {
      if (Date.now() > deadline) { truncated = "time"; break; }
      if (filesScanned >= maxFiles) { truncated = "files"; break; }
      const relHijo = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!excluir(relHijo, e.name)) pila.push(relHijo);
        continue;
      }
      if (!e.isFile()) continue;
      const abs = path.join(root, relHijo);
      let st;
      try { st = fs.statSync(abs); } catch (_) { continue; }
      if (st.size === 0 || st.size > MAX_FILE_BYTES) continue;
      filesScanned++;
      const secretos = revisarFichero(abs, relHijo);
      if (secretos.length) Results.push({ Target: relHijo, Class: "secret", Type: "text", Secrets: secretos, __root: root });
    }
  }
  return { Results, filesScanned, truncated };
}

module.exports = { escanearReglasExtra, RULES };
