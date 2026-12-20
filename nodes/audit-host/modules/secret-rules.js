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
];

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
    for (let i = 0; i < lineas.length; i++) {
      const linea = lineas[i];
      if (linea.length > 4000) continue;
      rule.re.lastIndex = 0;
      const m = rule.re.exec(linea);
      if (!m) continue;
      const valor = rule.group ? m[rule.group] : m[0];
      out.push({ RuleID: rule.id, Severity: rule.severity, StartLine: i + 1, EndLine: i + 1, Match: ocultar(linea.trim(), valor) });
    }
  }
  // Una misma regla y línea cuenta una vez, aunque dos expresiones la reconozcan.
  const vistos = new Set();
  return out.filter((s) => { const k = `${s.RuleID}|${s.StartLine}`; if (vistos.has(k)) return false; vistos.add(k); return true; });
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
