"use strict";

/**
 * i18n.js: catálogo de mensajes y función t().
 *
 * Catálogos: lib/locales/<idioma>/<área>.json, ficheros planos { "clave.con.puntos": "Texto con {param}" }.
 * Todos los .json de una carpeta de idioma se fusionan; una clave repetida entre ficheros es un error.
 * Idioma activo: setLocale() > LCAUDIT_LANG > "en". Si falta una clave en el idioma activo se usa "en", y si
 * tampoco está, la propia clave (así un hueco se ve en la salida y lo detecta test-i18n.js).
 *
 *   t("host.cpu.title", { model, cores })
 *   t("host.updates.count", { n: 3 })          // plural: claves "x.one" / "x.other" con tpl(key, n, params)
 */

const fs = require("fs");
const path = require("path");

const LOCALES_DIR = path.join(__dirname, "locales");
const FALLBACK = "en";
const catalogs = {};

function cargar(lang) {
  if (catalogs[lang]) return catalogs[lang];
  const dir = path.join(LOCALES_DIR, lang);
  const merged = {};
  let files = [];
  try { files = fs.readdirSync(dir).filter((f) => f.endsWith(".json")).sort(); } catch (_) { /* idioma sin catálogo */ }
  for (const f of files) {
    const part = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    for (const [k, v] of Object.entries(part)) {
      if (Object.prototype.hasOwnProperty.call(merged, k)) throw new Error(`i18n: clave duplicada "${k}" (${lang}/${f})`);
      merged[k] = v;
    }
  }
  catalogs[lang] = merged;
  return merged;
}

function idiomasDisponibles() {
  try { return fs.readdirSync(LOCALES_DIR, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort(); }
  catch (_) { return [FALLBACK]; }
}

function normalizarIdioma(l) {
  const x = String(l || "").toLowerCase().split(/[-_]/)[0];
  return idiomasDisponibles().includes(x) ? x : null;
}

let actual = null;
function setLocale(l) { actual = normalizarIdioma(l); return locale(); }
function locale() { return actual || normalizarIdioma(process.env.LCAUDIT_LANG) || FALLBACK; }

function interpolar(texto, params) {
  if (!params) return texto;
  return texto.replace(/\{(\w+)\}/g, (m, k) => (Object.prototype.hasOwnProperty.call(params, k) && params[k] != null ? String(params[k]) : m));
}

/** Texto de `key` en el idioma activo, con {param} sustituidos. */
function t(key, params) {
  const lang = locale();
  let texto = cargar(lang)[key];
  if (texto === undefined) texto = cargar(FALLBACK)[key];
  if (texto === undefined) return key;
  return interpolar(texto, params);
}

/** Plural: usa key + ".one" si n === 1 y key + ".other" en el resto; {n} disponible. */
function tn(key, n, params) {
  return t(`${key}.${n === 1 ? "one" : "other"}`, Object.assign({ n }, params));
}

/** Subconjunto del catálogo activo cuyas claves empiezan por `prefix` (para enviarlo a los paneles). */
function subconjunto(prefix) {
  const lang = locale();
  const base = cargar(FALLBACK), act = cargar(lang), out = {};
  for (const k of Object.keys(base)) if (k.startsWith(prefix)) out[k] = act[k] !== undefined ? act[k] : base[k];
  return out;
}

module.exports = { t, tn, setLocale, locale, idiomasDisponibles, subconjunto, cargar, FALLBACK };
