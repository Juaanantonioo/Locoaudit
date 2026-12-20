"use strict";

/**
 * test-i18n.js: los catálogos de idioma están completos y son coherentes.
 * Cada clave existe en todos los idiomas, con los mismos {parámetros}, sin textos vacíos.
 * Uso: node test/manual/test-i18n.js
 */

const i18n = require("../../lib/i18n");

let failed = 0, passed = 0;
function ok(cond, label, detail) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; console.log(`  ✗ ${label}`); if (detail) console.log(`      ${detail}`); }
}
const params = (s) => [...String(s).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(",");

const langs = i18n.idiomasDisponibles();
ok(langs.includes("en") && langs.includes("es"), "hay catálogos en inglés y castellano", langs.join(","));

const base = i18n.cargar("en");
for (const lang of langs) {
  if (lang === "en") continue;
  const cat = i18n.cargar(lang);
  const faltan = Object.keys(base).filter((k) => !(k in cat));
  const sobran = Object.keys(cat).filter((k) => !(k in base));
  ok(faltan.length === 0, `${lang}: tiene todas las claves de en`, faltan.slice(0, 5).join(", ") + (faltan.length > 5 ? ` (+${faltan.length - 5})` : ""));
  ok(sobran.length === 0, `${lang}: no tiene claves que falten en en`, sobran.slice(0, 5).join(", "));
  const distintos = Object.keys(base).filter((k) => k in cat && params(base[k]) !== params(cat[k]));
  ok(distintos.length === 0, `${lang}: mismos {parámetros} que en`, distintos.slice(0, 5).map((k) => `${k}: [${params(base[k])}] vs [${params(cat[k])}]`).join(" | "));
  const vacios = Object.keys(cat).filter((k) => typeof cat[k] !== "string" || !cat[k].trim());
  ok(vacios.length === 0, `${lang}: ningún texto vacío`, vacios.slice(0, 5).join(", "));
}
// Un catálogo en inglés con acentos o signos de apertura casi seguro es castellano sin traducir.
const sospechosos = Object.entries(base).filter(([k, v]) => /[áéíóúñ¿¡]/i.test(v) && !k.startsWith("i18n.selftest"));
ok(sospechosos.length === 0, "en: ningún texto contiene letras o signos del castellano", sospechosos.slice(0, 5).map(([k]) => k).join(", "));

console.log(`\n${passed} correctas, ${failed} fallidas`);
process.exit(failed ? 1 : 0);
