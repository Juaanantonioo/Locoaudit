"use strict";

/**
 * build-i18n-ui.js: incrusta los textos de los paneles (claves "ui.*" de lib/locales/*) en los 3 ui_template.
 * En cada plantilla, entre los marcadores
 *     /*LCA:I18N:START*\/ ... /*LCA:I18N:END*\/
 * deja `LCA_I18N: { en: {...}, es: {...} },`, que debe ir dentro de `data()` (Dashboard 2.0 ignora
 * cualquier otra opción de nivel superior de un ui-template y avisa con "not supported in a ui-template Vue Component").
 * Idempotente.
 *
 *   node scripts/build-i18n-ui.js          → aplica
 *   node scripts/build-i18n-ui.js --check  → solo verifica
 */

const fs = require("fs");
const path = require("path");
const i18n = require("../lib/i18n");

const ROOT = path.join(__dirname, "..");
const TEMPLATES = ["host", "network", "image"].map((t) => ({ type: t, file: `examples/dashboard-${t}-template.html` }));
const RE = /\/\*LCA:I18N:START\*\/[\s\S]*?\/\*LCA:I18N:END\*\//;

function bloque(prefixes) {
  const out = {};
  for (const lang of i18n.idiomasDisponibles()) {
    const cat = i18n.cargar(lang);
    out[lang] = {};
    for (const k of Object.keys(cat).sort()) if (prefixes.some((p) => k.startsWith(p))) out[lang][k] = cat[k];
  }
  // Cadena JSON literal: sin "</script>" ni separadores de línea de JS que rompan el panel.
  const json = JSON.stringify(out).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  return `/*LCA:I18N:START*/LCA_I18N: ${json},/*LCA:I18N:END*/`;
}

const check = process.argv.includes("--check");
let problemas = 0;
for (const { type, file } of TEMPLATES) {
  const full = path.join(ROOT, file);
  const orig = fs.readFileSync(full, "utf8");
  if (!RE.test(orig)) { console.log(`✗ ${file}: faltan los marcadores LCA:I18N`); problemas++; continue; }
  // ui.report.* (informe exportado, compartido) y ui.<tipo>.* (este panel).
  const nuevo = orig.replace(RE, () => bloque(["ui.report.", `ui.${type}.`, "ui.common."]));
  if (nuevo === orig) { console.log(`= ${file}: al día`); continue; }
  if (check) { console.log(`✗ ${file}: desactualizado`); problemas++; } else { fs.writeFileSync(full, nuevo); console.log(`✓ ${file}: actualizado`); }
}
process.exit(problemas ? 1 : 0);
