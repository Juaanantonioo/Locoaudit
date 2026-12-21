"use strict";

/**
 * run-all.js: ejecuta todas las pruebas de test/manual y sale con 1 si alguna falla.
 * Una prueba falla si termina con código distinto de 0 o imprime una línea con "✗".
 * Las pruebas comprueban textos en castellano, así que se ejecutan con LCAUDIT_LANG=es salvo que se indique otro.
 * Uso: node test/run-all.js [filtro]      (npm test)
 */

const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const dir = path.join(__dirname, "manual");
const filtro = process.argv[2];
const ficheros = fs.readdirSync(dir)
  .filter((f) => /^test-.*\.js$/.test(f) && (!filtro || f.includes(filtro)))
  .sort();

let fallidas = 0;
for (const f of ficheros) {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [path.join(dir, f)], { encoding: "utf8", timeout: 180000, maxBuffer: 1 << 26, env: { ...process.env, LCAUDIT_LANG: process.env.LCAUDIT_LANG || "es" } });
  const salida = `${r.stdout || ""}${r.stderr || ""}`;
  const lineasFallo = salida.split("\n").filter((l) => l.includes("✗"));
  const ok = r.status === 0 && lineasFallo.length === 0;
  console.log(`${ok ? "ok  " : "FAIL"} ${f} (${Date.now() - t0} ms)`);
  if (!ok) {
    fallidas++;
    for (const l of lineasFallo.slice(0, 8)) console.log(`       ${l.trim()}`);
    if (r.status !== 0 && !lineasFallo.length) console.log(`       código de salida ${r.status}${r.error ? ": " + r.error.message : ""}`);
  }
}
console.log(`\n${ficheros.length - fallidas}/${ficheros.length} pruebas correctas`);
process.exit(fallidas ? 1 : 0);
