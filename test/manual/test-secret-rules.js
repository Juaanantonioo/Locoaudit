"use strict";
// Reglas propias de secretos (npm, Google, Docker, .netrc, .git-credentials): aciertos, señuelos, enmascarado y límites.

const fs = require("fs");
const os = require("os");
const path = require("path");
const { escanearReglasExtra } = require("../../nodes/audit-host/modules/secret-rules");

let pass = 0, fail = 0;
const ok = (c, m, d) => { if (c) { pass++; console.log("  ✓ " + m); } else { fail++; console.log("  ✗ " + m + (d ? "\n      " + d : "")); } };

const home = fs.mkdtempSync(path.join(os.tmpdir(), "lca-rules-"));
const put = (rel, txt) => { const f = path.join(home, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, txt); };
const A = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const rep = (n, off = 0) => Array.from({ length: n }, (_, i) => A[(i * 7 + off) % A.length]).join("");

const NPM = "npm_" + rep(36);
const GAPI = "AIza" + rep(35, 3);
const DOCKER = Buffer.from("deploy:" + rep(20)).toString("base64");
const NPMRC = rep(30, 5);
const NETRC = "s3cr3t" + rep(8);
const GITCRED = "p4ss" + rep(10);

put("Projects/web/src/a.js", `const t = "${NPM}";\n`);
put("Projects/web/.npmrc", `//registry.npmjs.org/:_authToken=${NPMRC}\n`);
put("Projects/web/maps.js", `const KEY = "${GAPI}";\n`);
const GAPI_DASH = "AIza" + rep(34, 9) + "-";                  // una clave puede terminar en "-": \b no sirve de cierre
put("Projects/web/maps2.js", `const KEY = "${GAPI_DASH}";\n`);
put(".docker/config.json", `{"auths":{"r.example.com":{"auth":"${DOCKER}"}}}\n`);
put(".netrc", `machine example.com login bob password ${NETRC}\n`);
put(".git-credentials", `https://bob:${GITCRED}@github.com\n`);
// señuelos
put("Projects/web2/.npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n");
put(".docker/other/config.json", `{"auth":"${DOCKER}"}\n`);                 // no es ~/.docker/config.json
put("Projects/x/config.json", `{"auth":"${DOCKER}"}\n`);                    // fuera de .docker
put("Projects/web/doc.md", "Token like npm_<36 chars> and AIza<35 chars>.\n");
put(".docker/config.json.bak", "{}\n");
put("Projects/app/node_modules/p/k.js", `const t="${NPM}";\n`);              // zona excluida
put("Projects/bin.dat", Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(NPM)]).toString("latin1"));

const r = escanearReglasExtra(home, ["**/node_modules"]);
const por = new Map();
for (const x of r.Results) for (const s of x.Secrets) por.set(x.Target + "|" + s.RuleID, s);
const tiene = (t, id) => por.has(t + "|" + id);

console.log("\n1 · Aciertos");
ok(tiene("Projects/web/src/a.js", "npm-access-token"), "token npm_ en un fichero de código");
ok(tiene("Projects/web/.npmrc", "npm-access-token"), "_authToken de .npmrc");
ok(tiene("Projects/web/maps.js", "google-api-key"), "clave de Google");
ok(tiene("Projects/web/maps2.js", "google-api-key"), "clave de Google que termina en guion");
ok(tiene(".docker/config.json", "docker-config-auth"), "auth de ~/.docker/config.json");
ok(tiene(".netrc", "netrc-password"), "contraseña de .netrc");
ok(tiene(".git-credentials", "git-credentials"), "contraseña de .git-credentials");

console.log("\n2 · Señuelos y zonas excluidas");
ok(!r.Results.some((x) => x.Target === "Projects/web2/.npmrc"), "variable ${NPM_TOKEN}: no es un secreto");
ok(!r.Results.some((x) => x.Target.startsWith(".docker/other") || x.Target === "Projects/x/config.json"),
   "config.json con auth fuera de .docker/ no cuenta");
ok(!r.Results.some((x) => x.Target === "Projects/web/doc.md"), "texto con el formato descrito, sin valor");
ok(!r.Results.some((x) => x.Target.includes("node_modules")), "node_modules excluido");
ok(!r.Results.some((x) => x.Target === "Projects/bin.dat"), "fichero binario ignorado");

console.log("\n3 · Enmascarado y forma del resultado");
const todo = JSON.stringify(r.Results);
for (const [n, v] of [["npm", NPM], ["google", GAPI], ["docker", DOCKER], ["npmrc", NPMRC], ["netrc", NETRC], ["git", GITCRED]]) {
  ok(!todo.includes(v) && !todo.includes(v.slice(-10)), `el valor ${n} no aparece en el resultado`);
}
ok(r.Results.every((x) => x.__root === home && x.Class === "secret"), "misma forma que un resultado de Trivy (__root, Class)");
ok(r.Results.every((x) => x.Secrets.every((s) => s.Match.includes("*") && s.StartLine >= 1)), "Match con asteriscos y línea");
ok(r.truncated === null, "recorrido completo sin truncar");

console.log("\n4 · Límites declarados");
ok(escanearReglasExtra(home, [], { maxFiles: 2 }).truncated === "files", "el tope de ficheros se declara como truncado");
ok(escanearReglasExtra(home, [], { deadlineMs: -1 }).truncated === "time", "el tope de tiempo se declara como truncado");

if (process.platform !== "win32") {
  fs.symlinkSync(path.join(home, "Projects"), path.join(home, "enlace"));
  const r2 = escanearReglasExtra(home, ["**/node_modules"]);
  ok(!r2.Results.some((x) => x.Target.startsWith("enlace/")), "no sigue enlaces simbólicos");
}

fs.rmSync(home, { recursive: true, force: true });
console.log(`\n${pass} correctas, ${fail} fallidas`);
process.exit(fail ? 1 : 0);
