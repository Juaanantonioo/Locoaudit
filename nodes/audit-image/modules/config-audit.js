"use strict";

// Configuración insegura de los contenedores, con `docker inspect`.
// high: root y secretos en variables de entorno; medium: puertos en 0.0.0.0 y docker.sock montado.

const { ejecutar }    = require("../../../lib/executor");
const { crearHallazgo }  = require("../../../lib/finding-schema");
const { t } = require("../../../lib/i18n");

const INSPECT_TIMEOUT_MS = 8000;

// Nombres de variable que delatan un secreto.
const SENSITIVE_PATTERNS = ["PASSWORD", "PASSWD", "SECRET", "TOKEN", "CREDENTIAL", "API_KEY", "APIKEY",
  "PRIVATE_KEY", "ACCESS_KEY", "AUTH_KEY"];

// Casan pero no son secretos: claves públicas (GPG_KEYS de las imágenes oficiales) y rutas *_FILE de Docker secrets.
const NOT_SECRET_RE = /^(GPG_KEYS?|.*_KEYRING|.*PUBLIC_KEY.*)$|_FILE$/;

// null si el inspect falla; quien llama lo convierte en hallazgo de comprobación no realizada.
async function inspeccionar(id, format) {
  try {
    const out = await ejecutar(
      `docker inspect ${id} --format "${format}"`,
      INSPECT_TIMEOUT_MS
    );
    return out.trim();
  } catch (_) {
    return null;
  }
}

// JSON de una lista; "null" vale (sin variables o sin montajes).
function esListaJson(out) {
  try {
    const v = JSON.parse(out || "null");
    return v === null || Array.isArray(v);
  } catch (_) {
    return false;
  }
}

// Recibe el ["VAR=value", …] de `{{json .Config.Env}}` y devuelve los nombres sensibles.
function variablesSensibles(envJson) {
  if (!envJson) return [];
  let envList;
  try {
    envList = JSON.parse(envJson);
  } catch (_) {
    return [];
  }
  if (!Array.isArray(envList)) return [];

  return envList
    .map((entry) => {
      const i = String(entry).indexOf("=");
      let nombre;
      let valor;
      if (i < 0) {
        nombre = String(entry);
        valor = "";
      } else {
        nombre = String(entry).slice(0, i);
        valor = String(entry).slice(i + 1);
      }
      return { name: nombre.toUpperCase(), value: valor };
    })
    // Una variable vacía no expone nada.
    .filter(({ name, value }) => value.trim() !== "" && !NOT_SECRET_RE.test(name) &&
      (SENSITIVE_PATTERNS.some((pat) => name.includes(pat)) || /(^|_)PASS$/.test(name)))
    .map(({ name }) => name);
}

// Sufijo correlativo por contenedor: IMG-CFG-001-001, -002…
function idHallazgo(base, n) {
  return `${base}-${String(n + 1).padStart(3, "0")}`;
}

// Comprobación no realizada: se informa, no se da por buena.
function hallazgoInspeccionFallida(name, idx, checks, reason) {
  return crearHallazgo({
    id:        idHallazgo("IMG-CFG-SKIP", idx),
    title:     t("image.cfg.skip.title", { name }),
    severity:  "info",
    evidence:  t("image.cfg.skip.evidence", { checks: checks.join(", "), reason }),
    fix:       t("image.cfg.skip.fix", { name }),
    category:  "image",
    source:    "native",
    isCommand: false,
    skipped:   true,
    kind:      "error",
  });
}

// Los cuatro chequeos de un contenedor; idx solo numera los IDs.
async function auditarContenedor(container, idx) {
  const findings = [];
  const name = container.name || container.id;

  // En paralelo: son tres `docker inspect` independientes.
  const [userOut, envOut, bindsOut] = await Promise.all([
    inspeccionar(container.id, "{{.Config.User}}"),
    inspeccionar(container.id, "{{json .Config.Env}}"),
    inspeccionar(container.id, "{{json .HostConfig.Binds}}"),
  ]);

  // Sin dato no se afirma nada, ni root ni lo contrario. Un JSON ilegible cuenta como sin dato.
  const fallidas = [];
  if (userOut === null)  fallidas.push(t("image.cfg.check.user"));
  if (envOut === null)   fallidas.push(t("image.cfg.check.env"));
  if (bindsOut === null) fallidas.push(t("image.cfg.check.mounts"));
  const ilegibles = [];
  if (envOut !== null && !esListaJson(envOut))     ilegibles.push(t("image.cfg.check.env"));
  if (bindsOut !== null && !esListaJson(bindsOut)) ilegibles.push(t("image.cfg.check.mounts"));
  if (fallidas.length) {
    let motivo;
    if (ilegibles.length) {
      motivo = t("image.cfg.reason.unreadable");
    } else {
      motivo = t("image.cfg.reason.noResponse");
    }
    findings.push(hallazgoInspeccionFallida(name, idx, [...fallidas, ...ilegibles],
      motivo));
  } else if (ilegibles.length) {
    findings.push(hallazgoInspeccionFallida(name, idx, ilegibles, t("image.cfg.reason.badData")));
  }

  const user = userOut ?? "";
  if (userOut !== null && (user === "" || user === "root" || user === "0")) {
    // Parado solo es la configuración con la que volverá a arrancar: por eso baja a medium.
    const enMarcha = container.running === true;
    let titulo;
    let severidad;
    if (enMarcha) {
      titulo = t("image.cfg.root.runningTitle", { name });
      severidad = "high";
    } else {
      titulo = t("image.cfg.root.stoppedTitle", { name });
      severidad = "medium";
    }
    let usuario;
    if (user === "") {
      usuario = t("image.cfg.root.undefinedUser");
    } else {
      usuario = user;
    }
    findings.push(crearHallazgo({
      id:       idHallazgo("IMG-CFG-001", idx),
      title:    titulo,
      severity: severidad,
      evidence: t("image.cfg.root.evidence", { user: usuario }),
      // Gramática del fix: "## " rama, "$ " comando, "> " nota, el resto pasos.
      fix:      t("image.cfg.root.fix"),
      category: "image",
      source:   "native",
    }));
  }

  const sensitiveVars = variablesSensibles(envOut);
  if (sensitiveVars.length > 0) {
    findings.push(crearHallazgo({
      id:       idHallazgo("IMG-CFG-002", idx),
      title:    t("image.cfg.env.title", { name, vars: sensitiveVars.join(", ") }),
      severity: "high",
      evidence: t("image.cfg.env.evidence", { vars: sensitiveVars.join(", ") }),
      // Dos ramas excluyentes según lo que contenga la variable.
      fix:      t("image.cfg.env.fix"),
      category: "image",
      source:   "native",
    }));
  }

  if (container.ports && container.ports.includes("0.0.0.0:")) {
    // El binding se fija al arrancar el contenedor; por eso no se añade el fix de proceso del host.
    const portsFix =
      t("image.cfg.ports.fix");
    findings.push(crearHallazgo({
      id:       idHallazgo("IMG-CFG-003", idx),
      title:    t("image.cfg.ports.title", { name }),
      severity: "medium",
      evidence: t("image.cfg.ports.evidence", { ports: container.ports }),
      fix:      portsFix,
      category: "image",
      source:   "native",
    }));
  }

  let binds = [];
  try { binds = JSON.parse(bindsOut || "[]"); } catch (_) { /* sin montajes legibles */ }
  const hasSock = Array.isArray(binds) &&
    binds.some((b) => typeof b === "string" && b.includes("/var/run/docker.sock"));

  if (hasSock) {
    findings.push(crearHallazgo({
      id:       idHallazgo("IMG-CFG-004", idx),
      title:    t("image.cfg.sock.title", { name }),
      severity: "medium",
      evidence: t("image.cfg.sock.evidence", { binds: binds.join(", ") }),
      fix:      t("image.cfg.sock.fix"),
      category: "image",
      source:   "native",
    }));
  }

  return findings;
}

// Sin Docker devuelve []: el nodo ya ha fallado antes de llamar aquí.
async function auditarConfigDocker(dockerInfo) {
  if (!dockerInfo || dockerInfo.skipped) return [];

  const containers = dockerInfo.containers || [];
  if (containers.length === 0) return [];

  const results = await Promise.allSettled(
    containers.map((c, i) => auditarContenedor(c, i))
  );

  return results.flatMap((r, i) => {
    if (r.status === "fulfilled") {
      return r.value;
    } else {
      return [hallazgoInspeccionFallida(containers[i].name || containers[i].id, i, [t("image.cfg.check.user"), t("image.cfg.check.env"), t("image.cfg.check.mounts")],
            String((r.reason && r.reason.message) || r.reason || t("image.cfg.unexpectedError")))];
    }
  });
}

module.exports = { auditarConfigDocker, variablesSensibles };
