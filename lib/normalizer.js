"use strict";

/** Convierte las salidas raw de los módulos al esquema Finding. */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { t, tn } = require("./i18n");
const { crearHallazgo } = require("./finding-schema");
const { severidadTrivy, severidadMaxima, MEMORY_THRESHOLDS, grupoLynis, severidadLynis, SECURITY_EVENT_RULES } = require("./severity-map");
const { solucionProceso, tipoDeSolucion, servicioDeSistema, DANGEROUS_SERVICES } = require("./process-fix");
const { comandoActualizarTodo, comandoActualizar, comandoInstalar, nombreGestor, gestorPorTipoTrivy } = require("./pkg-manager");
const { correlacionarInicios } = require("./win-logons");
const { textoLynis, solucionLynis, coberturaLynis, urlControlLynis, elegirDiscriminadores } = require("./lynis-i18n");
const { clasificarRutaHost, clasificarRutaImagen, severidadConfig } = require("./secret-context");

function textoOGuion(val, fallback = "—") {
  if (val != null) {
    return String(val);
  } else {
    return fallback;
  }
}

function contador(n) {
  return String(n + 1).padStart(3, "0");
}

/** Severidad según el porcentaje de uso de disco. */
// Umbrales domésticos: un disco al 68 % no es un riesgo.
function severidadDisco(pct) {
  if (pct >= 95) return "critical";
  if (pct >= 90) return "high";
  if (pct >= 85) return "medium";
  return "info";
}

/** Severidad de RAM por plataforma. En macOS siempre "info": el kernel usa toda la que hay. */
function severidadMemoria(usedPct, platform) {
  const thresholds = MEMORY_THRESHOLDS[platform] || MEMORY_THRESHOLDS.linux;
  if (thresholds.critical !== null && usedPct >= thresholds.critical) return "high";
  if (thresholds.warn !== null && usedPct >= thresholds.warn) return "medium";
  return "info";
}

/** Cómo mirar los procesos en cada SO: top/htop no existen en Windows. */
function solucionRevisarCpu(platform) {
  if (platform === "win32") {
    return t("normalizer.a.cpu.fix.win32");
  }
  if (platform === "darwin") {
    return t("normalizer.a.cpu.fix.darwin");
  }
  return t("normalizer.a.cpu.fix.linux");
}

function desdeCpuMemoria(raw, platform) {
  if (!raw) return [];
  if (raw.skipped) return [hallazgoOmisionNativa("HOST-CPU-SKIP", t("normalizer.a.cpu.skipLabel"), raw, "cpu")];
  const findings = [];
  const plat = platform || raw.platform || process.platform;

  if (raw.cpu) {
    const { model, cores, loadAvg, usagePercent, usageSampleMs } = raw.cpu;
    // Windows no tiene carga media: trae usagePercent, una muestra puntual (siempre info).
    let cargaStr;
    if (typeof usagePercent === "number" && Number.isFinite(usagePercent)) {
      let segundos;
      if (typeof usageSampleMs === "number" && usageSampleMs > 0) {
        segundos = usageSampleMs / 1000;
      } else {
        segundos = 1;
      }
      cargaStr = t("normalizer.a.cpu.load.usage", { usage: usagePercent, seconds: segundos });
    } else if (Array.isArray(loadAvg)) {
      cargaStr = `Load avg: 1m: ${loadAvg[0]?.toFixed(2)}, 5m: ${loadAvg[1]?.toFixed(2)}, 15m: ${loadAvg[2]?.toFixed(2)}`;
    } else if (plat === "win32") {
      // Fallo de medida, no un 0.
      cargaStr = t("normalizer.a.cpu.load.unmeasured");
    } else {
      cargaStr = t("normalizer.a.cpu.load.unavailable");
    }

    let cpuSev = "info";
    if (typeof usagePercent !== "number" && Array.isArray(loadAvg) && loadAvg[0] != null && cores > 0) {
      const ratio = loadAvg[0] / cores;
      if (ratio >= 1.5) cpuSev = "high";
      else if (ratio >= 0.8) cpuSev = "medium";
    }

    let arreglo;
    if (cpuSev !== "info") {
      arreglo = solucionRevisarCpu(plat);
    } else {
      arreglo = null;
    }
    findings.push(
      crearHallazgo({
        id: "HOST-CPU-001",
        title: t("normalizer.a.cpu.title", { model: String(model), cores: String(cores) }),
        severity: cpuSev,
        evidence: t("normalizer.a.cpu.evidence", { model: String(model), cores: String(cores), load: cargaStr }),
        fix: arreglo,
        category: "cpu",
        source: "native",
      })
    );
  }

  if (raw.memory) {
    const { totalGiB, usedGiB, freeRatio } = raw.memory;
    let usedRatio;
    if (freeRatio != null) {
      usedRatio = 1 - freeRatio;
    } else {
      usedRatio = null;
    }
    let usedPct;
    if (usedRatio != null) {
      usedPct = Math.round(usedRatio * 100);
    } else {
      usedPct = null;
    }

    if (plat === "darwin") {
      // macOS reporta la RAM al 95-99 % por la gestión unificada: informativo.
      findings.push(
        crearHallazgo({
          id: "HOST-MEM-INF",
          title: t("normalizer.a.mem.mac.title"),
          severity: "info",
          evidence: t("normalizer.a.mem.mac.evidence", { total: String(totalGiB), used: String(usedGiB), pct: String(usedPct ?? "?") }),
          fix: null,
          category: "memory",
          source: "native",
        })
      );
    } else {
      let sev;
      if (usedPct != null) {
        sev = severidadMemoria(usedPct, plat);
      } else {
        sev = "info";
      }
      let arreglo;
      if (sev !== "info") {
        arreglo = t("normalizer.a.mem.fix");
      } else {
        arreglo = null;
      }
      findings.push(
        crearHallazgo({
          id: "HOST-MEM-001",
          title: t("normalizer.a.mem.title", { pct: String(usedPct ?? "?") }),
          severity: sev,
          evidence: t("normalizer.a.mem.evidence", { total: String(totalGiB), used: String(usedGiB), pct: String(usedPct ?? "?") }),
          fix: arreglo,
          category: "memory",
          source: "native",
        })
      );
    }
  }

  return findings;
}

/** Comprobación nativa que no se pudo hacer (el módulo lanzó): info, pero contada como no realizada. */
function hallazgoOmisionNativa(id, label, raw, category) {
  const kind = raw.kind || "error";
  return crearHallazgo({
    id,
    title: t("normalizer.a.omission.title", { label }),
    severity: "info",
    evidence: t("normalizer.a.omission.evidence", {
      reason: String(raw.reason || t("normalizer.a.noDetail")).trim().replace(/(?<!\.\.)\.?$/, "."),
    }),
    fix: t("normalizer.a.omission.fix"),
    category,
    source: "native",
    isCommand: false,
    skipped: true,
    kind,
    notApplicable: esNoAplica(kind),
  });
}

/** Findings a partir de las particiones de disk-storage.js. */
function desdeDisco(partitions) {
  if (partitions && partitions.skipped) return [hallazgoOmisionNativa("HOST-DISK-SKIP", t("normalizer.a.disk.skipLabel"), partitions, "disk")];
  if (!Array.isArray(partitions)) return [];
  return partitions.map((p, i) => {
    const sev = severidadDisco(p.usedPercent);
    // Los demás montajes del mismo sistema de ficheros van en la evidencia.
    let otros;
    if (Array.isArray(p.mounts)) {
      otros = p.mounts.filter((m) => m !== p.mount);
    } else {
      otros = [];
    }
    let compartido;
    if (otros.length) {
      compartido = t("normalizer.a.disk.sharedWith", { mounts: otros.join(", ") });
    } else {
      compartido = "";
    }
    let arreglo;
    if (sev !== "info") {
      arreglo = t("normalizer.a.disk.fix", { mount: String(p.mount) });
    } else {
      arreglo = null;
    }
    return crearHallazgo({
      id: `HOST-DISK-${contador(i)}`,
      title: t("normalizer.a.disk.title", { mount: String(p.mount), pct: String(p.usedPercent) }),
      severity: sev,
      evidence: t("normalizer.a.disk.evidence", {
        mount: String(p.mount), total: String(p.totalGB), used: String(p.usedGB), free: String(p.freeGB),
        pct: String(p.usedPercent), shared: compartido,
      }),
      fix: arreglo,
      category: "disk",
      source: "native",
    });
  });
}

/** Finding informativo con el inventario de software (los CVE los pone Trivy).
 *  `raw` es un array de paquetes, un skip { skipped, kind, reason } o un inventario parcial. */
function desdeInventario(raw, platform, pkgManager) {
  if (!raw) return [];

  // La fuente no llegó a mirar: aviso explícito, igual que HOST-LYN-SKIP y HOST-CVE-SKIP.
  if (raw.skipped) {
    return [hallazgoFuenteOmitida("sw-inventory", raw, platform, "HOST-SW")];
  }

  const isPartial = raw.partial === true;
  let pkgs;
  if (isPartial) {
    pkgs = raw.packages;
  } else {
    pkgs = raw;
  }
  if (!Array.isArray(pkgs)) return [];

  const findings = [];

  // Va antes del recuento; sin sufijo -SKIP porque sí se inventarió, aunque de forma incompleta.
  if (isPartial) {
    findings.push(
      crearHallazgo({
        id: "HOST-SW-PARTIAL",
        title: t("normalizer.a.inv.partial.title"),
        severity: "info",
        evidence: t("normalizer.a.inv.partial.evidence", {
          source: String(raw.partialSource), reason: String(raw.partialReason || t("normalizer.a.noDetail")),
        }),
        fix: solucionInventarioParcial(raw.partialSource),
        category: "system",
        source: "native",
        isCommand: false,
      })
    );
  }

  if (pkgs.length === 0) return findings;

  findings.push(
    crearHallazgo({
      id: "HOST-SW-001",
      title: t("normalizer.a.inv.title", { n: pkgs.length }),
      severity: "info",
      evidence: t("normalizer.a.inv.evidence", { n: pkgs.length, sources: [...new Set(pkgs.map((p) => p.source))].join(", ") }),
      fix: null,
      category: "system",
      source: "native",
    })
  );

  let dangerIdx = 1;
  for (const pkg of pkgs) {
    let normalName;
    if (pkg.name) {
      normalName = pkg.name.toLowerCase().trim();
    } else {
      normalName = "";
    }
    const severity = DANGEROUS_SERVICES.get(normalName);
    if (!severity) continue;

    const fix = solucionProceso(normalName, platform || process.platform, pkgManager);
    findings.push(
      crearHallazgo({
        id: `HOST-SW-DANGER-${String(dangerIdx++).padStart(3, "0")}`,
        title: t("normalizer.a.inv.danger.title", { name: String(pkg.name) }),
        severity,
        evidence: t("normalizer.a.inv.danger.evidence", { name: String(pkg.name), version: String(pkg.version || ""), source: String(pkg.source) }),
        fix: fix || t("normalizer.a.inv.danger.fix", { name: String(pkg.name) }),
        category: "system",
        source: "native",
      })
    );
  }

  return findings;
}

/** Cómo se aplican las actualizaciones. Texto y nunca comando: aplicarlas lo decide el usuario. */
function textoSolucionActualizacion(raw, platform, pkgManager) {
  const plat = platform || process.platform;
  if (plat === "darwin") {
    return t("normalizer.a.upd.fix.darwin");
  }
  if (plat === "win32") {
    return t("normalizer.a.upd.fix.win32");
  }
  const mgr = raw.manager || pkgManager || null;
  let label;
  if (mgr) {
    label = nombreGestor(mgr);
  } else {
    label = t("normalizer.a.upd.fix.defaultManager");
  }
  let cmd;
  if (mgr) {
    cmd = comandoActualizarTodo(mgr);
  } else {
    cmd = null;
  }
  if (cmd) {
    return t("normalizer.a.upd.fix.withCmd", { label: String(label), cmd });
  } else {
    return t("normalizer.a.upd.fix.noCmd", { label: String(label) });
  }
}

/** Un finding con los parches pendientes: medium si alguno es de seguridad, low si hay
 *  pendientes sin clasificar, info si no hay ninguno. */
function desdeActualizaciones(raw, platform, pkgManager) {
  if (!raw) return [];
  if (raw.skipped) {
    return [hallazgoFuenteOmitida("pending-updates", raw, platform, "HOST-UPD")];
  }

  let updates;
  if (Array.isArray(raw.updates)) {
    updates = raw.updates;
  } else {
    updates = [];
  }
  let total;
  if (typeof raw.total === "number") {
    total = raw.total;
  } else {
    total = updates.length;
  }
  // 'full' clasifica todas, 'none' ninguna, 'partial' solo una parte (macOS).
  const deteccion = raw.securityDetection || "none";
  let secCount;
  if (typeof raw.securityCount === "number") {
    secCount = raw.securityCount;
  } else {
    secCount = null;
  }
  // Sin clasificar no es lo mismo que "no son de seguridad": se cuenta y se dice aparte.
  let sinClasificar;
  if (typeof raw.unclassifiedCount === "number") {
    sinClasificar = raw.unclassifiedCount;
  } else {
    sinClasificar = 0;
  }
  // Windows: reinicio pendiente (true/false/null); null es que no se pudo leer el registro.
  let reboot;
  if (raw.rebootPending === true) {
    reboot = true;
  } else if (raw.rebootPending === false) {
    reboot = false;
  } else {
    reboot = null;
  }

  let severity;
  // Una de seguridad sube a medium aunque la clasificación sea parcial, y un reinicio
  // pendiente también: la corrección instalada no está aplicada hasta reiniciar.
  if (total === 0 && reboot === true) severity = "medium";
  else if (total === 0) severity = "info";
  else if (secCount > 0) severity = "medium";
  else severity = "low";

  // Las sin clasificar van en el título para no leer el resto como "no son de seguridad".
  let sufijoSc;
  if (sinClasificar > 0) {
    sufijoSc = t("normalizer.a.upd.unclassifiedSuffix", { n: sinClasificar });
  } else {
    sufijoSc = "";
  }
  // Sin poder leer el registro no se puede afirmar "al día".
  const esWindows = (platform || raw.platform) === "win32";
  let title;
  if (total === 0 && reboot === true) {
    title = t("normalizer.a.upd.title.rebootPending");
  } else if (total === 0 && reboot === null && esWindows) {
    title = t("normalizer.a.upd.title.rebootUnknown");
  } else if (total === 0) {
    title = t("normalizer.a.upd.title.upToDate");
  } else if (secCount > 0) {
    title = t("normalizer.a.upd.title.withSecurity", { total, sec: secCount, suffix: sufijoSc });
  } else {
    title = t("normalizer.a.upd.title.pending", { total, suffix: sufijoSc });
  }

  const plat = platform || raw.platform || process.platform;
  const partes = [];
  if (total === 0) {
    if (reboot === true) {
      // Va primero porque contradice el "no hay nada pendiente" que viene después.
      partes.push(t("normalizer.a.upd.body.rebootInstalled"));
    }
    partes.push(t("normalizer.a.upd.body.noneToDownload", { source: String(raw.source || t("normalizer.a.upd.body.defaultSource")) }));
    // En un Windows gestionado (WSUS, Intune) una lista vacía no significa "al día", y la
    // consulta no distingue un equipo gestionado de uno que no lo está.
    if (plat === "win32") {
      partes.push(t("normalizer.a.upd.body.managedWindows"));
    }
  } else {
    const MAX = 15;
    const nombres = updates.slice(0, MAX).map((u) => {
      // El Title de macOS ya termina en la versión disponible: se recorta antes de añadirla.
      let base;
      if (u.newVersion && String(u.name).endsWith(u.newVersion)) {
        base = String(u.name).slice(0, -u.newVersion.length).trim();
      } else {
        base = String(u.name);
      }
      // Flecha solo con las dos versiones; si falta la instalada, solo la disponible.
      let ver;
      if (u.currentVersion && u.newVersion) {
        ver = ` ${u.currentVersion} → ${u.newVersion}`;
      } else if (u.newVersion) {
        ver = ` ${u.newVersion}`;
      } else {
        ver = "";
      }
      // Tres marcas: de seguridad, no de seguridad y desconocido.
      let sec;
      if (u.security === true) {
        sec = " " + t("normalizer.a.upd.tag.security");
      } else if (u.security === null && deteccion === "full") {
        sec = " " + t("normalizer.a.upd.tag.unclassified");
      } else {
        sec = "";
      }
      return `${base}${ver}${sec}`;
    });
    const resto = total - nombres.length;
    let cierre;
    if (resto > 0) {
      cierre = t("normalizer.a.upd.body.listMore", { n: resto });
    } else {
      cierre = ".";
    }
    partes.push(
      t("normalizer.a.upd.body.listIntro", { total, source: String(raw.source || t("normalizer.a.upd.body.defaultSource")) }) +
      nombres.join(", ") + cierre
    );

    // No saber no es lo mismo que "no hay de seguridad".
    if (deteccion === "none") {
      partes.push(t("normalizer.a.upd.body.noSecurityInfo"));
      // Se indica dónde está el dato, sin URL por distribución porque envejece.
      if (plat === "linux") {
        partes.push(t("normalizer.a.upd.body.linuxDetail"));
      }
    } else if (deteccion === "partial") {
      // Lo que consta y lo que no se puede saber.
      let inicio;
      if (secCount > 0) {
        inicio = t("normalizer.a.upd.body.partialStartSome", { n: secCount });
      } else {
        inicio = t("normalizer.a.upd.body.partialStartNone");
      }
      partes.push(
        inicio +
        // Apple publica ese detalle en Ajustes y en sus notas de seguridad.
        t("normalizer.a.upd.body.partialRest")
      );
    } else if (secCount === 0 && sinClasificar === 0) {
      partes.push(t("normalizer.a.upd.body.noneSecurity"));
    } else if (raw.securityCountIsPatches) {
      partes.push(t("normalizer.a.upd.body.patches", { n: secCount }));
    }
  }

  // Instalar lo pendiente y aplicar lo instalado son cosas distintas: el aviso va igual.
  if (reboot === true && total > 0) {
    partes.push(t("normalizer.a.upd.body.alsoRebootInstalled"));
  }
  // No se pudo mirar: "no lo sé" no es "no hay".
  if (reboot === null && (plat === "win32" || raw.platform === "win32")) {
    partes.push(t("normalizer.a.upd.body.rebootCheckFailed"));
  }

  // Va al final para que no se lea como una corrección de lo anterior.
  if (sinClasificar > 0) {
    let numSeguridad;
    if (secCount == null) {
      numSeguridad = 0;
    } else {
      numSeguridad = secCount;
    }
    partes.push(tn("normalizer.a.upd.body.unclassified", sinClasificar, { sec: numSeguridad }));
  }

  // Camino de respaldo de pacman: la lista sale de la base local, que puede estar vieja.
  if (raw.staleDb) {
    let dias;
    if (typeof raw.dbAgeDays === "number") {
      dias = raw.dbAgeDays;
    } else {
      dias = null;
    }
    let sincronia;
    if (dias != null) {
      sincronia = t("normalizer.a.upd.body.pacmanSynced", { days: dias });
    } else {
      sincronia = "";
    }
    partes.push(t("normalizer.a.upd.body.pacmanStale", { sync: sincronia }));
  }

  // Sin actualizaciones no hay pasos que dar.
  let arreglo;
  if (total === 0) {
    arreglo = null;
  } else {
    arreglo = textoSolucionActualizacion(raw, platform, pkgManager);
  }
  return [
    crearHallazgo({
      id: "HOST-UPD-001",
      title,
      severity,
      evidence: partes.join(" "),
      fix: arreglo,
      // Aplicar actualizaciones nunca se ofrece como comando copiable.
      command: null,
      isCommand: false,
      category: "system",
      source: "native",
    }),
  ];
}

/** Etiqueta en español del prefijo del control; viaja como `subcategory` y agrupa las tarjetas. */
const LYNIS_GROUP_CODES = [
  "AUTH", "SSH", "FIRE", "CRYP", "USB", "KRNL", "BOOT", "NETW", "NAME", "PKGS", "FILE", "HOME",
  "STRG", "PROC", "HRDN", "HTTP", "MAIL", "LOGG", "ACCT", "TIME", "BANN", "TOOL", "FINT",
];

/** Etiqueta del grupo en el idioma activo (se resuelve al usarla, no al cargar el módulo). */
function etiquetaGrupoLynis(group) {
  if (LYNIS_GROUP_CODES.includes(group)) return t(`normalizer.a.lynisGroup.${group}`);
  return t("normalizer.a.lynisGroup.fallback");
}

/** Vocabulario cerrado del campo 4: solo se interpreta el token exacto, la prosa se descarta. */
const LYNIS_ACTION_TOKENS = {
  reboot: "reboot",
};

/** Interpreta el campo 4 (tipo de solución). */
function leerTipoSolucion(solution) {
  if (!solution) return {};
  const m = /^([a-z]+):(.*)$/.exec(solution.trim());
  if (!m) return {};
  const [, kind, rest] = m;
  if (kind === "url" && rest) return { primaryUrl: rest.trim() };
  if (kind === "text") {
    const token = LYNIS_ACTION_TOKENS[rest.trim().toLowerCase()];
    if (token) return { actionType: token };
  }
  return {};   // prosa libre: manda la tabla por control de lib/lynis-i18n.js
}

/** Orden del campo 3, solo con la forma `Run '…'`: el campo trae sobre todo datos ('/home'). */
function comandoDelDetalle(detail) {
  const m = /^Run\s+'([^']+)'/.exec((detail || "").trim());
  if (m) {
    return m[1];
  } else {
    return null;
  }
}

/** Clave estable: ID + descripción + detalle. Un mismo ID puede salir varias veces en el .dat. */
function idHallazgoLynis(entry) {
  const key = [entry.id, entry.description, entry.detail || ""].join("\u0000");
  const hash = crypto.createHash("sha1").update(key).digest("hex").slice(0, 6);
  return `HOST-LYN-${entry.id}-${hash}`;
}

/** Empareja aviso y sugerencia del mismo control y detalle (problema y remedio), por orden de aparición. */
function emparejarEntradasLynis(warnings, suggestions) {
  const byKey = new Map();
  for (const s of suggestions) {
    const key = `${s.id}\u0000${s.detail || ""}`;
    if (!byKey.has(key)) byKey.set(key, []);
    byKey.get(key).push(s);
  }

  const items = [];
  const consumed = new Set();

  for (const w of warnings) {
    const key = `${w.id}\u0000${w.detail || ""}`;
    const pool = byKey.get(key) || [];
    const remedy = pool.find((s) => !consumed.has(s)) || null;
    if (remedy) consumed.add(remedy);
    items.push({ type: "warning", entry: w, remedy });
  }

  for (const s of suggestions) {
    if (consumed.has(s)) continue;
    items.push({ type: "suggestion", entry: s, remedy: null });
  }

  return items;
}

/** Kinds que significan "aquí no aplica" y no "ha fallado": no se arreglan reintentando.
 *  'not-installed' no está porque una herramienta que falta sí se instala. */
const SKIP_KINDS_NO_APLICA = new Set([
  "unsupported", "os-unsupported", "nothing-to-scan", "not-applicable", "no-version",
]);

/** ¿Este kind es un límite del sistema en vez de un fallo? */
function esNoAplica(kind) {
  return SKIP_KINDS_NO_APLICA.has(String(kind || ""));
}

/** Aviso info de que una fuente no llegó a mirar, para que no parezca un sistema limpio. */
function hallazgoFuenteOmitida(tool, raw, platform, idPrefix = "", context = "host", category = "vulnerability") {
  // El reason llega con su punto y aquí se cierra si falta; una elipsis final se respeta.
  const reason = String(raw.reason || t("normalizer.a.noDetail")).trim().replace(/(?<!\.\.)\.?$/, ".");
  const kind = raw.kind || null;
  // Un límite del sistema no se redacta como un fallo.
  const noAplica = esNoAplica(kind);
  // Fallo, apagado por el usuario y límite de la plataforma se redactan distinto.
  const apagado = kind === "disabled";

  if (tool === "lynis") {
    let titulo;
    if (noAplica) {
      titulo = t("normalizer.a.skip.lynis.title.na");
    } else if (apagado) {
      titulo = t("normalizer.a.skip.lynis.title.off");
    } else {
      titulo = t("normalizer.a.skip.lynis.title.fail");
    }
    return crearHallazgo({
      id: "HOST-LYN-SKIP",
      title: titulo,
      severity: "info",
      evidence: t("normalizer.a.skip.lynis.evidence", { reason }),
      fix: solucionLynisOmitido(kind, platform),
      category: "hardening",
      source: "lynis",
      isCommand: false,
      // Separa "limpio" de "no se pudo mirar" sin depender del sufijo del id.
      skipped: true,
      // Separa "lo apagaste tú" de "se intentó y falló".
      kind,
      notApplicable: noAplica,
    });
  }

  if (tool === "sw-inventory") {
    let titulo;
    if (noAplica) {
      titulo = t("normalizer.a.skip.inventory.title.na");
    } else if (apagado) {
      titulo = t("normalizer.a.skip.inventory.title.off");
    } else {
      titulo = t("normalizer.a.skip.inventory.title.fail");
    }
    return crearHallazgo({
      id: `${idPrefix}-SKIP`,
      title: titulo,
      severity: "info",
      evidence: t("normalizer.a.skip.inventory.evidence", { reason }),
      fix: solucionInventarioOmitido(kind, platform),
      category: "system",
      source: "native",
      isCommand: false,
      // Separa "limpio" de "no se pudo mirar" sin depender del sufijo del id.
      skipped: true,
      // Separa "lo apagaste tú" de "se intentó y falló".
      kind,
      notApplicable: noAplica,
    });
  }

  if (tool === "pending-updates") {
    let titulo;
    if (noAplica) {
      titulo = t("normalizer.a.skip.updates.title.na");
    } else if (apagado) {
      titulo = t("normalizer.a.skip.updates.title.off");
    } else {
      titulo = t("normalizer.a.skip.updates.title.fail");
    }
    return crearHallazgo({
      id: `${idPrefix}-SKIP`,
      title: titulo,
      severity: "info",
      evidence: t("normalizer.a.skip.updates.evidence", { reason }),
      fix: solucionActualizacionesOmitidas(kind, platform),
      category: "system",
      source: "native",
      isCommand: false,
      // Separa "limpio" de "no se pudo mirar" sin depender del sufijo del id.
      skipped: true,
      // Separa "lo apagaste tú" de "se intentó y falló".
      kind,
      notApplicable: noAplica,
    });
  }

  if (tool === "trivy-secrets") {
    let titulo;
    if (noAplica) {
      titulo = t("normalizer.a.skip.secrets.title.na");
    } else if (apagado) {
      titulo = t("normalizer.a.skip.secrets.title.off");
    } else {
      titulo = t("normalizer.a.skip.secrets.title.fail");
    }
    let arreglo;
    if (apagado) {
      arreglo = t("normalizer.a.skip.secrets.fixOff");
    } else {
      arreglo = solucionTrivyOmitido(kind, context);
    }
    return crearHallazgo({
      id: `${idPrefix}-SKIP`,
      title: titulo,
      severity: "info",
      evidence: t("normalizer.a.skip.secrets.evidence", { reason }),
      fix: arreglo,
      category,
      source: "trivy",
      isCommand: false,
      skipped: true,
      kind,
      notApplicable: noAplica,
    });
  }

  let what;
  if (context === "image") {
    what = t("normalizer.a.skip.vuln.whatImage");
  } else {
    what = t("normalizer.a.skip.vuln.whatHost");
  }
  let rotulo;
  if (noAplica) {
    if (context === "image") {
      rotulo = t("normalizer.a.skip.vuln.image.na");
    } else {
      rotulo = t("normalizer.a.skip.vuln.host.na");
    }
  } else if (apagado) {
    if (context === "image") {
      rotulo = t("normalizer.a.skip.vuln.image.off");
    } else {
      rotulo = t("normalizer.a.skip.vuln.host.off");
    }
  } else {
    if (context === "image") {
      rotulo = t("normalizer.a.skip.vuln.image.fail");
    } else {
      rotulo = t("normalizer.a.skip.vuln.host.fail");
    }
  }
  return crearHallazgo({
    id: `${idPrefix}-SKIP`,
    title: rotulo,
    severity: "info",
    evidence: t("normalizer.a.skip.vuln.evidence", { what, reason }),
    fix: solucionTrivyOmitido(kind, context),
    category,
    source: "trivy",
    isCommand: false,
    // Separa "limpio" de "no se pudo mirar" sin depender del sufijo del id.
    skipped: true,
    // Separa "lo apagaste tú" de "se intentó y falló".
    kind,
    notApplicable: noAplica,
  });
}

/** Qué hacer con un Lynis omitido, según por qué se omitió. */
function solucionLynisOmitido(kind, platform) {
  // Apagado por el usuario: no es un fallo y no hay nada que arreglar.
  if (kind === "disabled") {
    return t("normalizer.a.fixLynis.disabled");
  }
  if (kind === "unsupported") {
    if (platform === "win32") {
      return t("normalizer.a.fixLynis.unsupportedWin");
    } else {
      return t("normalizer.a.fixLynis.unsupported");
    }
  }
  if (kind === "not-installed") {
    return t("normalizer.a.fixLynis.notInstalled");
  }
  return t("normalizer.a.fixLynis.default");
}

/** Qué hacer con un Trivy omitido, según por qué se omitió. */
function solucionTrivyOmitido(kind, context) {
  // Apagado por el usuario: no es un fallo y no hay nada que arreglar.
  if (kind === "disabled") {
    if (context === "image") {
      return t("normalizer.a.fixTrivy.disabledImage");
    } else {
      return t("normalizer.a.fixTrivy.disabledHost");
    }
  }
  if (kind === "unsupported") {
    return t("normalizer.a.fixTrivy.unsupported");
  }
  if (kind === "not-installed") {
    return t("normalizer.a.fixTrivy.notInstalled");
  }
  if (context === "image") {
    return t("normalizer.a.fixTrivy.defaultImage");
  } else {
    return t("normalizer.a.fixTrivy.defaultHost");
  }
}

/** Qué hacer con un inventario de software omitido, según por qué se omitió. */
function solucionInventarioOmitido(kind, platform) {
  if (kind === "unsupported") {
    return t("normalizer.a.fixInventory.unsupported");
  }
  if (kind === "not-installed") {
    if (platform === "win32") {
      return t("normalizer.a.fixInventory.notInstalledWin");
    } else {
      return t("normalizer.a.fixInventory.notInstalled");
    }
  }
  if (kind === "timeout") {
    return t("normalizer.a.fixInventory.timeout");
  }
  return t("normalizer.a.fixInventory.default");
}

/** Qué hacer con una consulta de actualizaciones omitida, según por qué se omitió. */
function solucionActualizacionesOmitidas(kind, platform) {
  if (kind === "unsupported") {
    return t("normalizer.a.fixUpdates.unsupported");
  }
  if (kind === "not-installed") {
    if (platform === "win32") {
      return t("normalizer.a.fixUpdates.notInstalledWin");
    } else {
      return t("normalizer.a.fixUpdates.notInstalled");
    }
  }
  if (kind === "timeout") {
    return t("normalizer.a.fixUpdates.timeout");
  }
  return t("normalizer.a.fixUpdates.default");
}

/** Qué hacer con la fuente de macOS que no respondió. La otra sí, así que hay inventario. */
function solucionInventarioParcial(source) {
  if (source === "brew") {
    return t("normalizer.a.fixPartial.brew");
  } else {
    return t("normalizer.a.fixPartial.profiler");
  }
}

/** Un finding por entrada del .dat; el volumen se controla con la severidad, no ocultando. */
function desdeLynis(raw, platform, pkgManager) {
  if (!raw) return [];
  if (raw.skipped) return [hallazgoFuenteOmitida("lynis", raw, platform)];

  const items = emparejarEntradasLynis(raw.warnings || [], raw.suggestions || []);
  const findings = [];

  // Veces que sale cada control: solo se desambigua el título de los repetidos.
  const vecesPorControl = new Map();
  for (const { entry } of items) {
    vecesPorControl.set(entry.id, (vecesPorControl.get(entry.id) || 0) + 1);
  }

  // El discriminador se elige por grupo con elegirDiscriminadores().
  const discPorControl = new Map();
  for (const [id, veces] of vecesPorControl) {
    if (veces < 2) continue;
    const delControl = items.filter((it) => it.entry.id === id).map((it) => it.entry);
    const elegidos = elegirDiscriminadores(delControl);
    if (elegidos) {
      const porEntrada = new Map();
      delControl.forEach((e, i) => porEntrada.set(e, elegidos[i]));
      discPorControl.set(id, porEntrada);
    }
  }

  for (const { type, entry, remedy } of items) {
    const group = grupoLynis(entry.id);
    // Por ID completo, desde lib/lynis-i18n.js.
    const lynFix = solucionLynis(entry.id, platform, pkgManager, comandoInstalar);
    const solution = leerTipoSolucion(entry.solution);

    // Orden del fix: token del campo 4, paso de este SO y orden exacta de Lynis si la da.
    const steps = [];
    // Si el control no admite acción no se añade ningún paso.
    if (!lynFix.noAction) {
      if (solution.actionType === "reboot") {
        steps.push(t("normalizer.a.lynis.rebootStep"));
      }
      // El remedio de Lynis viene en inglés: va a la evidencia, no aquí.
      if (lynFix.fix && !solution.actionType) steps.push(lynFix.fix);

      // El campo 3 es de esta instancia y, con la forma `Run '…'`, una orden literal.
      const cmdDetalle = comandoDelDetalle(entry.detail);
      if (cmdDetalle) steps.push(cmdDetalle);
    }
    const detailCmd = comandoDelDetalle(entry.detail);

    // Traducción por ID contra la tabla estática, nunca con el LLM: el informe debe ser reproducible.
    const traduccion = textoLynis(entry.id, entry.description);

    // Matiz para distinguir instancias del mismo control (punto de montaje, minimum/maximum).
    const repetido = traduccion.translated && (vecesPorControl.get(entry.id) || 0) > 1;
    let disc;
    if (repetido) {
      disc = (discPorControl.get(entry.id) || new Map()).get(entry);
    } else {
      disc = null;
    }
    // Si el matiz es la frase original en inglés, se dice.
    let matiz;
    if (disc) {
      if (disc.translated) {
        matiz = disc.text;
      } else {
        matiz = t("normalizer.a.lynis.inEnglish", { text: String(disc.text) });
      }
    } else {
      matiz = "";
    }
    let titulo;
    if (matiz) {
      titulo = `${traduccion.text} (${matiz})`;
    } else {
      titulo = traduccion.text;
    }

    const evidenceParts = [traduccion.text];
    // El original solo se repite si se ha traducido; si no, sería la misma frase dos veces.
    if (traduccion.translated && entry.description && entry.description !== traduccion.text) {
      evidenceParts.push(t("normalizer.a.lynis.originalText", { text: String(entry.description) }));
    } else if (!traduccion.translated) {
      evidenceParts.push(t("normalizer.a.lynis.untranslated", { id: String(entry.id) }));
    }
    if (entry.detail && !detailCmd) evidenceParts.push(entry.detail);
    // El remedio emparejado va a la evidencia, etiquetado: llega en inglés y sin traducir.
    if (remedy && remedy.description) {
      evidenceParts.push(t("normalizer.a.lynis.originalSuggestion", { text: String(remedy.description) }));
    }

    // null cuando no hay ningún paso real que dar.
    let arreglo;
    if (steps.length) {
      arreglo = steps.join("\n");
    } else {
      arreglo = null;
    }
    let comando;
    if (lynFix.noAction) {
      comando = null;
    } else {
      comando = detailCmd || lynFix.command || null;
    }
    let detalle;
    if (detailCmd) {
      detalle = null;
    } else {
      detalle = entry.detail;
    }
    let etiquetaAviso;
    if (solution.primaryUrl) {
      etiquetaAviso = null;
    } else {
      etiquetaAviso = t("normalizer.a.lynis.advisoryLabel", { id: String(entry.id) });
    }
    findings.push(
      crearHallazgo({
        id: idHallazgoLynis(entry),
        // El título es la descripción; el código va como metadato.
        title: titulo,
        severity: severidadLynis(entry.id, type),
        evidence: evidenceParts.join(" · "),
        fix: arreglo,
        command: comando,
        category: "system",
        source: "lynis",
        control: entry.id,
        controlGroup: group,
        subcategory: etiquetaGrupoLynis(group),
        detail: detalle,
        lynisType: type,
        actionType: solution.actionType || null,
        // Ficha oficial del control: el .dat solo trae URL en unos pocos.
        primaryUrl: solution.primaryUrl || urlControlLynis(entry.id),
        advisoryLabel: etiquetaAviso,
        // No admite acción, que no es lo mismo que no tener el paso escrito.
        noAction: lynFix.noAction,
        // Lynis no puntúa: el nivel lo pone LoCoAudit.
        severitySource: "locoaudit",
        // false: el título está en inglés y el dashboard lo marca.
        translated: traduccion.translated,
      })
    );
  }

  return findings;
}

// security-events cuenta quién entró, cuándo y desde dónde. Los fixes nunca bloquean usuarios ni IPs.

/** Rutas de OpenSSH por plataforma. En Windows los administradores usan administrators_authorized_keys. */
function rutasSsh(platform) {
  if (platform === "win32") {
    return {
      config:    "C:\\ProgramData\\ssh\\sshd_config",
      keys:      "%USERPROFILE%\\.ssh\\authorized_keys",
      adminKeys: "C:\\ProgramData\\ssh\\administrators_authorized_keys",
    };
  }
  return {
    config:    "/etc/ssh/sshd_config",
    keys:      "~/.ssh/authorized_keys",
    adminKeys: null,
  };
}

/** Texto de endurecimiento de SSH; las rutas salen de rutasSsh(). */
function solucionEndurecerSsh(platform) {
  const p = rutasSsh(platform);
  const common = t("normalizer.a.ssh.harden.common", { config: p.config });
  if (platform === "darwin") {
    return `${common}\n` +
      t("normalizer.a.ssh.harden.darwin");
  }
  if (platform === "win32") {
    return t("normalizer.a.ssh.harden.win32", { config: p.config });
  }
  return `${common}\n` +
    t("normalizer.a.ssh.harden.linux");
}

/** Dónde mirar si no reconoces un acceso SSH correcto. */
function solucionRevisarSsh(platform) {
  const p = rutasSsh(platform);
  if (platform === "win32") {
    return t("normalizer.a.ssh.review.win32", { config: p.config, keys: p.keys, adminKeys: p.adminKeys });
  }
  return t("normalizer.a.ssh.review.unix", { config: p.config, keys: p.keys });
}

// Consejo único para cuenta administradora, compartido por el acceso SSH y el 4672 suelto.
// Texto resuelto al usarlo (idioma activo). ADMIN_ACCOUNT_FIX es un objeto con toString() para que
// `${ADMIN_ACCOUNT_FIX}` y las concatenaciones con + sigan funcionando sin congelar el idioma al importar.
function textoAdminAccountFix() {
  return t("normalizer.a.adminAccountFix");
}
const ADMIN_ACCOUNT_FIX = { toString: textoAdminAccountFix };

const MAX_SEC_INDIVIDUAL = 10; // logins SSH individuales antes de agregar

/** ¿El acceso SSH se hizo con una identidad privilegiada? root en Unix, o un 4672 correlacionado en Windows. */
function identidadSshPrivilegiada(access, ctx) {
  if (access && access.user === "root") return { kind: "root", events: [] };
  let events;
  if (typeof ctx.winPrivileged === "function") {
    events = ctx.winPrivileged(access) || [];
  } else {
    events = [];
  }
  if (events.length > 0) {
    return { kind: "admin-group", events };
  } else {
    return null;
  }
}

/** Título según cómo se cumplió el predicado: "root" no existe en Windows. */
function tituloSshPrivilegiado(kind) {
  if (kind === "root") {
    return t("normalizer.a.ssh.priv.titleRoot");
  } else {
    return t("normalizer.a.ssh.priv.titleAdmin");
  }
}

/** Por qué el acceso se clasificó como privilegiado; en Windows, con el evento y su LogonId. */
function notaSshPrivilegiado(identity) {
  if (!identity || identity.kind !== "admin-group") return "";
  const ids = [...new Set(identity.events.map((e) => e.logonId).filter(Boolean))];
  let sufijo;
  if (ids.length) {
    sufijo = t("normalizer.a.ssh.priv.logonId", { ids: ids.join(", ") });
  } else {
    sufijo = "";
  }
  return t("normalizer.a.ssh.priv.note", { suffix: sufijo });
}

/** Findings de accesos SSH. Común a los tres sistemas: OpenSSH escribe igual en todos. */
function hallazgosSsh(ssh, ctx) {
  const { W, R, sshHarden, sshReview } = ctx;
  const findings = [];

  // Identidad privilegiada: high individual. El resto, info con tope MAX_SEC_INDIVIDUAL y un agregado.
  const clasificados = ssh.accepted.map((a) => ({ a, identity: identidadSshPrivilegiada(a, ctx) }));
  const privLogins = clasificados.filter((c) => c.identity);
  const otherLogins = clasificados.filter((c) => !c.identity).map((c) => c.a);

  for (const [i, { a, identity }] of privLogins.entries()) {
    // Con root basta endurecer SSH; con cuenta administradora lo primero es con qué cuenta se entra.
    let arreglo;
    if (identity.kind === "root") {
      arreglo = sshHarden;
    } else {
      arreglo = `${textoAdminAccountFix()}\n${sshHarden}`;
    }
    findings.push(
      crearHallazgo({
        id: `HOST-SEC-SSH-R-${contador(i)}`,
        title: tituloSshPrivilegiado(identity.kind),
        severity: R.SSH_ACCEPTED_ROOT,
        evidence:
          t("normalizer.a.ssh.access.evidence", { user: textoOGuion(a.user), ip: textoOGuion(a.ip), date: textoOGuion(a.timestamp), method: textoOGuion(a.method) }) +
          notaSshPrivilegiado(identity),
        fix: arreglo,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  for (const [i, a] of otherLogins.slice(0, MAX_SEC_INDIVIDUAL).entries()) {
    findings.push(
      crearHallazgo({
        id: `HOST-SEC-SSH-${contador(i)}`,
        title: t("normalizer.a.ssh.access.title"),
        severity: R.SSH_ACCEPTED,
        evidence: t("normalizer.a.ssh.access.evidence", { user: textoOGuion(a.user), ip: textoOGuion(a.ip), date: textoOGuion(a.timestamp), method: textoOGuion(a.method) }),
        fix: sshReview,
        category: "system-logs",
        source: "security-events",
      })
    );
  }
  if (otherLogins.length > MAX_SEC_INDIVIDUAL) {
    const extra = otherLogins.slice(MAX_SEC_INDIVIDUAL);
    let sufijo;
    if (extra.length > 5) {
      sufijo = t("normalizer.a.more", { n: extra.length - 5 });
    } else {
      sufijo = "";
    }
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-SSH-EXTRA",
        title: t("normalizer.a.ssh.extra.title", { n: extra.length, W }),
        severity: R.SSH_ACCEPTED,
        evidence: extra
          .slice(0, 5)
          .map((a) => `${textoOGuion(a.user)}@${textoOGuion(a.ip)}`)
          .join(", ") + sufijo,
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Fallidos: un finding agregado; pasado el umbral, posible fuerza bruta.
  if (ssh.failed.length > 0) {
    const n = ssh.failed.length;
    const many = n >= R.SSH_BRUTE_FORCE_THRESHOLD;
    const uniqueIps = [...new Set(ssh.failed.map((f) => f.ip).filter(Boolean))];
    const uniqueUsers = [...new Set(ssh.failed.map((f) => f.user).filter(Boolean))];
    let titulo;
    if (many) {
      titulo = t("normalizer.a.ssh.failed.titleMany", { n, W });
    } else {
      titulo = t("normalizer.a.ssh.failed.titleFew", { n, W });
    }
    let severidad;
    if (many) {
      severidad = R.SSH_FAILED_MANY;
    } else {
      severidad = R.SSH_FAILED_FEW;
    }
    let sufijo;
    if (uniqueIps.length > 5) {
      sufijo = t("normalizer.a.more", { n: uniqueIps.length - 5 });
    } else {
      sufijo = "";
    }
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-SSHF-001",
        title: titulo,
        severity: severidad,
        evidence: t("normalizer.a.ssh.failed.evidence", {
          n, ips: uniqueIps.slice(0, 5).join(", ") || "—", suffix: sufijo,
          users: uniqueUsers.slice(0, 5).join(", ") || "—",
        }),
        fix: sshHarden,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  return findings;
}

function desdeEventos(raw, platform) {
  if (!raw) return [];
  const findings = [];
  const W = raw.windowHours || 24;
  const R = SECURITY_EVENT_RULES;
  const plat = platform || raw.platform || process.platform;
  const sshHarden = solucionEndurecerSsh(plat);
  const sshReview = solucionRevisarSsh(plat);

  // Fuentes no disponibles: info, pero marcado como comprobación no realizada.
  if (raw.skipped) {
    const kind = raw.kind || "error";
    let titulo;
    if (kind === "no-permission") {
      titulo = t("normalizer.a.evt.skip.titleNoPerm");
    } else {
      titulo = t("normalizer.a.evt.skip.titleUnavailable");
    }
    findings.push(
      crearHallazgo({
        id: "HOST-EVT-SKIP",
        title: titulo,
        severity: "info",
        evidence: t("normalizer.a.evt.skip.evidence", { reason: String(raw.reason || t("normalizer.a.noDetail")).trim() }),
        fix: t("normalizer.a.evt.skip.fix"),
        category: "system-logs",
        source: "security-events",
        isCommand: false,
        skipped: true,
        kind,
        notApplicable: esNoAplica(kind),
      })
    );
    return findings;
  }

  // El canal Security se excluye si ya tiene su propio finding, para no contarlo dos veces.
  const securityDenied = !!(raw.windows && raw.windows.securityLogDenied);
  let parciales;
  if (Array.isArray(raw.partial)) {
    parciales = raw.partial;
  } else {
    parciales = [];
  }
  const partialSources = parciales.filter(
    (p) => !(securityDenied && p.source === "Get-WinEvent(Security)")
  );
  if (partialSources.length > 0) {
    findings.push(
      crearHallazgo({
        id: "HOST-EVT-SRC",
        title: t("normalizer.a.evt.partial.title", { n: partialSources.length }),
        severity: "info",
        evidence: partialSources.map((p) => `${p.source}: ${p.reason}`).join(" · "),
        fix: t("normalizer.a.evt.partial.fix"),
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Windows: 4624/4625/4672 del canal Security. SSH llega por OpenSSH/Operational, como en Unix.
  if (raw.platform === "win32" || raw.windows) {
    const winSsh = raw.ssh || { accepted: [], failed: [] };
    // La correlación se calcula una vez y se pasa a las dos mitades para no duplicar findings.
    const corr = correlacionarInicios(raw);
    const privilegiadoWindows = (a) => corr.privilegiosDe(a);
    return findings.concat(
      hallazgosSsh(winSsh, { W, R, sshHarden, sshReview, winPrivileged: privilegiadoWindows }),
      desdeEventosWindows(raw, corr)
    );
  }

  const ssh = raw.ssh || { accepted: [], failed: [] };
  const sudo = raw.sudo || { ok: [], failed: [] };
  let sessions;
  if (Array.isArray(raw.sessions)) {
    sessions = raw.sessions;
  } else {
    sessions = [];
  }

  findings.push(...hallazgosSsh(ssh, { W, R, sshHarden, sshReview }));


  // sudo correcto: un info agregado con recuento y muestra.
  if (sudo.ok.length > 0) {
    const sampleCmds = [...new Set(sudo.ok.map((s) => s.command).filter(Boolean))].slice(0, 5);
    const users = [...new Set(sudo.ok.map((s) => s.user).filter(Boolean))];
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-SUDO-001",
        title: t("normalizer.a.evt.sudoOk.title", { n: sudo.ok.length, W }),
        severity: R.SUDO_OK,
        evidence: t("normalizer.a.evt.sudoOk.evidence", { users: users.join(", ") || "—", cmds: sampleCmds.join(" | ") || "—" }),
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  if (sudo.failed.length > 0) {
    const n = sudo.failed.length;
    const users = [...new Set(sudo.failed.map((s) => s.user).filter(Boolean))];
    let severidad;
    if (n >= R.SUDO_FAIL_THRESHOLD) {
      severidad = R.SUDO_FAIL_MANY;
    } else {
      severidad = R.SUDO_FAIL_FEW;
    }
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-SUDOF-001",
        title: t("normalizer.a.evt.sudoFail.title", { n, W }),
        severity: severidad,
        evidence: t("normalizer.a.evt.sudoFail.evidence", { n, users: users.join(", ") || "—" }),
        fix: t("normalizer.a.evt.sudoFail.fix"),
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Sesiones remotas activas ahora; las locales se quedan solo en raw.
  const remoteSessions = sessions.filter((s) => s.origin);
  for (const [i, s] of remoteSessions.entries()) {
    findings.push(
      crearHallazgo({
        id: `HOST-SEC-SES-${contador(i)}`,
        title: t("normalizer.a.evt.session.title"),
        severity: R.REMOTE_SESSION,
        evidence: t("normalizer.a.evt.session.evidence", { user: textoOGuion(s.user), tty: textoOGuion(s.tty), origin: textoOGuion(s.origin), since: textoOGuion(s.since) }),
        fix: t("normalizer.a.evt.session.fix"),
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Sin ningún evento: finding info de comprobación, que no es lo mismo que skipped.
  const hasEvents =
    ssh.accepted.length > 0 ||
    ssh.failed.length > 0 ||
    sudo.ok.length > 0 ||
    sudo.failed.length > 0 ||
    remoteSessions.length > 0;

  if (!hasEvents) {
    findings.push(
      crearHallazgo({
        id: "HOST-EVT-INF",
        title: t("normalizer.a.evt.none.title", { W }),
        severity: "info",
        evidence: t("normalizer.a.evt.none.evidence", { sources: (raw.sources || []).join(", ") || "—", W }),
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  return findings;
}

// Rama Windows: 4624 tipo 10/3 ≈ login SSH, 4625 ≈ fallidos, 4672 remoto ≈ root, RDP ≈ sesión remota.

// La elevación (UAC/4688) no se audita.

// Desactivar el Escritorio remoto cierra el acceso; el cortafuegos solo lo filtra. Ramas excluyentes,
// y empieza por salto de línea porque "## " solo abre rama al inicio de línea.
// Objeto con toString() (se resuelve al concatenar, con el idioma activo; no al importar el módulo).
const RDP_HARDEN_FIX = { toString: () => t("normalizer.a.rdpHardenFix") };

// SID de "Event Log Readers": estable entre idiomas, a diferencia del nombre del grupo.
const CMD_EVENT_LOG_READERS = "Add-LocalGroupMember -SID S-1-5-32-573 -Member $env:USERNAME";

// Igual que RDP_HARDEN_FIX: se resuelve al concatenar.
const EVENT_LOG_READERS_NOTE = { toString: () => t("normalizer.a.eventLogReadersNote") };

/** Findings del canal Security (4624/4625/4672). Se descarta lo que ya cuenta un finding de SSH. */
function desdeEventosWindows(raw, corr = correlacionarInicios(raw)) {
  const findings = [];
  const W = raw.windowHours || 24;
  const R = SECURITY_EVENT_RULES;
  const win = raw.windows || {};
  const logons = win.logons || { remote: [], localCount: 0 };
  let allRemote;
  if (Array.isArray(logons.remote)) {
    allRemote = logons.remote;
  } else {
    allRemote = [];
  }
  let allFailed;
  if (Array.isArray(win.failed)) {
    allFailed = win.failed;
  } else {
    allFailed = [];
  }
  let allPrivileged;
  if (Array.isArray(win.privileged)) {
    allPrivileged = win.privileged;
  } else {
    allPrivileged = [];
  }
  const remote = allRemote.filter((_, i) => !corr.absorbedRemote.has(i));
  const failed = allFailed.filter((_, i) => !corr.absorbedFailed.has(i));
  const privileged = allPrivileged.filter((_, i) => !corr.absorbedPriv.has(i));
  let sessions;
  if (Array.isArray(raw.sessions)) {
    sessions = raw.sessions;
  } else {
    sessions = [];
  }

  // Canal Security sin permisos: finding info, nunca crash.
  if (win.securityLogDenied) {
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-WIN-PERM",
        title: t("normalizer.b.win.perm.title"),
        severity: "info",
        evidence: t("normalizer.b.win.perm.evidence"),
        // Sin pedir Node-RED como administrador: el grupo de lectores del registro basta.
        fix: CMD_EVENT_LOG_READERS + "\n" + EVENT_LOG_READERS_NOTE,
        command: CMD_EVENT_LOG_READERS,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Logins remotos correctos (tipo 10 RDP, 3 red): individuales.
  for (const [i, l] of remote.slice(0, MAX_SEC_INDIVIDUAL).entries()) {
    let titulo;
    if (l.logonType === 10) {
      titulo = t("normalizer.b.win.rdp.title");
    } else {
      titulo = t("normalizer.b.win.net.title");
    }
    findings.push(
      crearHallazgo({
        id: `HOST-SEC-WIN-RDP-${contador(i)}`,
        title: titulo,
        severity: R.SSH_ACCEPTED,
        evidence: t("normalizer.b.win.rdp.evidence", { user: textoOGuion(l.user), ip: textoOGuion(l.ip), date: textoOGuion(l.timestamp), logonType: textoOGuion(l.logonType) }),
        fix: t("normalizer.b.win.rdp.fix") + " " + RDP_HARDEN_FIX,
        category: "system-logs",
        source: "security-events",
      })
    );
  }
  if (remote.length > MAX_SEC_INDIVIDUAL) {
    const extra = remote.slice(MAX_SEC_INDIVIDUAL);
    let sufijo;
    if (extra.length > 5) {
      sufijo = t("normalizer.b.more", { n: extra.length - 5 });
    } else {
      sufijo = "";
    }
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-WIN-RDP-EXTRA",
        title: t("normalizer.b.win.rdpExtra.title", { n: extra.length, W }),
        severity: R.SSH_ACCEPTED,
        evidence:
          extra.slice(0, 5).map((l) => `${textoOGuion(l.user)}@${textoOGuion(l.ip)}`).join(", ") +
          sufijo,
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Locales: solo recuento, y solo si hubo remotos.
  if (allRemote.length > 0 && logons.localCount > 0) {
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-WIN-LOC",
        title: t("normalizer.b.win.loc.title", { n: logons.localCount, W }),
        severity: "info",
        evidence: t("normalizer.b.win.loc.evidence", { W }),
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // 4625 fallidos: un agregado, con el mismo umbral que SSH.
  if (failed.length > 0) {
    const n = failed.length;
    const many = n >= R.SSH_BRUTE_FORCE_THRESHOLD;
    const uniqueIps = [...new Set(failed.map((f) => f.ip).filter(Boolean))];
    const uniqueUsers = [...new Set(failed.map((f) => f.user).filter(Boolean))];
    let titulo;
    if (many) {
      titulo = t("normalizer.b.win.failed.titleMany", { n, W });
    } else {
      titulo = t("normalizer.b.win.failed.titleFew", { n, W });
    }
    let severidad;
    if (many) {
      severidad = R.SSH_FAILED_MANY;
    } else {
      severidad = R.SSH_FAILED_FEW;
    }
    let sufijo;
    if (uniqueIps.length > 5) {
      sufijo = t("normalizer.b.more", { n: uniqueIps.length - 5 });
    } else {
      sufijo = "";
    }
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-WINF-001",
        title: titulo,
        severity: severidad,
        evidence: t("normalizer.b.win.failed.evidence", {
          n,
          ips: uniqueIps.slice(0, 5).join(", ") || "—",
          more: sufijo,
          users: uniqueUsers.slice(0, 5).join(", ") || "—",
        }),
        fix: String(RDP_HARDEN_FIX),
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // 4672: remoto, high individual; local, agregado. Indica que la cuenta es administradora, no que la sesión esté elevada.
  const privRemote = privileged.filter((p) => p.remote);
  const privLocal = privileged.filter((p) => !p.remote);

  for (const [i, p] of privRemote.slice(0, MAX_SEC_INDIVIDUAL).entries()) {
    findings.push(
      crearHallazgo({
        id: `HOST-SEC-WIN-PRIV-${contador(i)}`,
        title: t("normalizer.b.win.priv.title"),
        severity: R.SSH_ACCEPTED_ROOT,
        evidence: t("normalizer.b.win.priv.evidence", { user: textoOGuion(p.user), ip: textoOGuion(p.ip), date: textoOGuion(p.timestamp) }),
        fix: `${ADMIN_ACCOUNT_FIX}\n${RDP_HARDEN_FIX}`,
        category: "system-logs",
        source: "security-events",
      })
    );
  }
  if (privLocal.length > 0) {
    const users = [...new Set(privLocal.map((p) => p.user).filter(Boolean))];
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-WIN-PRIVL",
        title: t("normalizer.b.win.privl.title", { n: privLocal.length, W }),
        severity: "info",
        evidence: t("normalizer.b.win.privl.evidence", { users: users.slice(0, 5).join(", ") || "—" }),
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Sesiones activas: RDP individual, locales agregadas.
  const rdpSessions = sessions.filter((s) => s.origin);
  const localSessions = sessions.filter((s) => !s.origin);

  for (const [i, s] of rdpSessions.entries()) {
    findings.push(
      crearHallazgo({
        id: `HOST-SEC-SES-${contador(i)}`,
        title: t("normalizer.b.win.ses.title"),
        severity: R.REMOTE_SESSION,
        evidence: t("normalizer.b.win.ses.evidence", { user: textoOGuion(s.user), tty: textoOGuion(s.tty), origin: textoOGuion(s.origin), since: textoOGuion(s.since) }),
        fix: t("normalizer.b.win.ses.fix"),
        category: "system-logs",
        source: "security-events",
      })
    );
  }
  if (localSessions.length > 0) {
    let sufijo;
    if (localSessions.length > 5) {
      sufijo = t("normalizer.b.more", { n: localSessions.length - 5 });
    } else {
      sufijo = "";
    }
    findings.push(
      crearHallazgo({
        id: "HOST-SEC-SES-LOC",
        title: t("normalizer.b.win.sesLoc.title", { n: localSessions.length }),
        severity: "info",
        evidence: localSessions
          .slice(0, 5)
          .map((s) => `${textoOGuion(s.user)} (${textoOGuion(s.tty)})`)
          .join(", ") + sufijo,
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  // Los accesos SSH cuentan aunque el canal Security no se pueda leer.
  const winSsh = raw.ssh || { accepted: [], failed: [] };
  const hasEvents =
    remote.length > 0 ||
    failed.length > 0 ||
    privileged.length > 0 ||
    rdpSessions.length > 0 ||
    (winSsh.accepted || []).length > 0 ||
    (winSsh.failed || []).length > 0;

  if (!hasEvents && !win.securityLogDenied) {
    findings.push(
      crearHallazgo({
        id: "HOST-EVT-INF",
        title: t("normalizer.b.win.inf.title", { W }),
        severity: "info",
        evidence: t("normalizer.b.win.inf.evidence", { sources: (raw.sources || []).join(", ") || "—", W }),
        fix: null,
        category: "system-logs",
        source: "security-events",
      })
    );
  }

  return findings;
}

// El ecosistema sale del campo Type de cada Result, nunca de la ruta: adivinar da gestores cruzados.

// Type de lenguaje → comando ejecutable del gestor correspondiente.
const TRIVY_LANG_CMD = {
  cargo:    (pkg)      => `cargo update -p ${pkg}`,
  npm:      (pkg)      => `npm update ${pkg}`,
  pnpm:     (pkg)      => `pnpm update ${pkg}`,
  yarn:     (pkg)      => `yarn upgrade ${pkg}`,
  pip:      (pkg, ver) => {
    let sufijo;
    if (ver) {
      sufijo = "==" + ver;
    } else {
      sufijo = "";
    }
    return `pip install --upgrade ${pkg}${sufijo}`;
  },
  pipenv:   (pkg, ver) => {
    let sufijo;
    if (ver) {
      sufijo = "==" + ver;
    } else {
      sufijo = "";
    }
    return `pip install --upgrade ${pkg}${sufijo}`;
  },
  poetry:   (pkg)      => `poetry update ${pkg}`,
  gomod:    (pkg, ver) => `go get -u ${pkg}@${ver || "latest"}`,
  bundler:  (pkg)      => `bundle update ${pkg}`,
  gemspec:  (pkg)      => `bundle update ${pkg}`,
  composer: (pkg)      => `composer update ${pkg}`,
};

/** Gestores que actualizan dentro del rango declarado: con un salto de versión mayor no actualizan.
 *  `yarn upgrade` es de Yarn 1; en Yarn 2+ es `yarn up`. */
const RANGE_MANIFEST = {
  cargo: "Cargo.toml", npm: "package.json", pnpm: "package.json", yarn: "package.json",
  poetry: "pyproject.toml", bundler: "Gemfile", gemspec: ".gemspec", composer: "composer.json",
};
function notaDeRango(type, pkg, ver) {
  let manifest = RANGE_MANIFEST[type];
  if (!manifest) return null;
  if (type === "gemspec") manifest = t("normalizer.b.range.gemspec");
  let cual;
  if (ver) {
    cual = t("normalizer.b.range.ver", { ver });
  } else {
    cual = t("normalizer.b.range.fixedVer");
  }
  let extra;
  if (type === "yarn") {
    extra = t("normalizer.b.range.yarnExtra");
  } else {
    extra = "";
  }
  return t("normalizer.b.range.note", { manifest, which: cual, pkg, extra });
}

// Type de lenguaje SIN comando único fiable → recomendación en prosa.
const TRIVY_LANG_MANUAL = new Set([
  "jar", "pom", "gradle", "maven",           // Java
  "nuget", "dotnet-core", "packages-props",  // .NET
  "conan",                                   // C/C++
  "pub",                                     // Dart
  "cocoapods", "swift",                      // iOS/Swift
  "hex",                                     // Erlang/Elixir
  "cran",                                    // R
]);

/** Prefijos administrados por el gestor del SO (en Arch, pip --upgrade sobre /usr/lib falla por PEP 668). */
const SYSTEM_PREFIXES = [
  "/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/share", "/opt",
  "/Library/", "/System/Library/",            // macOS
  "C:\\Program Files", "C:\\Windows",         // Windows
];

/** ¿La ruta cuelga de un prefijo del gestor del SO? */
function esRutaDeSistema(location) {
  if (!location) return false;
  const p = String(location);
  return SYSTEM_PREFIXES.some((prefix) => {
    if (prefix.startsWith("C:")) {
      return p.toLowerCase().startsWith(prefix.toLowerCase());
    } else {
      return p.startsWith(prefix);
    }
  });
}

// Type de paquete de sistema operativo (Class = os-pkgs).
const TRIVY_OS_TYPES = new Set([
  "debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma",
  "almalinux", "amazon", "oracle", "fedora", "suse", "opensuse",
  "opensuse-leap", "opensuse-tumbleweed",
  "photon", "mariner", "cbl-mariner", "azurelinux", "wolfi", "chainguard",
  // Sin estos, en Arch se acababa proponiendo apt.
  "arch", "archlinux", "gentoo",
]);

/** Orden para actualizar el sistema por un paquete del SO vulnerable; el gestor sale del Type. */
function comandoActualizarSistema(type, pkg, ver, pkgManager) {
  // Primero el Type de Trivy y si no el gestor del equipo. Nunca se asume apt.
  const mgr = gestorPorTipoTrivy(type) || pkgManager || null;
  // Se actualiza el sistema entero: paquete a paquete no entra, por ejemplo, un kernel nuevo.
  const cmd = comandoActualizarTodo(mgr);
  let verTxt;
  if (ver) {
    verTxt = t("normalizer.b.sys.verTo", { ver });
  } else {
    verTxt = t("normalizer.b.sys.verSelf");
  }
  const nota = t("normalizer.b.sys.note", { pkg, verTxt });
  if (cmd) return { fix: `${cmd}\n${nota}`, command: cmd };
  return {
    fix: `${nota} ${t("normalizer.b.sys.distroManager")}`,
    command: null,
  };
}

/** Paso de resolución de un paquete vulnerable en el host. Sin Type no se adivina el ecosistema. */
function comandoSolucionTrivy(target, pkgName, fixedVersion, platform, pkgType = "", pkgManager = null, meta = {}) {
  if (!pkgName) return { fix: null, command: null };
  const pkg = pkgName.split("@")[0];
  const ver = fixedVersion || null;
  const type = String(pkgType || "").toLowerCase();
  const location = meta.location || target || null;

  // Sin PkgPath, Trivy leyó un lockfile: no hay nada que actualizar en el equipo.
  if (meta.origin === "declared") {
    let donde;
    if (location) {
      donde = ` (${location})`;
    } else {
      donde = "";
    }
    return {
      fix: t("normalizer.b.fix.declared", { pkg, where: donde }),
      command: null,
    };
  }

  if (TRIVY_OS_TYPES.has(type)) {
    if (ver) {
      return comandoActualizarSistema(type, pkg, ver, pkgManager);   // ya devuelve { fix, command }
    } else {
      return {
            fix: t("normalizer.b.fix.osNoFix", { pkg, type }),
            command: null,
          };
    }
  }

  if (TRIVY_LANG_CMD[type]) {
    const cmd = TRIVY_LANG_CMD[type](pkg, ver);
    // La nota va en línea aparte: `command` copia solo el comando.
    const nota = notaDeRango(type, pkg, ver);
    let arreglo;
    if (nota) {
      arreglo = `${cmd}\n${nota}`;
    } else {
      arreglo = cmd;
    }
    return { fix: arreglo, command: cmd };
  }

  // python-pkg y node-pkg son instalaciones reales; bajo un prefijo del sistema manda el gestor del SO.
  if (type === "python-pkg") {
    if (esRutaDeSistema(location)) {
      const mgr = pkgManager || null;
      const cmd = comandoActualizar(mgr, pkg);
      if (cmd) return { fix: cmd, command: cmd };
      return {
        fix: t("normalizer.b.fix.pythonSystem", { pkg, location, manager: nombreGestor(mgr) }),
        command: null,
      };
    }
    const cmd = TRIVY_LANG_CMD.pip(pkg, ver);
    return { fix: cmd, command: cmd };
  }

  if (type === "node-pkg") {
    // Sin package.json en un ancestro no hay nada que npm update pueda resolver.
    if (tieneFicheroPadre(location, "package.json")) {
      const cmd = TRIVY_LANG_CMD.npm(pkg, ver);
      return { fix: `${cmd}\n${notaDeRango("npm", pkg, ver)}`, command: cmd };
    }
    return {
      fix: t("normalizer.b.fix.nodeNoManifest", { pkg, where: location || t("normalizer.b.fix.nodeModulesFolder") }),
      command: null,
    };
  }

  if (TRIVY_LANG_MANUAL.has(type)) {
    let arreglo;
    if (ver) {
      arreglo = t("normalizer.b.fix.manualVer", { pkg, ver, type });
    } else {
      arreglo = t("normalizer.b.fix.manualNoVer", { pkg, type });
    }
    return {
      fix: arreglo,
      command: null,
    };
  }

  // Binario Go: no hay gestor que lo actualice, se actualiza la herramienta que lo incluye.
  if (type === "gobinary" ||
      /^(github\.com|google\.golang\.org|golang\.org|gopkg\.in|go\.uber\.org|k8s\.io)\//i.test(pkgName)) {
    return {
      fix: t("normalizer.b.fix.goModule", { pkg, manager: nombreGestor(pkgManager) }),
      command: null,
    };
  }

  // Type no mapeado: prosa, nunca otro ecosistema.
  if (type) {
    let arreglo;
    if (ver) {
      arreglo = t("normalizer.b.fix.typeVer", { pkg, ver, type });
    } else {
      arreglo = t("normalizer.b.fix.typeNoVer", { pkg, type });
    }
    return {
      fix: arreglo,
      command: null,
    };
  }

  // Sin Type no se adivina: prosa.
  let verTxt;
  if (ver) {
    verTxt = t("normalizer.b.fix.noType.verTxt", { ver });
  } else {
    verTxt = "";
  }
  let donde;
  if (target) {
    donde = t("normalizer.b.fix.noType.where", { target });
  } else {
    donde = "";
  }
  return {
    fix: t("normalizer.b.fix.noType", { pkg, where: donde, verTxt, manager: nombreGestor(pkgManager) }),
    command: null,
  };
}

/** ¿Existe `filename` en la carpeta de `location` o en alguno de sus ancestros? */
function tieneFicheroPadre(location, filename) {
  if (!location) return false;
  let dir = path.dirname(String(location));
  for (let i = 0; i < 12 && dir && dir !== path.dirname(dir); i++) {
    try {
      if (fs.existsSync(path.join(dir, filename))) return true;
    } catch (_) { /* permisos: no bloquear la normalización */ }
    dir = path.dirname(dir);
  }
  return false;
}

/** JSON de `trivy fs` o `trivy image` a findings, agrupados por paquete (N CVE → 1 finding) y por severidad. */

/** Pasos de resolución de un finding de imagen: la imagen es inmutable, se cambia el tag o se reconstruye.
 *  "## " abre una rama y "> " es una nota. */
function solucionImagen({ image, pkg, fixedVersion } = {}) {
  const img = image || t("normalizer.b.img.defaultName");
  let intro;
  if (pkg && fixedVersion) {
    intro = [t("normalizer.b.img.intro", { pkg, ver: fixedVersion })];
  } else {
    intro = [];
  }
  return [
    ...intro,
    t("normalizer.b.img.branchFixedTag"),
    t("normalizer.b.img.changeTag", { image: img }),
    t("normalizer.b.img.checkRegistry"),
    t("normalizer.b.img.branchNoTag"),
    t("normalizer.b.img.slim1"),
    t("normalizer.b.img.slim2"),
    t("normalizer.b.img.branchOwn"),
    t("normalizer.b.img.rebuild"),
    t("normalizer.b.img.appDep"),
    t("normalizer.b.img.note"),
  ].join("\n");
}

/** CVSS de una vulnerabilidad de Trivy: V3 sobre V2 y NVD como fuente preferida. */
function extraerCvss(v) {
  const c = v && v.CVSS;
  if (!c || typeof c !== "object") return null;
  const preferred = ["nvd", "redhat", "ghsa"];
  const keys = [...preferred, ...Object.keys(c).filter((k) => !preferred.includes(k))];
  for (const field of ["V3Score", "V2Score"]) {
    for (const k of keys) {
      if (c[k] && typeof c[k][field] === "number") return c[k][field];
    }
  }
  return null;
}

/** Etiqueta legible de la URL del advisory, para saber a qué fuente lleva el enlace. */
function etiquetaDeUrl(url) {
  try {
    const host = new URL(url).hostname.replace(/^www\./, "");
    const MAP = {
      "security-tracker.debian.org": "Debian",
      "security.alpinelinux.org": "Alpine",
      "ubuntu.com": "Ubuntu",
      "access.redhat.com": "Red Hat",
      "nvd.nist.gov": "NVD",
      "github.com": "GitHub",
      "avd.aquasec.com": "Aqua",
    };
    return MAP[host] || host;
  } catch (e) {
    return "Advisory";
  }
}

/** Advisory fiable: la PrimaryURL de avd.aquasec.com da 404 en CVE recientes, se prefiere el tracker del DataSource. */
function mejorUrlAviso(v) {
  const id = ((v && v.VulnerabilityID) || "").toUpperCase();
  const ds = (((v && v.DataSource) || {}).Name || "").toLowerCase();

  if (/^CVE-\d{4}-\d+$/.test(id)) {
    if (ds.includes("debian")) return { url: `https://security-tracker.debian.org/tracker/${id}`, label: "Debian" };
    if (ds.includes("alpine")) return { url: `https://security.alpinelinux.org/vuln/${id}`, label: "Alpine" };
    if (ds.includes("ubuntu")) return { url: `https://ubuntu.com/security/${id}`, label: "Ubuntu" };
    if (ds.includes("red hat") || ds.includes("redhat")) return { url: `https://access.redhat.com/security/cve/${id}`, label: "Red Hat" };
    const puc = (v && v.PrimaryURL) || "";
    if (puc && !/avd\.aquasec\.com/i.test(puc)) return { url: puc, label: etiquetaDeUrl(puc) };
    return { url: `https://nvd.nist.gov/vuln/detail/${id}`, label: "NVD" };
  }

  const pu = (v && v.PrimaryURL) || "";
  if (pu && !/avd\.aquasec\.com/i.test(pu)) return { url: pu, label: etiquetaDeUrl(pu) };
  const ref = ((v && v.References) || []).find((r) => /^https?:\/\//i.test(r));
  if (ref) {
    return { url: ref, label: etiquetaDeUrl(ref) };
  } else {
    return { url: null, label: null };
  }
}

/** Advisory de Vulners. Los CVE se llevan al NVD, no al espejo de Vulners. */
function mejorUrlAvisoRed(id, sourceUrl) {
  const value = String(id || "").toUpperCase();
  if (/^CVE-\d{4}-\d+$/.test(value)) {
    return { url: `https://nvd.nist.gov/vuln/detail/${value}`, label: "NVD" };
  }
  return mejorUrlAviso({ VulnerabilityID: value, PrimaryURL: sourceUrl || "" });
}

/** Añade al finding los metadatos que Trivy ya trae y crearHallazgo no conserva. */
function anadirMetaImagen(f, meta) {
  if (meta.pkg)              f.pkg = String(meta.pkg);
  if (meta.installedVersion) f.installedVersion = String(meta.installedVersion);
  if (meta.fixedVersion)     f.fixedVersion = String(meta.fixedVersion);
  if (meta.cveId)            f.cveId = String(meta.cveId);
  if (typeof meta.cveCount === "number") f.cveCount = meta.cveCount;
  if (typeof meta.cvss === "number")     f.cvss = meta.cvss;
  if (meta.primaryUrl)       f.primaryUrl = String(meta.primaryUrl);
  if (meta.advisoryLabel)    f.advisoryLabel = String(meta.advisoryLabel);
  return f;
}

/** Findings a partir del JSON de Trivy. */
/** Procedencia del paquete: con PkgPath, fichero en disco; con Class 'os-pkgs', instalado por el gestor. */
function origenDe(result, v) {
  const fromOsDb = result && result.Class === "os-pkgs";
  if (fromOsDb || v.PkgPath) {
    return "installed";
  } else {
    return "declared";
  }
}

/** Finding agregado de vulnerabilidades no accionables: info y sin `fix`, pero visibles. */
function textoAgregado({ count, noun, evidenceHead, body }) {
  return {
    title: `${count} ${noun}`,
    evidence: [evidenceHead, ...body].join("\n\n"),
  };
}

function hallazgoAgregado({ id, count, noun, evidenceHead, body, source, origin }) {
  const texto = textoAgregado({ count, noun, evidenceHead, body });
  return crearHallazgo({
    id,
    title: texto.title,
    severity: "info",
    evidence: texto.evidence,
    // Sin `fix`: no hay acción que ofrecer.
    fix: null,
    category: "system",
    source,
    origin,
    // Resume muchos hallazgos, no describe un dato del equipo.
    aggregate: true,
  });
}

/** Cuenta ficheros distintos, para poder decir "en M ficheros" sin inventarse la cifra. */
function contarFicheros(items) {
  const ficheros = new Set();
  for (const it of items) {
    const f = it.location || it.target;
    if (f) ficheros.add(f);
  }
  return ficheros.size;
}

/** HOST-CVE-DECLARED: todas las versiones declaradas en lockfiles del host en un solo finding. */
function agregadoDeclarado(declared) {
  const n = declared.length;
  const nFicheros = contarFicheros(declared);
  const conFix = declared.filter((x) => x.v && x.v.FixedVersion).length;

  let ficheros;
  if (nFicheros === 1) {
    ficheros = tn("normalizer.b.agg.files", 1);
  } else {
    ficheros = tn("normalizer.b.agg.files", nFicheros);
  }
  // La cifra de corregibles va junto a la aclaración para que no se lea como una lista de tareas.
  let fix;
  if (conFix === 0) {
    fix = t("normalizer.b.agg.fixNone");
  } else if (conFix === n) {
    fix = t("normalizer.b.agg.fixAll");
  } else {
    fix = t("normalizer.b.agg.fixSome", { n: conFix });
  }

  const sustantivo = tn("normalizer.b.agg.declNoun", n);
  return hallazgoAgregado({
    id: "HOST-CVE-DECLARED",
    count: n,
    noun: sustantivo,
    evidenceHead: t("normalizer.b.agg.declHead", { files: ficheros }),
    body: [
      t("normalizer.b.agg.declBody1", { fix }),
      t("normalizer.b.agg.declBody2"),
      t("normalizer.b.agg.declBody3"),
    ],
    source: "trivy",
    // Con origin 'declared', esAccionable() lo deja fuera del riesgo global.
    origin: "declared",
  });
}

/** Resumen de las comprobaciones omitidas para el panel de Alcance, derivado de los `*-SKIP`. null si no hay. */
function resumenOmitidas(findings) {
  const omitidas = (findings || []).filter((f) => f && f.skipped === true);
  if (!omitidas.length) return null;

  // Apagada, no aplica y fallida se cuentan por separado.
  const apagadas = omitidas.filter((f) => f.kind === "disabled");
  const noAplican = omitidas.filter((f) => f.notApplicable === true);
  const fallidas = omitidas.filter((f) => f.kind !== "disabled" && f.notApplicable !== true);

  const trozos = [];
  if (fallidas.length) {
    let trozo;
    trozo = tn("normalizer.b.skip.failed", fallidas.length);
    trozos.push(trozo);
  }
  if (noAplican.length) {
    let trozo;
    trozo = tn("normalizer.b.skip.na", noAplican.length);
    trozos.push(trozo);
  }
  if (apagadas.length) {
    let trozo;
    trozo = tn("normalizer.b.skip.disabled", apagadas.length);
    trozos.push(trozo);
  }

  const sustantivo = tn("normalizer.b.skip.noun", omitidas.length);
  // Solo las fallidas dejan un hueco; las otras son alcance conocido.
  let hueco;
  if (fallidas.length) {
    hueco = t("normalizer.b.skip.gapFailed");
  } else {
    hueco = t("normalizer.b.skip.gapNone");
  }
  const texto = textoAgregado({
    count: omitidas.length,
    noun: sustantivo,
    evidenceHead: t("normalizer.b.skip.head", { list: trozos.join(", ") }),
    body: [
      hueco,
      t("normalizer.b.skip.detail"),
    ],
  });

  return {
    ...texto,
    total: omitidas.length,
    failed: fallidas.length,
    notApplicable: noAplican.length,
    disabled: apagadas.length,
    // Una línea por módulo, con el título del propio finding.
    items: omitidas.map((f) => {
      let estado;
      if (f.kind === "disabled") {
        estado = "disabled";
      } else if (f.notApplicable === true) {
        estado = "not-applicable";
      } else {
        estado = "failed";
      }
      return {
        id: f.id,
        title: f.title,
        reason: f.evidence,
        kind: f.kind || null,
        estado,
      };
    }),
  };
}

/** Etiqueta legible del sistema: "debian 13.6", o solo la familia si Trivy no dio la versión. */
function etiquetaSistema(os) {
  if (!os || !os.family) return t("normalizer.b.os.unknown");
  if (os.name) {
    return `${os.family} ${os.name}`;
  } else {
    return String(os.family);
  }
}

/** Estado de corrección de Trivy, en español. Null si no lo da. */
function estadoCorreccion(status) {
  const estados = {
    affected: t("normalizer.b.cvestatus.affected"),
    will_not_fix: t("normalizer.b.cvestatus.will_not_fix"),
    fix_deferred: t("normalizer.b.cvestatus.fix_deferred"),
    end_of_life: t("normalizer.b.cvestatus.end_of_life"),
    under_investigation: t("normalizer.b.cvestatus.under_investigation"),
  };
  const clave = String(status || "").toLowerCase();
  if (estados[clave]) {
    return estados[clave];
  } else {
    return null;
  }
}

/** Paquetes sin corrección que aparecen en más de una versión. */
function repetidosSinParche(grupos) {
  const repetidos = new Set();
  const vistos = new Set();
  for (const grp of grupos || []) {
    if (vistos.has(grp.pkg)) repetidos.add(grp.pkg);
    vistos.add(grp.pkg);
  }
  return repetidos;
}

/** Paquetes del sistema (lib/trivy-rootfs.js): un finding por paquete, con corrección o sin ella. */
function desdeTrivyRootfs(raw, platform, pkgManager) {
  if (!raw) return [];
  if (raw.skipped) return [hallazgoRootfsOmitido(raw, platform)];

  const findings = [];
  const label = etiquetaSistema(raw.os);
  // Un paquete puede estar en dos versiones (multiarch): entonces la versión entra en el id para no repetirlo.
  const repetidos = new Set();
  const vistos = new Set();
  for (const grp of raw.fixable || []) {
    if (vistos.has(grp.pkg)) repetidos.add(grp.pkg);
    vistos.add(grp.pkg);
  }

  // Un finding por paquete actualizable.
  for (const grp of raw.fixable || []) {
    const n = grp.cves.length;
    const version = grp.installedVersion || t("normalizer.b.rootfs.noVersion");
    // Se actualiza el sistema entero: paquete a paquete no entra, por ejemplo, un kernel nuevo.
    const cmd = comandoActualizarTodo(pkgManager);

    // Los CVE con su severidad, como evidencia: el usuario tiene que poder buscarlos.
    const MAX_LIST = 12;
    const listed = grp.cves.slice(0, MAX_LIST)
      .map((c) => `${c.id} (${c.severity.toLowerCase()})`).join(", ");
    const rest = n - MAX_LIST;
    let cveList;
    if (rest > 0) {
      cveList = t("normalizer.b.listMore", { list: listed, rest });
    } else {
      cveList = listed;
    }

    // Id por nombre de paquete para que se mantenga entre ejecuciones.
    let identificador;
    if (repetidos.has(grp.pkg)) {
      identificador = `HOST-OS-PKG-${grp.pkg}@${grp.installedVersion || "sin-version"}`;
    } else {
      identificador = `HOST-OS-PKG-${grp.pkg}`;
    }
    let arreglo;
    if (cmd) {
      arreglo = `${cmd}\n${t("normalizer.b.rootfs.fixedFixCmd", { pkg: grp.pkg, fixed: grp.fixedVersion })}`;
    } else {
      arreglo = t("normalizer.b.rootfs.fixedFixNoCmd", { manager: nombreGestor(pkgManager), pkg: grp.pkg, fixed: grp.fixedVersion });
    }
    findings.push(crearHallazgo({
      id: identificador,
      title: tn("normalizer.b.rootfs.fixedTitle", n, { pkg: grp.pkg, version, fixed: grp.fixedVersion }),
      // La máxima del grupo: la urgencia la marca la peor.
      severity: severidadTrivy(grp.maxSeverity),
      evidence: t("normalizer.b.rootfs.fixedEvidence", { pkg: grp.pkg, version, label, fixed: grp.fixedVersion, cves: cveList }),
      fix: arreglo,
      command: cmd,
      category: "system",
      source: "trivy",
      // Leído de la base de datos del gestor: cuenta para el riesgo global.
      origin: "installed",
    }));
  }

  // Sin corrección: un finding por paquete con la severidad de Trivy; el estado va aparte.
  const unfixed = raw.unfixed || { total: 0, groups: [] };
  const repetidosSin = repetidosSinParche(unfixed.groups);
  for (const grp of unfixed.groups || []) {
    const n = grp.cves.length;
    const version = grp.installedVersion || t("normalizer.b.rootfs.noVersion");

    const MAX_LIST = 12;
    const listed = grp.cves.slice(0, MAX_LIST).map((c) => {
      const estado = estadoCorreccion(c.status);
      if (estado) {
        return `${c.id} (${c.severity.toLowerCase()}, ${estado})`;
      } else {
        return `${c.id} (${c.severity.toLowerCase()})`;
      }
    }).join(", ");
    const rest = n - MAX_LIST;
    let cveList;
    if (rest > 0) {
      cveList = t("normalizer.b.listMore", { list: listed, rest });
    } else {
      cveList = listed;
    }

    let identificador;
    if (repetidosSin.has(grp.pkg)) {
      identificador = `HOST-OS-UNFIXED-${grp.pkg}@${grp.installedVersion || "sin-version"}`;
    } else {
      identificador = `HOST-OS-UNFIXED-${grp.pkg}`;
    }
    findings.push(crearHallazgo({
      id: identificador,
      title: tn("normalizer.b.rootfs.unfixedTitle", n, { pkg: grp.pkg, version }),
      severity: severidadTrivy(grp.maxSeverity),
      evidence: t("normalizer.b.rootfs.unfixedEvidence", { pkg: grp.pkg, version, label, cves: cveList }),
      fix: t("normalizer.b.rootfs.unfixedFix"),
      command: null,
      category: "system",
      source: "trivy",
      origin: "installed",
    }));
  }

  return findings;
}

/** Paquetes del sistema no analizados, con texto propio: 'os-unsupported' es un límite de la plataforma. */
function hallazgoRootfsOmitido(raw, platform) {
  const reason = String(raw.reason || t("normalizer.b.omit.reasonDefault")).trim().replace(/(?<!\.\.)\.?$/, ".");
  const kind = raw.kind || null;

  let fix;
  // Apagado por el usuario: no es un fallo y no hay nada que arreglar.
  if (kind === "disabled") {
    fix = t("normalizer.b.omit.fixDisabled");
  } else if (kind === "os-unsupported") {
    if (platform === "darwin") {
      fix = t("normalizer.b.omit.fixDarwin");
    } else if (platform === "win32") {
      fix = t("normalizer.b.omit.fixWin");
    } else if (raw.os && raw.os.family) {
      // Derivada de Debian o Ubuntu: Trivy lee los paquetes pero no tiene avisos para esa versión.
      fix = t("normalizer.b.omit.fixNoAdvisories");
    } else {
      fix = t("normalizer.b.omit.fixUnknownDistro");
    }
  } else if (kind === "output-too-large") {
    fix = t("normalizer.b.omit.fixTooLarge");
  } else if (kind === "timeout") {
    fix = t("normalizer.b.omit.fixTimeout");
  } else {
    fix = t("normalizer.b.omit.fixDefault");
  }

  let titulo;
  if (esNoAplica(kind)) {
    titulo = t("normalizer.b.omit.titleNa");
  } else if (kind === "disabled") {
    titulo = t("normalizer.b.omit.titleDisabled");
  } else {
    titulo = t("normalizer.b.omit.titleFail");
  }
  let evidencia;
  if (esNoAplica(kind)) {
    evidencia = t("normalizer.b.omit.evNa", { reason });
  } else {
    evidencia = t("normalizer.b.omit.evFail", { reason });
  }
  return crearHallazgo({
    id: "HOST-OS-CVE-SKIP",
    title: titulo,
    severity: "info",
    evidence: evidencia,
    fix,
    category: "system",
    source: "trivy",
    isCommand: false,
    skipped: true,
    kind,
    notApplicable: esNoAplica(kind),
  });
}

function desdeTrivy(raw, idPrefix, category = "vulnerability", source = "trivy", opts = {}) {
  const platform   = opts.platform || process.platform;
  const pkgManager = opts.pkgManager || null;
  if (!raw) return [];
  let context;
  if (idPrefix.startsWith("IMG")) {
    context = "image";
  } else {
    context = "host";
  }
  if (raw.skipped) {
    // En imagen cada fallo ya sale como IMG-SCAN-ERR desde el nodo; no se cuenta dos veces.
    if (context === "image" && Array.isArray(raw.failed) && raw.failed.length) return [];
    return [hallazgoFuenteOmitida("trivy", raw, platform, idPrefix, context, category)];
  }

  // Campos externos que acaban en el fix: un salto de línea fabricaría un "$ orden" copiable.
  const unaLinea = (s) => {
    if (typeof s === "string") {
      return s.replace(/[\x00-\x1f\x7f\u2028\u2029]+/g, " ");
    } else {
      return s;
    }
  };
  const VULN_ID_FIELDS = ["VulnerabilityID", "PkgName", "PkgID", "PkgPath", "InstalledVersion", "FixedVersion"];
  const results = (raw.Results || []).map((r) => ({
    ...r,
    Target: unaLinea(r.Target),
    __image: unaLinea(r.__image),
    Vulnerabilities: (r.Vulnerabilities || []).map((v) => {
      const c = { ...v };
      for (const k of VULN_ID_FIELDS) c[k] = unaLinea(c[k]);
      return c;
    }),
  }));

  const seen = new Set();
  const allVulns = [];   // { v, target, sev }

  for (const result of results) {
    const target = result.Target || "unknown";
    // Ecosistema del Result; se propaga hasta comandoSolucionTrivy para elegir el gestor.
    const type = result.Type || "";
    // Etiqueta de imagen del Result: agrupa los hallazgos cuando se escanean varias.
    const image = result.__image || "";

    // Dependencias de desarrollo de Homebrew Cellar: bajan un nivel de severidad.
    const isDevDependency = (result.Target || "").includes("/Cellar/") &&
      ["phpmyadmin", "protobuf", "playwright", "python"].some((t) =>
        (result.Target || "").toLowerCase().includes(t));

    for (const v of (result.Vulnerabilities || [])) {
      // La procedencia entra en la clave para no descartar el instalado si antes salió el declarado.
      const originKey = origenDe(result, v);
      const key = `${image}|${originKey}|${v.VulnerabilityID}:${v.PkgName}:${v.InstalledVersion}`;
      if (seen.has(key)) continue;
      seen.add(key);

      let sev = severidadTrivy(v.Severity);
      if (isDevDependency && sev === "high")     sev = "medium";
      if (isDevDependency && sev === "critical") sev = "high";

      const origin   = origenDe(result, v);
      const location = v.PkgPath || target || null;

      allVulns.push({ v, target, sev, image, type, origin, location });
    }
  }

  // Las declaradas se colapsan antes de repartir por severidad, porque los resúmenes mezclados
  // pierden el `origin`. Solo en host: en audit-image son el contenido del informe.
  let declared;
  if (opts.collapseDeclared) {
    declared = allVulns.filter((x) => x.origin === "declared");
  } else {
    declared = [];
  }
  let restantes;
  if (opts.collapseDeclared) {
    restantes = allVulns.filter((x) => x.origin !== "declared");
  } else {
    restantes = allVulns;
  }

  // Un paquete con N CVEs da un finding, con la severidad más alta del grupo.
  const pkgGroups = new Map();
  const medByTarget    = new Map();   // image|target → { image, target, vulns[] }
  const lowInfoByImage = new Map();   // image → { image, count, targets:Set }

  for (const item of restantes) {
    const { v, target, sev, image, type, origin, location } = item;
    if (sev === "critical" || sev === "high") {
      // El mismo paquete en dos imágenes, o declarado e instalado, son grupos distintos.
      const pkgKey = `${image}|${origin}|${v.PkgName}:${v.InstalledVersion || ""}`;
      if (!pkgGroups.has(pkgKey)) {
        pkgGroups.set(pkgKey, { items: [], maxSev: sev, target, image, type, origin, location });
      }
      const grp = pkgGroups.get(pkgKey);
      grp.items.push(item);
      grp.maxSev = severidadMaxima(grp.maxSev, sev);
    } else if (sev === "medium") {
      // Medium agrupado por imagen, o por target si no hay imagen.
      const medKey = image || target;
      if (!medByTarget.has(medKey)) medByTarget.set(medKey, { image, target, vulns: [], origins: new Set() });
      medByTarget.get(medKey).vulns.push(v);
      medByTarget.get(medKey).origins.add(origin);
    } else {
      // Low/info agrupados por imagen, o globales si no hay imagen.
      const k = image || "";
      if (!lowInfoByImage.has(k)) {
        lowInfoByImage.set(k, { image, count: 0, targets: new Set(), origins: new Set() });
      }
      const e = lowInfoByImage.get(k);
      e.count++;
      e.targets.add(target);
      e.origins.add(origin);
    }
  }

  // Un resumen solo lleva procedencia si todos sus ítems coinciden.
  const origenComun = (origins) => {
    if (origins && origins.size === 1) {
      return [...origins][0];
    } else {
      return null;
    }
  };

  const findings = [];
  let n = 1;

  for (const [, grp] of pkgGroups) {
    const { items, maxSev, target, image, type, origin, location } = grp;
    const first = items[0].v;
    const pkgLabel = `${first.PkgName}@${first.InstalledVersion || "?"}`;

    const fixedVersion = items.map((i) => i.v.FixedVersion).find(Boolean) || null;

    let title, evidence;

    if (items.length === 1) {
      title    = `${first.VulnerabilityID}: ${pkgLabel}`;
      evidence = t("normalizer.b.trivy.single.evidence", { id: first.VulnerabilityID, pkg: first.PkgName, version: first.InstalledVersion || "", desc: (first.Description || "").slice(0, 200) });
    } else {
      title = t("normalizer.b.trivy.multi.title", { count: items.length, pkg: pkgLabel });
      const MAX_IDS = 5;
      const ids     = items.slice(0, MAX_IDS).map((i) => i.v.VulnerabilityID);
      const rest    = items.length - MAX_IDS;
      let idList;
      if (rest > 0) {
        idList = t("normalizer.b.listMore", { list: ids.join(", "), rest });
      } else {
        idList = ids.join(", ");
      }
      const desc    = (first.Description || "").slice(0, 150);
      if (desc) {
        evidence = `${idList}. ${desc}`;
      } else {
        evidence = idList;
      }
    }

    // En imagen, el fix es de tag; en host, el comando real que fija quien lo genera.
    let fixText, fixCommand;
    if (context === "image") {
      fixText = solucionImagen({ image: image || target, pkg: first.PkgName, fixedVersion });
      fixCommand = null;   // una imagen nunca se arregla con un comando único
    } else if (origin === "declared") {
      // En un lockfile no hay software que actualizar, haya o no FixedVersion.
      const r = comandoSolucionTrivy(target, first.PkgName, fixedVersion, platform, type, pkgManager, { origin, location });
      fixText = r.fix;
      fixCommand = r.command;
    } else if (fixedVersion) {
      const r = comandoSolucionTrivy(target, first.PkgName, fixedVersion, platform, type, pkgManager, { origin, location });
      fixText = r.fix;
      fixCommand = r.command;
    } else {
      fixText = t("normalizer.b.trivy.noFix", { pkg: first.PkgName });
      fixCommand = null;
    }

    const f = crearHallazgo({
      id:       `${idPrefix}-${String(n++).padStart(3, "0")}`,
      title,
      severity: maxSev,
      evidence,
      fix:      fixText,
      // null: sin botón; string: botón «Copiar».
      command:  fixCommand,
      category,
      source,
      image: image || null,
      origin,
      location,
    });
    {
      const scores = items.map((i) => extraerCvss(i.v)).filter((x) => typeof x === "number");
      const adv = mejorUrlAviso(first);
      let cve;
      if (items.length === 1) {
        cve = first.VulnerabilityID;
      } else {
        cve = null;
      }
      let puntuacion;
      if (scores.length) {
        puntuacion = Math.max(...scores);
      } else {
        puntuacion = null;
      }
      anadirMetaImagen(f, {
        pkg:              first.PkgName,
        installedVersion: first.InstalledVersion,
        fixedVersion,
        cveId:            cve,
        cveCount:         items.length,
        cvss:             puntuacion,
        primaryUrl:       adv.url,
        advisoryLabel:    adv.label,
      });
    }
    findings.push(f);
  }

  let medIdx = 1;
  for (const [, grp] of medByTarget) {
    const { image, target, vulns, origins } = grp;
    const label = image || target;
    const MAX_IDS = 5;
    const shownIds = vulns.slice(0, MAX_IDS).map((v) => v.VulnerabilityID);
    const remaining = vulns.length - MAX_IDS;
    let evidence;
    if (remaining > 0) {
      evidence = t("normalizer.b.listMore", { list: shownIds.join(", "), rest: remaining });
    } else {
      evidence = shownIds.join(", ");
    }

    let arreglo;
    if (context === "image") {
      arreglo = solucionImagen({ image: label });
    } else {
      arreglo = t("normalizer.b.trivy.med.fix", { label });
    }
    const fMed = crearHallazgo({
      id:       `${idPrefix}-MED-${String(medIdx++).padStart(3, "0")}`,
      title:    t("normalizer.b.trivy.med.title", { n: vulns.length, label }),
      severity: "medium",
      evidence,
      fix:      arreglo,
      // Resumen agrupado: prosa, sin botón.
      command:  null,
      category,
      source,
      image: image || null,
      // Solo si todos los paquetes del resumen comparten procedencia.
      origin: origenComun(origins),
    });
    {
      const scores = vulns.map(extraerCvss).filter((x) => typeof x === "number");
      let puntuacion;
      if (scores.length) {
        puntuacion = Math.max(...scores);
      } else {
        puntuacion = null;
      }
      anadirMetaImagen(fMed, { cveCount: vulns.length, cvss: puntuacion });
    }
    findings.push(fMed);
  }

  const multiLow = lowInfoByImage.size > 1;
  let lowIdx = 1;
  for (const [, grp] of lowInfoByImage) {
    const { image, count, targets, origins } = grp;
    const targetCount = targets.size;
    let where;
    if (image) {
      where = image;
    } else {
      where = tn("normalizer.b.trivy.targets", targetCount);
    }
    let identificador;
    if (multiLow) {
      identificador = `${idPrefix}-LOW-${String(lowIdx++).padStart(3, "0")}`;
    } else {
      identificador = `${idPrefix}-LOW`;
    }
    let evidencia;
    if (image) {
      evidencia = t("normalizer.b.trivy.low.evImage", { count, image });
    } else {
      evidencia = t("normalizer.b.trivy.low.evTargets", { count, targets: tn("normalizer.b.trivy.targets", targetCount) });
    }
    let arreglo;
    if (context === "image") {
      arreglo = solucionImagen({ image: where });
    } else {
      arreglo = t("normalizer.b.trivy.low.fix");
    }
    const fLow = crearHallazgo({
      id:       identificador,
      title:    t("normalizer.b.trivy.low.title", { count, where }),
      severity: "low",
      evidence: evidencia,
      fix:      arreglo,
      // Resumen low/info: prosa, sin botón.
      command:  null,
      category,
      source,
      image:    image || null,
      // Procedencia solo si es uniforme.
      origin: origenComun(origins),
    });
    anadirMetaImagen(fLow, { cveCount: count });
    findings.push(fLow);
  }

  // El agregado de las declaradas va al final: es contexto, no tarea.
  if (declared.length) findings.push(agregadoDeclarado(declared));

  // Carpetas del home donde Trivy falló: un hueco, no un "sin vulnerabilidades".
  let caidas;
  if (context === "host" && raw.scan && raw.scan.children) {
    caidas = (raw.scan.children.skipped || []).filter((c) => c.kind === "error");
  } else {
    caidas = [];
  }
  if (caidas.length) {
    const nombres = caidas.slice(0, 5).map((c) => `~/${unaLinea(c.name)}`).join(", ");
    const titulo = tn("normalizer.b.trivy.partial.title", caidas.length);
    let otras;
    if (caidas.length > 5) {
      otras = t("normalizer.b.trivy.partial.others");
    } else {
      otras = "";
    }
    findings.push(crearHallazgo({
      id: `${idPrefix}-PARTIAL`,
      title: titulo,
      severity: "info",
      evidence: t("normalizer.b.trivy.partial.evidence", { names: nombres, others: otras }),
      fix: t("normalizer.b.trivy.partial.fix"),
      command: null,
      category,
      source,
      isCommand: false,
      skipped: true,
      kind: "error",
    }));
  }

  return findings;
}

/* ── Secretos y configuraciones inseguras (Trivy) ───────────────────────────────────────── */

/** Controles de Dockerfile con ficha propia en el catálogo (normalizer.c.misconf.<ID>.title/.fix); el resto sale con el texto de Trivy. */
const TRIVY_MISCONF_IDS = new Set([
  "DS-0001", "DS-0002", "DS-0004", "DS-0009", "DS-0010", "DS-0013", "DS-0015", "DS-0017",
  "DS-0021", "DS-0022", "DS-0025", "DS-0026", "DS-0029", "DS-0031",
]);

/** Ficha de un control de configuración: la nuestra si existe, la de Trivy si no. */
function fichaConfig(m) {
  if (TRIVY_MISCONF_IDS.has(m.ID)) {
    return { title: t(`normalizer.c.misconf.${m.ID}.title`), fix: t(`normalizer.c.misconf.${m.ID}.fix`) };
  }
  const res = (m.Resolution || "").trim();
  let arreglo;
  if (res) {
    arreglo = t("normalizer.c.misconf.generic.fixWith", { res });
  } else {
    arreglo = t("normalizer.c.misconf.generic.fixWithout");
  }
  return {
    title: m.Title || m.ID || t("normalizer.c.misconf.generic.title"),
    fix: arreglo,
  };
}

/** Reglas de secretos con nombre propio en el catálogo (normalizer.c.secret.rule.<id>); el resto, con su título. */
const TRIVY_SECRET_RULES = new Set([
  "private-key", "github-pat", "github-oauth", "gitlab-pat", "jwt-token", "openai-project-api-key",
  "azure-storage-account-key", "gcp-service-account", "sendgrid-api-token", "maven-settings-password",
  "maven-settings-passphrase", "symfony-default-secret",
  "npm-access-token", "google-api-key", "docker-config-auth", "netrc-password", "git-credentials",
  "pgpass-entry", "url-credentials", "generic-secret-assignment",
]);

/** Trivy enmascara `Match` con asteriscos, pero solo cubre parte del valor: en un token de Slack deja a la vista
 *  el final tras el prefijo. Por eso no basta con comprobar que haya un asterisco. Se conservan solo las palabras
 *  que parecen nombres de variable o texto (letras y guiones bajos) y todo lo demás se sustituye por asteriscos.
 *  Si no queda ningún asterisco, Trivy no enmascaró nada y no se enseña nada. */
const SEPARADORES_MATCH = /([\s"'`=:,;(){}\[\]<>]+)/;
function palabraSegura(t) {
  if (/^\*+$/.test(t)) return true;
  if (!/^[A-Za-z_][A-Za-z_.]*$/.test(t)) return false;
  return t.length <= 24 || /[_.]/.test(t);
}
function coincidenciaOculta(sec) {
  const m = String(sec.Match || "").replace(/[\x00-\x1f\x7f]+/g, " ").trim();
  if (!m || !m.includes("*")) return null;
  const partes = m.split(SEPARADORES_MATCH).map((t, i) => {
    if (i % 2 === 1 || t === "") return t;          // separadores tal cual
    return palabraSegura(t) ? t : "*".repeat(Math.min(t.length, 40));
  });
  const salida = partes.join("");
  if (salida.length > 120) {
    return salida.slice(0, 117) + "...";
  } else {
    return salida;
  }
}

/** Etiqueta "~/…" de una ruta relativa al home. */
const rutaDesdeHome = (rel) => {
  if (rel.startsWith("/")) {
    return rel;
  } else {
    return `~/${rel}`;
  }
};

/** Carpeta que agrupa el ruido: las dos primeras piezas de la ruta. */
function grupoDeRuido(rel) {
  const segs = rel.split("/").filter(Boolean);
  return rutaDesdeHome(segs.slice(0, Math.min(2, segs.length - 1) || 1).join("/"));
}

/** "~/a (3), ~/b (1) y 2 carpetas más". */
function listaDeGrupos(map, max = 6) {
  const items = [...map.entries()].sort((a, b) => b[1] - a[1]);
  const shown = items.slice(0, max).map(([k, n]) => `${k} (${n})`);
  const rest = items.length - max;
  if (rest > 0) {
    return tn("normalizer.c.groups.more", rest, { shown: shown.join(", ") });
  } else {
    return shown.join(", ");
  }
}

/** Ruta de un Result: absoluta si se conoce la raíz del escaneo. */
function rutaResultadoTrivy(result) {
  const target = String(result.Target || "");
  if (result.__root && !path.isAbsolute(target)) {
    return path.join(result.__root, target);
  } else {
    return target;
  }
}

/** Secretos y configuraciones inseguras de un informe de Trivy. La severidad depende de dónde está
 *  el fichero (lib/secret-context.js). Nunca se copian `Code` ni `CauseMetadata`: van sin enmascarar. */
function desdeSecretosYConfig(raw, opts = {}) {
  if (!raw || raw.skipped) return [];
  let context;
  if (opts.context === "image") {
    context = "image";
  } else {
    context = "host";
  }
  let pre;
  if (context === "image") {
    pre = "IMG";
  } else {
    pre = "HOST";
  }
  let home;
  if (opts.home) {
    home = opts.home;
  } else if (raw.scan && raw.scan.mode === "fs-by-children") {
    home = raw.scan.target;
  } else {
    home = null;
  }
  const unaLinea = (x) => {
    if (typeof x === "string") {
      return x.replace(/[\x00-\x1f\x7f\u2028\u2029]+/g, " ").trim();
    } else {
      return x;
    }
  };

  const findings = [];
  const seen = new Set();
  let nSec = 1;
  let nMis = 1;
  const siguienteSecreto = () => `${pre}-SEC-${String(nSec++).padStart(3, "0")}`;
  const siguienteConfig = () => `${pre}-MIS-${String(nMis++).padStart(3, "0")}`;

  // Lo que no se enseña uno a uno, para resumirlo al final.
  const stores = [];                         // { where, titulo }
  const noise = new Map();                   // carpeta → n   (host)
  let noiseMis = 0;
  const imgNoise = new Map();                // imagen → n    (imagen)
  const misByImage = new Map();              // imagen → [{ m, sev }]

  for (const r of raw.Results || []) {
    const image = unaLinea(r.__image || "") || null;
    const abs = rutaResultadoTrivy(r);
    let ctxHost;
    if (context === "host") {
      ctxHost = clasificarRutaHost(abs, home);
    } else {
      ctxHost = null;
    }
    let ctxImg;
    if (context === "image") {
      ctxImg = clasificarRutaImagen(abs);
    } else {
      ctxImg = null;
    }
    let ruta;
    if (context === "image") {
      ruta = String(r.Target || "");
    } else {
      ruta = rutaDesdeHome(ctxHost.rel);
    }
    const where = unaLinea(ruta);

    for (const sec of r.Secrets || []) {
      const key = `${image}|${where}|${sec.RuleID}|${sec.StartLine}`;
      if (seen.has(key)) continue;
      seen.add(key);
      let titulo;
      if (TRIVY_SECRET_RULES.has(sec.RuleID)) {
        titulo = t(`normalizer.c.secret.rule.${sec.RuleID}`);
      } else {
        titulo = unaLinea(sec.Title || sec.RuleID || t("normalizer.c.secret.default"));
      }
      const esClave = sec.RuleID === "private-key";

      if (context === "host" && ctxHost.kind === "store") { stores.push({ where, titulo }); continue; }
      if (context === "host" && ctxHost.kind !== "user") {
        const b = grupoDeRuido(ctxHost.rel);
        noise.set(b, (noise.get(b) || 0) + 1);
        continue;
      }
      if (context === "image" && ctxImg.kind !== "user") {
        imgNoise.set(image || where, (imgNoise.get(image || where) || 0) + 1);
        continue;
      }

      let linea;
      if (Number.isInteger(sec.StartLine) && sec.StartLine > 0) {
        linea = t("normalizer.c.sec.line", { line: sec.StartLine });
      } else {
        linea = "";
      }
      let valor;
      if (esClave) {
        valor = null;
      } else {
        valor = coincidenciaOculta(sec);
      }
      let severity = severidadTrivy(sec.Severity);
      let fix;
      if (context === "image") {
        fix = t("normalizer.c.fix.secretImage");
      } else {
        fix = t("normalizer.c.fix.secretHost");
      }
      let nota = "";

      if (context === "host" && esClave) {
        if (ctxHost.synced) {
          severity = "high";
        } else {
          severity = "medium";
        }
        fix = t("normalizer.c.fix.keyHost");
        if (ctxHost.synced) {
          nota = t("normalizer.c.sec.note.keySynced");
        } else {
          nota = t("normalizer.c.sec.note.keyOutside");
        }
      } else if (context === "host" && ctxHost.synced) {
        nota = t("normalizer.c.sec.note.valueSynced");
      } else if (context === "image" && esClave && /^\/?etc\/ssh\/ssh_host_/.test(ctxImg.rel)) {
        fix = t("normalizer.c.fix.hostKeysImage");
        nota = t("normalizer.c.sec.note.hostKey");
      } else if (context === "image") {
        nota = t("normalizer.c.sec.note.inImage");
      }

      let title;
      if (context === "host" && esClave) {
        if (ctxHost.synced) {
          title = t("normalizer.c.sec.title.keySynced", { where });
        } else {
          title = t("normalizer.c.sec.title.keyOutside", { where });
        }
      } else if (context === "host" && ctxHost.synced) {
        title = t("normalizer.c.sec.title.secretSynced", { titulo, where });
      } else if (context === "image" && esClave && /^\/?etc\/ssh\/ssh_host_/.test(ctxImg.rel)) {
        title = t("normalizer.c.sec.title.hostKeyImage", { where });
      } else {
        title = t("normalizer.c.sec.title.exposed", { titulo, where });
      }

      let cierre;
      if (valor) {
        cierre = t("normalizer.c.sec.closing.value", { valor });
      } else {
        cierre = ".";
      }
      // En claves privadas del host, la severidad es de LoCoAudit.
      let fuenteSeveridad;
      if (context === "host" && esClave) {
        fuenteSeveridad = "locoaudit";
      } else {
        fuenteSeveridad = null;
      }
      findings.push(crearHallazgo({
        id: siguienteSecreto(),
        title,
        severity,
        evidence: t("normalizer.c.sec.evidence", { titulo, where, linea }) + cierre + nota,
        fix,
        command: null,
        category: "secret",
        source: "trivy",
        image,
        location: where,
        severitySource: fuenteSeveridad,
      }));
    }

    const fallidos = (r.Misconfigurations || []).filter((m) => String(m.Status || "FAIL").toUpperCase() === "FAIL");
    if (!fallidos.length) continue;

    if (context === "image") {
      const k = image || where;
      if (!misByImage.has(k)) misByImage.set(k, { image, where, items: [] });
      for (const m of fallidos) {
        const mk = `${k}|${m.ID}`;
        if (seen.has(mk)) continue;
        seen.add(mk);
        misByImage.get(k).items.push({ m, sev: severidadConfig(m.ID, m.Severity) || severidadTrivy(m.Severity) });
      }
      continue;
    }

    // Equipo: los ficheros de terceros no son proyectos del usuario.
    if (ctxHost.kind !== "user") { noiseMis++; continue; }
    findings.push(hallazgoConfigHost(siguienteConfig(), where, fallidos, r.Type, unaLinea));
  }

  // Imagen: un hallazgo por imagen, y los secretos en ENV/ARG (DS-0031) aparte.
  for (const [, grp] of misByImage) {
    const secretos = grp.items.filter((x) => x.m.ID === "DS-0031");
    const resto = grp.items.filter((x) => x.m.ID !== "DS-0031");
    for (const { m, sev } of secretos) {
      const sheet = fichaConfig(m);
      let evidencia;
      if (m.Message) {
        evidencia = t("normalizer.c.sec.imgEvidenceDetail", { msg: unaLinea(m.Message) });
      } else {
        evidencia = t("normalizer.c.sec.imgEvidence");
      }
      findings.push(crearHallazgo({
        id: siguienteConfig(),
        title: `${sheet.title} (${m.ID})`,
        severity: sev,
        evidence: evidencia,
        fix: sheet.fix,
        command: null,
        category: "misconfig",
        source: "trivy",
        image: grp.image,
        location: grp.where,
        primaryUrl: m.PrimaryURL || null,
      }));
    }
    if (!resto.length) continue;
    const orden = ["critical", "high", "medium", "low", "info"];
    resto.sort((a, b) => orden.indexOf(a.sev) - orden.indexOf(b.sev));
    const maxSev = resto[0].sev;
    const lista = resto.map(({ m, sev }) => `${fichaConfig(m).title} (${m.ID}, ${t(`normalizer.c.sev.${sev}`)})`);
    let titulo;
    if (resto.length === 1) {
      titulo = `${fichaConfig(resto[0].m).title} (${resto[0].m.ID})`;
    } else {
      titulo = tn("normalizer.c.sec.moreBad", resto.length - 1, { title: fichaConfig(resto[0].m).title });
    }
    let enlace;
    if (resto.length === 1) {
      enlace = resto[0].m.PrimaryURL || null;
    } else {
      enlace = null;
    }
    findings.push(crearHallazgo({
      id: siguienteConfig(),
      title: titulo,
      severity: maxSev,
      evidence: t("normalizer.c.sec.imgListEvidence", { lista: lista.join("; ") }),
      fix: resto.map(({ m }) => fichaConfig(m).fix.split("\n")[0]).join("\n"),
      command: null,
      category: "misconfig",
      source: "trivy",
      image: grp.image,
      location: grp.where,
      primaryUrl: enlace,
      severitySource: "locoaudit",
    }));
  }

  if (stores.length) {
    // Varios tokens en un mismo fichero de sesión se agrupan por fichero.
    const porFichero = new Map();
    for (const x of stores) {
      if (!porFichero.has(x.where)) porFichero.set(x.where, new Map());
      const t = porFichero.get(x.where);
      t.set(x.titulo, (t.get(x.titulo) || 0) + 1);
    }
    const ficheros = [...porFichero.entries()];
    const lista = ficheros.slice(0, 8).map(([w, t]) =>
      `${w} (${[...t.entries()].map(([k, n]) => {
        if (n > 1) {
          return `${n} × ${k}`;
        } else {
          return k;
        }
      }).join(", ")})`);
    let titulo;
    if (ficheros.length === 1) {
      titulo = t("normalizer.c.sec.store.titleOne", { where: ficheros[0][0] });
    } else {
      titulo = t("normalizer.c.sec.store.titleMany", { n: ficheros.length });
    }
    let mas;
    if (ficheros.length > 8) {
      mas = t("normalizer.c.sec.andMore", { n: ficheros.length - 8 });
    } else {
      mas = "";
    }
    findings.push(crearHallazgo({
      id: siguienteSecreto(),
      title: titulo,
      severity: "info",
      evidence: t("normalizer.c.sec.store.evidence", { lista: lista.join(", "), mas }),
      fix: t("normalizer.c.fix.store"),
      command: null,
      category: "secret",
      source: "trivy",
    }));
  }

  const nNoise = [...noise.values()].reduce((a, b) => a + b, 0);
  if (nNoise || noiseMis) {
    const partes = [];
    if (nNoise) {
      partes.push(tn("normalizer.c.noise.secrets", nNoise, { groups: listaDeGrupos(noise) }));
    }
    if (noiseMis) {
      partes.push(tn("normalizer.c.noise.cfgfiles", noiseMis));
    }
    let titulo;
    if (nNoise) {
      titulo = tn("normalizer.c.noise.titleSecrets", nNoise);
    } else {
      titulo = tn("normalizer.c.noise.titleConfigs", noiseMis);
    }
    findings.push(crearHallazgo({
      id: siguienteSecreto(),
      title: titulo,
      severity: "info",
      evidence: t("normalizer.c.noise.evidence", { partes: partes.join(t("normalizer.c.noise.join")) }),
      fix: t("normalizer.c.fix.noise"),
      command: null,
      category: "secret",
      source: "trivy",
    }));
  }

  for (const [img, n] of imgNoise) {
    findings.push(crearHallazgo({
      id: siguienteSecreto(),
      title: tn("normalizer.c.imgnoise.title", n),
      severity: "info",
      evidence: tn("normalizer.c.imgnoise.evidence", n),
      fix: t("normalizer.c.fix.noise"),
      command: null,
      category: "secret",
      source: "trivy",
      image: img,
    }));
  }

  // Carpetas donde la pasada falló (tiempo agotado, sin permisos): un hueco, no un "limpio".
  let caidas;
  if (context === "host" && raw.scan && raw.scan.children) {
    caidas = (raw.scan.children.skipped || []).filter((c) => c.kind === "error");
  } else {
    caidas = [];
  }
  if (caidas.length) {
    const nombres = caidas.slice(0, 5).map((c) => rutaDesdeHome(unaLinea(c.name))).join(", ");
    const titulo = tn("normalizer.c.partial.title", caidas.length);
    let otras;
    if (caidas.length > 5) {
      otras = t("normalizer.c.partial.others");
    } else {
      otras = "";
    }
    findings.push(crearHallazgo({
      id: `${pre}-SEC-PARTIAL`,
      title: titulo,
      severity: "info",
      evidence: t("normalizer.c.partial.evidence", { nombres, otras }),
      fix: t("normalizer.c.partial.fix"),
      command: null,
      category: "secret",
      source: "trivy",
      isCommand: false,
      skipped: true,
      kind: "error",
    }));
  }

  return findings;
}

/** Un informativo por fichero de proyecto, con sus controles fallidos dentro. */
function hallazgoConfigHost(id, where, fallidos, type, unaLinea) {
  const porSev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const severidadDe = (m) => severidadConfig(m.ID, m.Severity) || severidadTrivy(m.Severity);
  for (const m of fallidos) porSev[severidadDe(m)]++;
  const resumen = ["critical", "high", "medium", "low"]
    .filter((k) => porSev[k])
    .map((k) => tn(`normalizer.c.sevcount.${k}`, porSev[k]))
    .join(", ");
  const MAX = 8;
  const lista = fallidos.slice(0, MAX).map((m) => `${fichaConfig(m).title} (${m.ID})`);
  const resto = fallidos.length - MAX;
  const tipo = unaLinea(type || t("normalizer.c.host.typeDefault"));
  const titulo = tn("normalizer.c.host.title", fallidos.length, { where });
  let desglose;
  if (resumen) {
    desglose = ` (${resumen})`;
  } else {
    desglose = "";
  }
  let mas;
  if (resto > 0) {
    mas = t("normalizer.c.sec.andMore", { n: resto });
  } else {
    mas = "";
  }
  return crearHallazgo({
    id,
    title: titulo,
    severity: "info",
    evidence: tn("normalizer.c.host.evidence", fallidos.length, { tipo, desglose, lista: lista.join("; "), mas }),
    fix: fallidos.slice(0, MAX).map((m) => fichaConfig(m).fix.split("\n")[0]).join("\n"),
    command: null,
    category: "misconfig",
    source: "trivy",
    location: where,
  });
}

/** Findings ya formateados por los módulos nativos. */
function desdeNativo(raw, source = "native") {
  if (!Array.isArray(raw)) return [];
  return raw.map((item) =>
    crearHallazgo({
      id: item.id,
      title: item.title,
      severity: item.severity || "info",
      evidence: textoOGuion(item.evidence),
      fix: item.fix || null,
      category: item.category || "other",
      source,
    })
  );
}

/** Comando detrás de dos puntos, como lo escribe lib/process-fix.js: ": sudo …". */
const CMD_TRAS_DOSPUNTOS = /^(\(?.*?):\s+(sudo\s.+?)\)?$/;

/** Trocea un texto del catálogo en líneas de la gramática de `fix` (paso / "$ " comando). */
function lineasDeCatalogo(texto) {
  const out = [];
  for (const bruta of String(texto || "").split("\n")) {
    const linea = bruta.trim();
    if (!linea) continue;
    const m = CMD_TRAS_DOSPUNTOS.exec(linea);
    if (m) {
      out.push(`${m[1].replace(/^\(/, "").trim()}:`);
      out.push(`$ ${m[2]}`);
    } else if (/^sudo\s/.test(linea)) {
      out.push(`$ ${linea}`);
    } else {
      out.push(linea);
    }
  }
  return out;
}

/** Pasos de resolución de un puerto abierto: la única acción fiable es parar el servicio.
 *  "## " abre rama, "$ " es comando y "> " una nota. */
function solucionDePuerto(p, platform, targetIsLocal, target, pkgManager) {
  // Target remoto: la guía por puerto está pensada para este equipo, no para otro.
  if (targetIsLocal === false) {
    let where;
    if (target) {
      where = t("normalizer.c.port.whereRemote", { target });
    } else {
      where = t("normalizer.c.port.whereOther");
    }
    // Solo notas: aquí no hay nada que ejecutar en orden.
    return t("normalizer.c.port.remote", { where });
  }

  let sysSvc = servicioDeSistema(p.process, platform);
  if (!sysSvc) {
    if (p.service) {
      sysSvc = servicioDeSistema(p.service, platform);
    } else {
      sysSvc = null;
    }
  }

  // Bind en loopback: no está expuesto, así que solo notas.
  if (p.localOnly === true) {
    let what;
    if (sysSvc) {
      what = `> ${sysSvc.label}. ${sysSvc.what}\n`;
    } else {
      what = "";
    }
    return what + t("normalizer.c.port.loopback", { bind: p.bind || "localhost" });
  }

  // Servicio del propio SO: se desactiva por la vía soportada, no matando el proceso.
  if (sysSvc) {
    return [
      `${sysSvc.label}. ${sysSvc.what}`,
      t("normalizer.c.port.sysDisable"),
      ...lineasDeCatalogo(sysSvc.soft),
      `> ${sysSvc.warn}`,
    ].join("\n");
  }

  // Servicio de terceros o desconocido: parada condicional.
  let identify;
  if (platform === "win32") {
    identify = `netstat -ano | findstr :${p.port}`;
  } else {
    identify = `sudo lsof -i :${p.port}`;
  }

  // Orden de preferencia del nombre: proceso real, demonio (SSH→sshd) y catálogo.
  let demonio;
  if (p.service) {
    demonio = `${p.service}d`;
  } else {
    demonio = null;
  }
  const known = [p.process, demonio, p.service]
    .find((c) => c && tipoDeSolucion(c)) || null;
  let knownFix;
  if (known) {
    knownFix = solucionProceso(known, platform, pkgManager || null);
  } else {
    knownFix = null;
  }
  let knownKind;
  if (known) {
    knownKind = tipoDeSolucion(known);
  } else {
    knownKind = null;
  }
  let stopCmd;
  if (knownKind === "stop") {
    stopCmd = knownFix;
  } else {
    stopCmd = null;
  }
  let limitFix;
  if (knownKind === "limit") {
    limitFix = knownFix;
  } else {
    limitFix = null;
  }

  // Sin numerar: la numeración la pone el dashboard.
  let genericStop;
  if (platform === "win32") {
    genericStop = [t("normalizer.c.port.stop.win32")];
  } else if (platform === "darwin") {
    genericStop = [t("normalizer.c.port.stop.darwin")];
  } else {
    genericStop = [t("normalizer.c.port.stop.linux"),
           "$ sudo systemctl disable --now <servicio>.service && { sudo systemctl disable --now <servicio>.socket 2>/dev/null || true; }"];
  }

  // Del comando del catálogo, la primera línea es la orden (si empieza por `sudo`) y el resto, nota.
  const stopLines = [];
  if (stopCmd) {
    const trozos = String(stopCmd).split("\n").map((l) => l.trim()).filter(Boolean);
    stopLines.push(t("normalizer.c.port.stopDisable"));
    let orden;
    if (/^sudo\s/.test(trozos[0])) {
      orden = `$ ${trozos[0]}`;
    } else {
      orden = trozos[0];
    }
    stopLines.push(orden);
    trozos.slice(1).forEach((l) => stopLines.push(`> ${l}`));
  }

  let pasos;
  if (stopLines.length) {
    pasos = stopLines;
  } else {
    pasos = genericStop;
  }
  const lines = [
    t("normalizer.c.port.ifNotNeeded"),
    t("normalizer.c.port.confirmProcess"),
    `$ ${identify}`,
    ...pasos,
    t("normalizer.c.port.stopCloses"),
  ];

  // Sin parar el .socket, systemd relanza el servicio con la siguiente conexión.
  if (platform === "linux" && lines.join("\n").includes(".socket")) {
    lines.push(t("normalizer.c.port.socketNote"));
  }

  const keepAdvice = limitFix || t("normalizer.c.port.keepAdvice");
  lines.push(t("normalizer.c.port.ifNeeded"));
  lines.push(...lineasDeCatalogo(keepAdvice));

  // La guía por puerto solo si no hubo fix por proceso; ya trae sus "## " y va como ramas hermanas.
  if (!knownFix && p.fix) lines.push(String(p.fix).trim());

  return lines.join("\n");
}

/** Estado del cortafuegos para la evidencia, para que el LLM no asuma ufw. */
function evidenciaFirewall(fw, isLocal) {
  if (!isLocal) return "";
  // active null: la consulta falló, así que no se sabe si está encendido.
  if (fw && fw.active === null) {
    if (fw.name) {
      return t("normalizer.c.fw.unknownNamed", { name: fw.name });
    } else {
      return t("normalizer.c.fw.unknown");
    }
  }
  if (!fw || !fw.name) return t("normalizer.c.fw.none");
  let estado;
  if (fw.active) {
    estado = t("normalizer.c.fw.active");
  } else {
    estado = t("normalizer.c.fw.inactive");
  }
  return t("normalizer.c.fw.state", { name: fw.name, estado });
}

/** Ajustes según el bind detectado: loopback baja la severidad y lo dice en título y evidencia. */
function ajustesPorEscucha(p) {
  if (p.localOnly === true) {
    let severidad;
    if (p.severity === "info") {
      severidad = "info";
    } else {
      severidad = "low";
    }
    return {
      severity: severidad,
      titleSuffix: t("normalizer.c.listen.localSuffix"),
      evidenceExtra: t("normalizer.c.listen.localEvidence", { bind: p.bind }),
    };
  }
  if (p.localOnly === false) {
    return {
      severity: null, // mantener la del catálogo
      titleSuffix: "",
      evidenceExtra: t("normalizer.c.listen.netEvidence", { bind: p.bind }),
    };
  }
  return { severity: null, titleSuffix: "", evidenceExtra: "" };
}

/** Findings a partir de los puertos abiertos de nmap-wrapper. */
function desdeNmap(raw, opts = {}) {
  if (!Array.isArray(raw)) return [];
  let isLocal;
  if (opts.targetIsLocal !== undefined) {
    isLocal = opts.targetIsLocal;
  } else {
    isLocal = true;
  }
  return raw
    .filter((p) => p.state === "open")
    .map((p, i) => {
      const service = p.service || "unknown";
      const isUnknownService = service === "unknown" || service === "tcpwrapped";
      let displayService;
      if (isUnknownService && p.process) {
        displayService = p.process;
      } else {
        displayService = service;
      }

      // Con service desconocido y proceso detectado, el proceso es el servicio.
      let title;
      if (p.process && !isUnknownService) {
        title = t("normalizer.c.port.titleUsedBy", { port: p.port, service: displayService, process: p.process });
      } else {
        title = t("normalizer.c.port.title", { port: p.port, service: displayService });
      }

      let evidence = t("normalizer.c.port.evidence", { port: p.port, service });
      if (p.version) evidence += t("normalizer.c.port.evVersion", { version: p.version });
      if (p.pid != null && p.process) evidence += t("normalizer.c.port.evProcess", { process: p.process, pid: p.pid });
      if (p.extra) evidence += ` ${p.extra}`;

      const adj = ajustesPorEscucha(p);
      evidence += adj.evidenceExtra;

      // El cortafuegos va a la evidencia, no al fix.
      evidence += evidenciaFirewall(opts.firewall, isLocal);

      // Sin proceso, probar por nombre de servicio antes de caer a la guía genérica.
      let pForFix;
      if (!p.process && p.service && solucionProceso(p.service, process.platform)) {
        pForFix = { ...p, process: p.service };
      } else {
        pForFix = p;
      }
      const fix = solucionDePuerto(pForFix, process.platform, isLocal, opts.target, opts.pkgManager);

      // target e isLocalTarget van como campos para no proponer comandos locales a un equipo remoto.
      let objetivoLocal;
      if (opts.targetIsLocal !== undefined) {
        objetivoLocal = opts.targetIsLocal;
      } else {
        objetivoLocal = null;
      }
      return crearHallazgo({
        id:       `NET-PORT-${contador(i)}`,
        title:    title + adj.titleSuffix,
        severity: adj.severity || p.severity || "info",
        evidence,
        fix,
        category: "network",
        source:   "nmap",
        target:        opts.target || null,
        isLocalTarget: objetivoLocal,
        port: p.port,
        protocol: p.protocol || "tcp",
        service: p.service || null,
        version: p.version || null,
      });
    });
}

/** Sella el scope en los puntos de entrada; respeta uno que ya venga puesto. */
function cerrarAlcance(findings, scope) {
  for (const f of findings) if (f && !f.scope) f.scope = scope;
  return findings;
}

function normalizarHost(raw, opts = {}) {
  // opts puede ser string (source, forma antigua) u objeto { platform, pkgManager, source }.
  let source;
  if (typeof opts === "string") {
    source = opts;
  } else {
    source = opts.source || "native";
  }
  let platform;
  if (typeof opts === "object") {
    platform = opts.platform || process.platform;
  } else {
    platform = process.platform;
  }
  // Gestor real del equipo; ningún generador de fix lo asume.
  let pkgManager;
  if (typeof opts === "object") {
    pkgManager = opts.pkgManager || null;
  } else {
    pkgManager = null;
  }

  // Forma habitual: el objeto compuesto de audit-host.js.
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const findings = [];
    if (raw.cpuMemory) findings.push(...desdeCpuMemoria(raw.cpuMemory, platform));
    if (raw.disk) findings.push(...desdeDisco(raw.disk));
    if (raw.swInventory) findings.push(...desdeInventario(raw.swInventory, platform, pkgManager));
    if (raw.pendingUpdates) findings.push(...desdeActualizaciones(raw.pendingUpdates, platform, pkgManager));
    if (raw.lynis) findings.push(...desdeLynis(raw.lynis, platform, pkgManager));
    // collapseDeclared solo en host: en imagen se conserva el detalle por CVE.
    if (raw.trivy) findings.push(...desdeTrivy(raw.trivy, "HOST-CVE", "vulnerability", "trivy", { platform, pkgManager, collapseDeclared: true }));
    // Paquetes del sistema (lib/trivy-rootfs.js), con su propia fuente y contrato.
    if (raw.trivyRootfs) findings.push(...desdeTrivyRootfs(raw.trivyRootfs, platform, pkgManager));
    // Secretos y configuraciones del home: otra pasada de Trivy.
    if (raw.trivySecrets) {
      let secretos;
      if (raw.trivySecrets.skipped) {
        secretos = [hallazgoFuenteOmitida("trivy-secrets", raw.trivySecrets, platform, "HOST-SEC", "host", "secret")];
      } else {
        secretos = desdeSecretosYConfig(raw.trivySecrets, { context: "host" });
      }
      findings.push(...secretos);
    }
    if (raw.securityEvents) findings.push(...desdeEventos(raw.securityEvents, platform));
    return cerrarAlcance(findings, "host");
  }

  // Source explícito, para tests.
  if (source === "lynis") return cerrarAlcance(desdeLynis(raw, platform, pkgManager), "host");
  if (source === "trivy") {
    return cerrarAlcance(desdeTrivy(raw, "HOST-CVE", "vulnerability", "trivy", { platform, pkgManager, collapseDeclared: true }), "host");
  }
  let nativos;
  if (Array.isArray(raw)) {
    nativos = raw;
  } else {
    nativos = [];
  }
  return cerrarAlcance(desdeNativo(nativos, "native"), "host");
}

/** Findings de los puertos de nmap-wrapper + service-detect; array vacío ⇒ un finding info. */
function desdeEscaneoPuertos(ports, opts = {}) {
  if (!Array.isArray(ports) || ports.length === 0) {
    return [
      crearHallazgo({
        id:       "NET-PORT-INF",
        title:    t("normalizer.c.ports.none.title"),
        severity: "info",
        evidence: t("normalizer.c.ports.none.evidence"),
        fix:      null,
        category: "network",
        source:   "native",
      }),
    ];
  }

  let isLocal;
  if (opts.targetIsLocal !== undefined) {
    isLocal = opts.targetIsLocal;
  } else {
    isLocal = true;
  }
  return ports.map((p, i) => {
    const idx = String(i + 1).padStart(3, "0");
    const service = p.service || "unknown";
    const isUnknownService = service === "unknown" || service === "tcpwrapped";
    let displayService;
    if (isUnknownService && p.process) {
      displayService = p.process;
    } else {
      displayService = service;
    }

    // Con service desconocido y proceso detectado, el proceso es el servicio.
    let title;
    if (p.process && !isUnknownService) {
      title = t("normalizer.c.port.titleUsedBy", { port: p.port, service: displayService, process: p.process });
    } else {
      title = t("normalizer.c.port.title", { port: p.port, service: displayService });
    }

    let evidence = t("normalizer.c.port.evidence", { port: p.port, service: displayService });
    if (p.pid != null && p.process) {
      evidence += t("normalizer.c.port.evProcess", { process: p.process, pid: p.pid });
    }
    if (p.extra) {
      evidence += ` ${p.extra}`;
    }

    const adj = ajustesPorEscucha(p);
    evidence += adj.evidenceExtra;

    // El cortafuegos va a la evidencia, no al fix estático.
    evidence += evidenciaFirewall(opts.firewall, isLocal);

    const fix = solucionDePuerto(p, process.platform, isLocal, opts.target, opts.pkgManager);

    return crearHallazgo({
      id:       `NET-PORT-${idx}`,
      title:    title + adj.titleSuffix,
      severity: adj.severity || p.severity || "low",
      evidence,
      fix,
      category: "network",
      source:   "native",
    });
  });
}

/** Procedencia de los CVE de Vulners: la versión la anuncia el servicio, hay backporting y la nota
 *  puede no coincidir con el NVD. */
const procedenciaVulners = () => t("normalizer.c.vuln.provenance");

/** NET-VULN-*: un finding por puerto y CPE, con la severidad del peor CVE y todos en `vulnerabilities`. */
function desdeNseVulns(ports, opts = {}) {
  const findings = [];
  let i = 0;

  for (const p of ports) {
    const resumen = p && p.nseSummary;
    if (!resumen || !resumen.vulns || !resumen.vulns.length) continue;

    for (const grupo of resumen.vulns) {
      const nombre = [p.service, p.version].filter(Boolean).join(" ") || t("normalizer.c.vuln.portName", { port: p.port });
      // "OpenSSH 10.3" → "OpenSSH"; sin banner de versión, el nombre del servicio.
      const producto =
        (p.version && String(p.version).replace(/\s+v?\d[\w.\-+]*$/, "").trim()) ||
        p.service || t("normalizer.c.vuln.theService");
      let exploitTxt;
      if (grupo.exploits) {
        exploitTxt = t("normalizer.c.vuln.exploits", { n: grupo.exploits });
      } else {
        exploitTxt = "";
      }
      const vulnerabilities = grupo.cves.map((cve) => {
        const advisory = mejorUrlAvisoRed(cve.id, cve.sourceUrl);
        return {
          id: cve.id,
          kind: "cve",
          cvss: cve.cvss,
          severity: cve.severity,
          isExploit: cve.isExploit,
          url: advisory.url,
          label: advisory.label,
        };
      });

      let peor;
      if (grupo.maxCvss != null) {
        peor = t("normalizer.c.vuln.worst", { score: grupo.maxCvss.toFixed(1) });
      } else {
        peor = "";
      }
      let objetivoLocal;
      if (opts.targetIsLocal !== undefined) {
        objetivoLocal = opts.targetIsLocal;
      } else {
        objetivoLocal = null;
      }
      findings.push(crearHallazgo({
        id:       `NET-VULN-${contador(i++)}`,
        title:    tn("normalizer.c.vuln.title", grupo.cves.length, { nombre, port: p.port }),
        severity: grupo.severity,
        // Los CVE uno a uno los pinta la tabla desde `vulnerabilities`; aquí solo la frase.
        evidence: t("normalizer.c.vuln.evidence", {
          port: p.port, cpe: grupo.cpe || nombre, n: grupo.cves.length, peor, exploitTxt,
          provenance: procedenciaVulners(),
        }),
        // Sin comando: el gestor depende del equipo auditado, que puede no ser este.
        fix: t("normalizer.c.vuln.fix", { producto, target: opts.target || t("normalizer.c.vuln.audited") }),
        category: "network",
        source:   "nmap",
        target:        opts.target || null,
        isLocalTarget: objetivoLocal,
        port: p.port,
        protocol: p.protocol || "tcp",
        service: p.service || null,
        version: p.version || null,
        cpe: grupo.cpe || null,
        vulnerabilities,
        provenance: procedenciaVulners(),
      }));
    }
  }
  return findings;
}

/** NET-TLS-*: la nota de ssl-enum-ciphers según la tabla A-F; una nota fuera de la tabla es una omisión. */
function desdeNseTls(ports, opts = {}) {
  const findings = [];
  let i = 0;

  for (const p of ports) {
    const tls = p && p.nseSummary && p.nseSummary.tls;
    if (!tls || !tls.severity) continue;

    const peores = tls.weak.slice(0, 8).map((w) => `${w.name} (${w.grade})`).join(", ");
    let evidence = t("normalizer.c.tls.evidence", {
      port: p.port, grade: tls.grade, protocols: tls.protocols.join(", ") || t("normalizer.c.tls.noProtocols"),
    });
    if (tls.weak.length) {
      let detalle;
      if (peores) {
        let puntos;
        if (tls.weak.length > 8) {
          puntos = ", …";
        } else {
          puntos = "";
        }
        detalle = ` — ${peores}${puntos}`;
      } else {
        detalle = "";
      }
      evidence += t("normalizer.c.tls.weak", { n: tls.weak.length, detalle });
    }
    if (tls.cert) {
      const partes = [];
      if (tls.cert.issuer)   partes.push(t("normalizer.c.tls.certIssuer", { v: tls.cert.issuer }));
      if (tls.cert.sigAlgo)  partes.push(t("normalizer.c.tls.certSig", { v: tls.cert.sigAlgo }));
      if (tls.cert.notAfter) partes.push(t("normalizer.c.tls.certUntil", { v: tls.cert.notAfter }));
      if (partes.length) evidence += t("normalizer.c.tls.cert", { partes: partes.join(", ") });
    }
    // La frase literal del catálogo: sin ella, "ofrece" se lee como "usa".
    evidence += t("normalizer.c.nuance", { text: p.nseSummary.offeredText });

    let objetivoLocal;
    if (opts.targetIsLocal !== undefined) {
      objetivoLocal = opts.targetIsLocal;
    } else {
      objetivoLocal = null;
    }
    findings.push(crearHallazgo({
      id:       `NET-TLS-${contador(i++)}`,
      title:    t("normalizer.c.tls.title", { grade: tls.grade, port: p.port }),
      severity: tls.severity,
      evidence,
      fix: t("normalizer.c.tls.fix"),
      category: "network",
      source:   "nmap",
      target:        opts.target || null,
      isLocalTarget: objetivoLocal,
      port: p.port,
      protocol: p.protocol || "tcp",
      service: p.service || null,
      version: p.version || null,
    }));
  }
  return findings;
}

/** NET-SVC-*: algoritmos que ofrece un SSH, con techo 'medium'. Sin nada débil sale como informativo. */
function desdeNseServicio(ports, opts = {}) {
  const findings = [];
  let i = 0;

  for (const p of ports) {
    const ssh = p && p.nseSummary && p.nseSummary.ssh;
    if (!ssh) continue;

    const inventario = ssh.groups.map((g) => `${g.label}: ${g.count}`).join(", ");
    let evidence = t("normalizer.c.ssh.evidence", { port: p.port, total: ssh.total, inventario });

    if (ssh.weak.length) {
      const porNivel = { medium: [], low: [] };
      for (const w of ssh.weak) (porNivel[w.severity] || []).push(`${w.name} [${w.group}]`);
      if (porNivel.medium.length) evidence += t("normalizer.c.ssh.broken", { list: porNivel.medium.join(", ") });
      if (porNivel.low.length)    evidence += t("normalizer.c.ssh.weakList", { list: porNivel.low.join(", ") });
    } else {
      evidence += t("normalizer.c.ssh.noWeak");
    }
    evidence += t("normalizer.c.nuance", { text: p.nseSummary.offeredText });

    let titulo;
    if (ssh.weak.length) {
      titulo = tn("normalizer.c.ssh.title", ssh.weak.length, { port: p.port });
    } else {
      titulo = t("normalizer.c.ssh.titleNone", { port: p.port });
    }
    let arreglo;
    if (ssh.weak.length) {
      arreglo = t("normalizer.c.ssh.fix");
    } else {
      arreglo = null;
    }
    let objetivoLocal;
    if (opts.targetIsLocal !== undefined) {
      objetivoLocal = opts.targetIsLocal;
    } else {
      objetivoLocal = null;
    }
    findings.push(crearHallazgo({
      id:       `NET-SVC-${contador(i++)}`,
      title: titulo,
      severity: ssh.severity,
      evidence,
      fix: arreglo,
      category: "network",
      source:   "nmap",
      target:        opts.target || null,
      isLocalTarget: objetivoLocal,
      port: p.port,
      protocol: p.protocol || "tcp",
      service: p.service || null,
      version: p.version || null,
    }));
  }
  return findings;
}

/** Lo que no se llegó a comprobar, agrupado por motivo. no-version y not-applicable son alcance;
 *  source-unavailable, script-missing y nse-unavailable son huecos (ámbar). */
function desdeNseOmisiones(ports, opts = {}) {
  const meta = opts.nse || {};
  const findings = [];
  let i = 0;

  const agregar = ({ kind, title, evidence, fix = null, notApplicable = false }) => {
    let objetivoLocal;
    if (opts.targetIsLocal !== undefined) {
      objetivoLocal = opts.targetIsLocal;
    } else {
      objetivoLocal = null;
    }
    findings.push(crearHallazgo({
      id:    `NET-NSE-SKIP-${contador(i++)}`,
      title,
      // 'info': no comprobar no es un riesgo; lo hacen visible `skipped` y `kind`.
      severity: "info",
      evidence,
      fix,
      category: "network",
      source:   "nmap",
      skipped:  true,
      kind,
      notApplicable,
      target:        opts.target || null,
      isLocalTarget: objetivoLocal,
      port: null,
    }));
  };

  if (!meta.enabled) {
    agregar({
      kind: "nse-disabled",
      title: t("normalizer.c.nse.disabled.title"),
      evidence: t("normalizer.c.nse.disabled.evidence"),
      fix: t("normalizer.c.nse.disabled.fix"),
    });
    return findings;
  }

  if (meta.availability && meta.availability.checked === false) {
    agregar({
      kind: "nse-unavailable",
      title: t("normalizer.c.nse.unavailable.title"),
      evidence: t("normalizer.c.nse.unavailable.evidence", {
        reason: meta.availability.reason || t("normalizer.c.nse.noDetail"),
      }),
    });
  }

  for (const nombre of (meta.availability && meta.availability.missing) || []) {
    agregar({
      kind: "script-missing",
      title: t("normalizer.c.nse.missing.title", { nombre }),
      evidence: t("normalizer.c.nse.missing.evidence", { nombre }),
      // En Debian y Ubuntu los scripts NSE vienen en `nmap-common`; los cinco están desde Nmap 7.80.
      fix: t("normalizer.c.nse.missing.fix"),
    });
  }

  // ssl-enum-ciphers corrió sin concluir (nota fuera de la tabla, p. ej. 'unknown'): es un hueco.
  const tlsMudo = ports.filter((p) => {
    const t = p.nseSummary && p.nseSummary.tls;
    return t && !t.severity;
  });
  if (tlsMudo.length) {
    agregar({
      kind: "tls-inconclusive",
      title: tn("normalizer.c.nse.tls.title", tlsMudo.length),
      evidence: t("normalizer.c.nse.tls.evidence", {
        lista: tlsMudo.map((p) => {
          let nota;
          if (p.nseSummary.tls.grade) {
            nota = `: ${p.nseSummary.tls.grade}`;
          } else {
            nota = "";
          }
          return `${p.port}/tcp${nota}`;
        }).join(", "),
      }),
      fix: t("normalizer.c.nse.tls.fix"),
    });
  }

  // Por estado de puerto; primero el hueco.
  const sinFuente  = ports.filter((p) => p.nseSummary && p.nseSummary.vulnState === "source-unavailable");
  const sinVersion = ports.filter((p) => p.nseSummary && p.nseSummary.vulnState === "no-version");

  if (sinFuente.length) {
    const lista = sinFuente.map((p) => `${p.port}/tcp (${p.version || p.service || t("normalizer.c.nse.unidentified")})`).join(", ");
    agregar({
      kind: "source-unavailable",
      title: tn("normalizer.c.nse.noSource.title", sinFuente.length),
      evidence: t("normalizer.c.nse.noSource.evidence", {
        lista, detail: (meta.canary && meta.canary.detail) || "",
      }).trim(),
      fix: t("normalizer.c.nse.noSource.fix"),
    });
  }

  if (sinVersion.length) {
    const lista = sinVersion.map((p) => `${p.port}/tcp (${p.service || t("normalizer.c.nse.unknown")})`).join(", ");
    agregar({
      kind: "no-version",
      // Límite real del método, no fallo: sin versión no hay nada que consultar.
      notApplicable: true,
      title: tn("normalizer.c.nse.noVersion.title", sinVersion.length),
      evidence: t("normalizer.c.nse.noVersion.evidence", { lista }),
    });
  }

  return findings;
}

/** Todo lo que aporta NSE, en orden de lectura. Solo puertos abiertos, igual que desdeNmap. */
function desdeNse(ports, opts = {}) {
  let puertos;
  if (Array.isArray(ports)) {
    puertos = ports;
  } else {
    puertos = [];
  }
  const lista = puertos.filter((p) => p && p.state === "open");
  return [
    ...desdeNseVulns(lista, opts),
    ...desdeNseTls(lista, opts),
    ...desdeNseServicio(lista, opts),
    ...desdeNseOmisiones(lista, opts),
  ];
}

/** Normaliza el raw de audit-network. `firewall` va a la evidencia; `target` y `targetIsLocal` al finding. */
function normalizarRed(raw, source = "native", opts = {}) {
  if (source === "nmap") {
    // Primero los puertos y después NSE, que solo llega si el nodo lo activó.
    const findings = desdeNmap(raw, opts);
    if (opts.nse) findings.push(...desdeNse(raw, opts));
    return cerrarAlcance(findings, "network");
  }
  let puertos;
  if (Array.isArray(raw)) {
    puertos = raw;
  } else {
    puertos = [];
  }
  return cerrarAlcance(desdeEscaneoPuertos(puertos, opts), "network");
}

/** Normaliza el raw de audit-image. */
function normalizarImagen(raw, source = "docker") {
  if (source === "trivy") {
    return cerrarAlcance([
      ...desdeTrivy(raw, "IMG-CVE", "vulnerability", "trivy"),
      ...desdeSecretosYConfig(raw, { context: "image" }),
    ], "image");
  }
  let nativos;
  if (Array.isArray(raw)) {
    nativos = raw;
  } else {
    nativos = [];
  }
  return cerrarAlcance(desdeNativo(nativos, source), "image");
}

module.exports = {
  normalizarHost,
  resumenOmitidas,
  coberturaLynis,
  SKIP_KINDS_NO_APLICA,
  esNoAplica,
  normalizarRed,
  normalizarImagen,
  // Subfunciones expuestas para tests
  desdeCpuMemoria,
  desdeDisco,
  desdeInventario,
  desdeActualizaciones,
  desdeLynis,
  desdeEventos,
  desdeEventosWindows,
  desdeTrivy,
  desdeSecretosYConfig,
  desdeNmap,
  desdeNse,
  desdeNseVulns,
  mejorUrlAviso,
  etiquetaDeUrl,
  mejorUrlAvisoRed,
  desdeNseTls,
  desdeNseServicio,
  desdeNseOmisiones,
  desdeNativo,
  solucionDePuerto,
  // Expuestos para test-command-coverage.js, que recorre estas tablas reales.
  comandoSolucionTrivy,
  esRutaDeSistema,
  SYSTEM_PREFIXES,
  TRIVY_LANG_CMD,
  TRIVY_LANG_MANUAL,
  TRIVY_OS_TYPES,
};
