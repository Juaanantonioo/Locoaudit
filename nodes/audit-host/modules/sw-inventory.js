"use strict";

/** Inventario de software instalado. Una fuente que no llega a mirar sale como { skipped, kind, reason }, no como lista vacía. */

const { ejecutar, existeComando, ejecutarPowerShell } = require("../../../lib/executor");
const { t } = require("../../../lib/i18n");

const BREW_TIMEOUT_MS     = 15000;
const PROFILER_TIMEOUT_MS = 30000;
const DPKG_TIMEOUT_MS     = 15000;
const RPM_TIMEOUT_MS      = 15000;
const REGISTRY_TIMEOUT_MS = 30000;

/** Un timeout se arregla reintentando y un error no: por eso son kinds distintos. */
function esTimeout(err) {
  return Boolean(err && (err.killed || err.signal === "SIGTERM"));
}

/** Skip a partir de un fallo de exec; el comando va como detalle reproducible. */
function omisionPorError(err, cmd, what, timeoutMs) {
  if (esTimeout(err)) {
    return {
      skipped: true,
      kind: "timeout",
      reason: t("host.sw.timeout", { what, cmd, seconds: timeoutMs / 1000 }),
    };
  }
  return {
    skipped: true,
    kind: "error",
    reason: t("host.sw.cmdFailed", { what, cmd, error: (err && err.message) || t("host.sw.unknownError") }),
  };
}

// Brew ausente ('not-installed') no es un fallo; brew instalado que no responde, sí.
async function desdeBrew() {
  if (!(await existeComando("brew"))) {
    return {
      skipped: true,
      kind: "not-installed",
      reason: t("host.sw.brewMissing"),
    };
  }
  const cmd = "brew list --versions";
  try {
    const stdout = await ejecutar(cmd, BREW_TIMEOUT_MS);
    return stdout
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const parts = line.trim().split(/\s+/);
        return {
          name: parts[0] || line.trim(),
          version: parts[1] || "unknown",
          source: "brew",
        };
      });
  } catch (err) {
    return omisionPorError(err, cmd, t("host.sw.what.brew"), BREW_TIMEOUT_MS);
  }
}

async function desdeSystemProfiler() {
  const cmd = "system_profiler SPApplicationsDataType -json";
  let stdout;
  try {
    stdout = await ejecutar(cmd, PROFILER_TIMEOUT_MS);
  } catch (err) {
    return omisionPorError(err, cmd, t("host.sw.what.profiler"), PROFILER_TIMEOUT_MS);
  }

  // Parseo aparte del exec: no ejecutarse y responder algo ilegible son fallos distintos.
  let data;
  try {
    data = JSON.parse(stdout);
  } catch (parseErr) {
    return {
      skipped: true,
      kind: "error",
      reason: t("host.sw.profilerBadJson", { cmd, error: parseErr.message }),
    };
  }

  const apps = data?.SPApplicationsDataType || [];
  return apps
    .filter((a) => a._name)
    .map((a) => ({
      name: a._name,
      version: a.version || "unknown",
      source: "system_profiler",
    }));
}

// La existencia de dpkg-query la comprueba inventarioSoftware().
async function desdeDpkg() {
  const cmd = "dpkg-query -W -f='${Package} ${Version}\\n'";
  try {
    const stdout = await ejecutar(cmd, DPKG_TIMEOUT_MS);
    return stdout
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const [name, ...rest] = line.trim().split(/\s+/);
        return { name, version: rest.join(" ") || "unknown", source: "dpkg" };
      });
  } catch (err) {
    return omisionPorError(err, "dpkg-query -W", t("host.sw.what.dpkg"), DPKG_TIMEOUT_MS);
  }
}

// La existencia de rpm la comprueba inventarioSoftware().
async function desdeRpm() {
  const cmd = "rpm -qa --queryformat '%{NAME} %{VERSION}\\n'";
  try {
    const stdout = await ejecutar(cmd, RPM_TIMEOUT_MS);
    return stdout
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const [name, ...rest] = line.trim().split(/\s+/);
        return { name, version: rest.join(" ") || "unknown", source: "rpm" };
      });
  } catch (err) {
    return omisionPorError(err, "rpm -qa", t("host.sw.what.rpm"), RPM_TIMEOUT_MS);
  }
}

/** Claves Uninstall del registro, la fuente que documenta Microsoft. Una rama que no existe (WOW6432Node en 32 bits)
 *  no es error. Se une con saltos de línea y @(...) con -InputObject hace que siempre salga un array JSON. */
const WINDOWS_SW_PS_SCRIPT = [
  "$ErrorActionPreference='Stop'",
  "$rutas = @(",
  "  'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',",
  "  'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',",
  "  'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'",
  ")",
  "$p = @(Get-ItemProperty -Path $rutas -ErrorAction SilentlyContinue | " +
    "Where-Object { $_.DisplayName -and ([string]$_.DisplayName).Trim() } | " +
    "ForEach-Object { [pscustomobject]@{ name=([string]$_.DisplayName).Trim(); version=[string]$_.DisplayVersion } })",
  "ConvertTo-Json -Compress -InputObject @($p)",
].join("\n");

/** JSON del script anterior → paquetes sin duplicados (el mismo programa puede estar en HKLM y HKCU). Lanza si no es JSON. */
function leerProgramasWindows(stdout) {
  const data = JSON.parse(String(stdout).replace(/^\uFEFF/, "").trim());
  // ConvertTo-Json con un solo objeto puede devolver el objeto suelto.
  let lista;
  if (Array.isArray(data)) {
    lista = data;
  } else if (data && typeof data === "object") {
    lista = [data];
  } else {
    lista = [];
  }
  const programas = lista
    .map((p) => {
      const name = String((p && p.name) || "").trim();
      const version = String((p && p.version) || "").trim();
      if (!name) return null;
      return { name, version: version || "unknown", source: "registry" };
    })
    .filter(Boolean);
  return quitarDuplicadosYOrdenar(programas);
}

async function desdeRegistroWindows() {
  let shell = null;
  if (await existeComando("powershell")) shell = "powershell";
  else if (await existeComando("pwsh")) shell = "pwsh";

  if (!shell) {
    return {
      skipped: true,
      kind: "not-installed",
      reason: t("host.sw.noPowershell"),
    };
  }

  // Etiqueta fija para los mensajes, como en pending-updates.
  const cmdLabel = t("host.sw.registryLabel", { shell });
  let stdout;
  try {
    stdout = await ejecutarPowerShell(shell, WINDOWS_SW_PS_SCRIPT, REGISTRY_TIMEOUT_MS,
      { prefix: "lcaudit-swinv-" });
  } catch (err) {
    return omisionPorError(err, cmdLabel, t("host.sw.what.software"), REGISTRY_TIMEOUT_MS);
  }

  let programas;
  try {
    programas = leerProgramasWindows(stdout);
  } catch (parseErr) {
    return {
      skipped: true,
      kind: "error",
      reason: t("host.sw.registryBadJson", { error: parseErr.message }),
    };
  }

  // Vacío no es "ningún programa": un Windows sin nada en Uninstall no es creíble.
  if (programas.length === 0) {
    return {
      skipped: true,
      kind: "error",
      reason: t("host.sw.registryEmpty"),
    };
  }
  return programas;
}

/** ¿Este resultado es un skip y no un inventario? */
function esOmision(result) {
  return Boolean(result && result.skipped);
}

/** Una entrada por nombre, en orden alfabético. */
function quitarDuplicadosYOrdenar(pkgs) {
  const map = new Map();
  for (const pkg of pkgs) map.set(pkg.name.toLowerCase(), pkg);
  return Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name));
}

/** ¿La fuente no está instalada? Entonces no queda software suyo sin listar. */
function fuenteAusente(result) {
  return esOmision(result) && result.kind === "not-installed";
}

/** macOS junta brew y system_profiler; si una cae, el inventario sale con `partial`. */
function unirMac(brew, apps) {
  const brewFailed = esOmision(brew) && !fuenteAusente(brew);
  // system_profiler es nativo: nunca sale como ausente.
  const appsFailed = esOmision(apps);

  if (brewFailed && appsFailed) {
    let tipo;
    if (brew.kind === apps.kind) {
      tipo = brew.kind;
    } else {
      tipo = "error";
    }
    return {
      skipped: true,
      // Si los motivos no coinciden, el kind es 'error'.
      kind: tipo,
      reason: `${brew.reason} ${apps.reason}`,
    };
  }

  // Brew ausente y system_profiler caído: no queda ninguna fuente.
  if (appsFailed && esOmision(brew)) {
    return { skipped: true, kind: apps.kind, reason: apps.reason };
  }

  if (brewFailed || appsFailed) {
    let failed;
    if (brewFailed) {
      failed = brew;
    } else {
      failed = apps;
    }
    let lista;
    let fuente;
    if (brewFailed) {
      lista = apps;
      fuente = "brew";
    } else {
      lista = brew;
      fuente = "system_profiler";
    }
    return {
      packages: quitarDuplicadosYOrdenar(lista),
      partial: true,
      partialSource: fuente,
      partialReason: failed.reason,
    };
  }

  // Brew ausente y system_profiler bien: inventario completo.
  if (esOmision(brew)) return quitarDuplicadosYOrdenar(apps);

  // brew va detrás en el spread para que su versión pise a la de system_profiler.
  return quitarDuplicadosYOrdenar([...apps, ...brew]);
}

async function inventarioSoftware() {
  const platform = process.platform;

  if (platform === "darwin") {
    const [brew, apps] = await Promise.all([desdeBrew(), desdeSystemProfiler()]);
    return unirMac(brew, apps);
  }

  if (platform === "win32") {
    return desdeRegistroWindows();
  }

  // En Linux la existencia del gestor se comprueba solo aquí, para que un sistema sin gestor salga 'unsupported'.
  const hasDpkg = await existeComando("dpkg-query");
  if (hasDpkg) return desdeDpkg();

  const hasRpm = await existeComando("rpm");
  if (hasRpm) return desdeRpm();

  return {
    skipped: true,
    kind: "unsupported",
    reason: t("host.sw.unsupported"),
  };
}

module.exports = {
  inventarioSoftware,
  // Sueltos para los tests.
  leerProgramasWindows,
  WINDOWS_SW_PS_SCRIPT,
};
