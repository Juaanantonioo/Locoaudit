"use strict";

// Decide si el objetivo existe con un `nmap -sn` previo, porque el escaneo con -Pn siempre dice "host up".
// Solo cuenta <hosts>: up>=1 accesible, up=0 terminado no accesible, y cualquier otra cosa null (ambiguo).

const { ejecutar, existeComando } = require("../../../lib/executor");
const { interfazParaObjetivo, errorFatalNmap } = require("./nmap-wrapper");
const { t } = require("../../../lib/i18n");

// Techo del executor; el --host-timeout de nmap corta antes, a los 8 s.
const DISCOVERY_TIMEOUT_MS = 15000;

// Cuatro puertos en -PS porque sin privilegios nmap solo probaría 80 y 443. El -e es el mismo del escaneo.
function comandoDescubrimiento(target) {
  const iface     = interfazParaObjetivo(target);
  let ifaceFlag;
  if (iface) {
    ifaceFlag = `-e ${iface}`;
  } else {
    ifaceFlag = "";
  }
  return `nmap -sn -n -PE -PS22,80,443,8080 --max-retries 1 --host-timeout 8s ${ifaceFlag} -oX - ${target}`
    .replace(/\s+/g, " ")
    .trim();
}

// Pura, para poder probarla con fixtures.
function leerXmlDescubrimiento(xml) {
  const text = xml || "";

  // Un nmap abortado también emite <hosts up="0">: se mira antes para no dar un falso "no alcanzable".
  const fatalError = errorFatalNmap(text);
  if (fatalError) {
    return { reachable: null, reason: null, error: fatalError };
  }

  // Sin <hosts> y <finished> el resultado es ambiguo.
  const hostsMatch = text.match(/<hosts\s+up="(\d+)"\s+down="(\d+)"/);
  const finished   = text.includes("<finished");
  if (!hostsMatch || !finished) {
    return { reachable: null, reason: null, error: null };
  }

  // El motivo solo afina el mensaje.
  const statusMatch = text.match(/<status\s+state="([^"]*)"\s+reason="([^"]*)"/);
  let reason;
  if (statusMatch) {
    reason = statusMatch[2];
  } else {
    reason = null;
  }

  // Con el host caído no hay <status>: el motivo, si lo hay, viene en <extrareasons>.
  if (!reason) {
    const extraMatch = text.match(/<extrareasons\s+reason="([^"]*)"/);
    if (extraMatch) {
      reason = extraMatch[1];
    } else {
      reason = null;
    }
  }

  const up = parseInt(hostsMatch[1], 10);
  return { reachable: up > 0, reason: reason || null, error: null };
}

// Texto para la evidencia del hallazgo.
function describir(target, reachable, reason, durationMs, error) {
  const secs = (durationMs / 1000).toFixed(1);
  if (reachable === true) {
    let cierre;
    if (reason) {
      cierre = ` (${reason}).`;
    } else {
      cierre = ".";
    }
    return t("network.disc.responded", { target, secs }) +
           cierre;
  }
  if (reachable === false) {
    // Sin ruta el problema es de este equipo, no de que el otro no conteste.
    if (reason === "host-unreach" || reason === "net-unreach") {
      return t("network.disc.noRoute", { target, reason, secs });
    }
    return t("network.disc.noReply", { target, secs });
  }
  if (error) {
    // Fallo de la herramienta y no del objetivo: el equipo puede estar perfectamente encendido.
    return t("network.disc.toolError", { target, secs, error });
  }
  return t("network.disc.undetermined", { target, secs });
}

// Con objetivo local no ejecuta nada: siempre es accesible.
async function comprobarAlcance(options = {}) {
  const target  = options.target || "127.0.0.1";
  const timeout = options.timeout || DISCOVERY_TIMEOUT_MS;
  const started = Date.now();

  if (options.isLocal) {
    return {
      reachable:  true,
      method:     "local",
      reason:     "localhost",
      detail:     t("network.disc.local"),
      durationMs: 0,
      cmd:        null,
    };
  }

  // Sin nmap queda ambiguo; el nodo falla después, al intentar escanear.
  if (!(await existeComando("nmap"))) {
    return {
      reachable:  null,
      method:     "error",
      reason:     null,
      detail:     t("network.disc.noNmap"),
      durationMs: Date.now() - started,
      cmd:        null,
    };
  }

  const cmd = comandoDescubrimiento(target);
  let stdout;
  try {
    stdout = await ejecutar(cmd, timeout);
  } catch (err) {
    // Puede salir con error y aun así dejar XML válido (p. ej. macOS sin sudo).
    stdout = err.stdout || "";
    if (!stdout.includes("<runstats")) {
      const durationMs = Date.now() - started;
      // Si se cortó por tiempo no se muestra stderr: en macOS sin root siempre trae un aviso que confunde.
      const timedOut = err.killed || err.signal === "SIGTERM";
      let motivo;
      let detalle;
      if (timedOut) {
        motivo = "timeout";
        detalle = t("network.disc.timeout", { target, secs: Math.round(timeout / 1000) });
      } else {
        motivo = null;
        detalle = t("network.disc.failed", { target, detail: (err.stderr || err.message || t("network.disc.noDetail")).trim() });
      }
      return {
        reachable:  null,
        method:     "error",
        reason:     motivo,
        detail:     detalle,
        durationMs,
        cmd,
      };
    }
  }

  const { reachable, reason, error } = leerXmlDescubrimiento(stdout);

  // Segunda opinión con el ping del sistema solo para el "no accesible" firme.
  if (reachable === false && !options.skipPing) {
    const ping = await pingSistema(target, options.platform);
    if (ping.replied) {
      const durationMs = Date.now() - started;
      const secs = (durationMs / 1000).toFixed(1);
      return {
        reachable:   true,
        method:      "nmap-sn",
        reason:      "echo-reply",
        error:       null,
        detail:      t("network.disc.pingConfirmed", { target, secs }),
        durationMs,
        cmd,
        confirmedBy: "ping",
        pingCmd:     ping.cmd,
      };
    }
    const durationMs = Date.now() - started;
    let sufijo;
    if (ping.ran) {
      sufijo = t("network.disc.pingNoReply");
    } else {
      sufijo = "";
    }
    return {
      reachable,
      method: "nmap-sn",
      reason,
      error: error || null,
      // Solo se menciona el ping si llegó a ejecutarse.
      detail: describir(target, reachable, reason, durationMs, error) +
              sufijo,
      durationMs,
      cmd,
      pingCmd: ping.cmd || null,
    };
  }

  const durationMs = Date.now() - started;

  return {
    reachable,
    method: "nmap-sn",
    reason,
    error: error || null,
    detail: describir(target, reachable, reason, durationMs, error),
    durationMs,
    cmd,
  };
}

// Margen sobre los ~2 s que tardan dos paquetes.
const PING_TIMEOUT_MS = 5000;

// Sin root nmap no usa ICMP, pero `ping` sí. Se busca "ttl=" porque el código de salida no es fiable en Windows.
// Devuelve { ran, replied, cmd }; el objetivo ya llega validado por validarObjetivo().
async function pingSistema(target, platform = process.platform) {
  const pingPath = await existeComando("ping");
  if (!pingPath) return { ran: false, replied: false, cmd: null };

  let cmd;
  if (platform === "win32") {
    cmd = `"${pingPath}" -n 2 -w 1000 ${target}`;
  } else if (platform === "darwin") {
    cmd = `"${pingPath}" -n -c 2 -W 1000 ${target}`;   // -W en milisegundos en macOS
  } else {
    cmd = `"${pingPath}" -n -c 2 -W 1 ${target}`;     // -W en segundos en Linux
  }

  let out;
  try {
    out = await ejecutar(cmd, PING_TIMEOUT_MS);
  } catch (err) {
    // Salir con error es un "no responde"; sin salida ninguna es que no se pudo ejecutar.
    out = (err.stdout || "") + (err.stderr || "");
    if (!out.trim()) return { ran: false, replied: false, cmd };
  }
  return { ran: true, replied: /\bttl=\d+/i.test(out), cmd };
}

// Vive aquí para que el estado salga solo del descubrimiento, nunca del "host up" del escaneo.
function deducirEstadoObjetivo(discovery) {
  if (!discovery) return "unknown";
  if (discovery.reachable === true)  return "reachable";
  if (discovery.reachable === false) return "unreachable";
  return "unknown";
}

module.exports = {
  comprobarAlcance,
  pingSistema,
  leerXmlDescubrimiento,
  comandoDescubrimiento,
  deducirEstadoObjetivo,
};
