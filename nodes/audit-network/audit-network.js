"use strict";

// Nodo audit-network. Nmap es obligatorio: si falta o no puede ejecutarse el nodo falla, como audit-host con Lynis.
// En el equipo local hacen falta proceso, PID y bind para separar loopback de expuesto.

const os = require("os");
const { PORT_CATALOG }            = require("./modules/port-catalog");
const { ejecutarNmap }                 = require("./modules/nmap-wrapper");
const { comprobarAlcance, deducirEstadoObjetivo } = require("./modules/host-discovery");
const { completarPuertos, detectarFirewall } = require("./modules/service-detect");
const { esObjetivoLocal, validarObjetivo, validarPuertos, tiempoMaximoEscaneo, solucionPorPuerto } = require("./modules/network-utils");
const { detectarGestor }   = require("../../lib/pkg-manager");
const { existeComando }           = require("../../lib/executor");
const { existeScript, estadoScripts } = require("./modules/nse-scripts");
const { ejecutarCanario, canarioCorrecto }   = require("./modules/vulners-canary");
const { resumirPuerto }           = require("./modules/nse-extract");
const { tieneVersion }              = require("./modules/nse-catalog");
const { normalizarRed }        = require("../../lib/normalizer");
const { resumir }               = require("../../lib/severity-map");
const { crearHallazgo }           = require("../../lib/finding-schema");
const i18n = require("../../lib/i18n");
const { t, tn } = i18n;

// Instrucciones concretas por sistema; en Linux van los tres gestores porque no se sondea la distribución.
function instruccionesNmap(platform) {
  if (platform === "darwin") return t("network.nmap.install.darwin");
  if (platform === "win32") return t("network.nmap.install.win32");
  return t("network.nmap.install.linux");
}

module.exports = function (RED) {
  function NodoAuditoriaRed(config) {
    RED.nodes.createNode(this, config);
    const node = this;

    // El chat lo sirve /locoaudit/chat con el llm-config cuyo id viaja en el payload.
    if (config.llmConfig) {
      node.llmConfig = RED.nodes.getNode(config.llmConfig);
    } else {
      node.llmConfig = null;
    }
    const llmConfigId = (node.llmConfig && node.llmConfig.id) || null;

    node.on("input", async function (msg, send, done) {
      if (config.language) i18n.setLocale(config.language);
      node.status({ fill: "blue", shape: "dot", text: t("network.status.scanning") });

      const scanMode       = config.scanMode    || "standard";
      // En modo personalizado lo que llega a nmap es la lista normalizada, nunca el texto del campo.
      const portCheck      = validarPuertos(config.customPorts);
      let customPorts;
      if (portCheck.ok) {
        customPorts = portCheck.spec;
      } else {
        customPorts = "";
      }
      // Quien decide si el objetivo es válido es validarObjetivo(), no el formulario del editor.
      const wantsCustom    = config.scanTarget === "custom";
      let targetCheck;
      if (wantsCustom) {
        targetCheck = validarObjetivo(config.customTarget);
      } else {
        targetCheck = { ok: true, ip: "127.0.0.1" };
      }
      let target;
      if (targetCheck.ok) {
        target = targetCheck.ip;
      } else {
        target = null;
      }
      // Para equipos encendidos que filtran el descubrimiento (-sn).
      const forceScan      = config.forceScan === true || config.forceScan === "true";

      // NSE apagado por defecto: los scripts hablan con el servicio, vulners sale a internet y alarga el escaneo.
      const nseEnabled = config.nseEnabled === true || config.nseEnabled === "true";
      // Tiempo extra para los scripts; se suma al del modo para no recortar el escaneo de puertos.
      const nseTimeout = Math.max(0, parseInt(config.nseTimeout, 10) || 180000);

      const startTime = Date.now();

      // Configuración inválida: un único NET-CFG-ERR y no se lanza nmap. extraMeta solo añade campos.
      function enviarErrorConfig({ title, evidence, fix, extraMeta = {} }) {
        const errFinding = crearHallazgo({
          id:       "NET-CFG-ERR",
          title,
          severity: "medium",
          evidence,
          fix,
          category: "network",
          source:   "native",
        });
        msg.payload = {
          findings:  [errFinding],
          summary:   resumir([errFinding]),
          source:    "audit-network",
          auditType: "network",
          language: i18n.locale(),
          llmConfigId,
          host: { hostname: os.hostname(), platform: process.platform },
          scanMeta: { modulesRun: [], portSource: "none", portsScanned: 0, portsOpen: 0, durationMs: 0, scanMode, ...extraMeta },
          raw:       { ports: [] },
          timestamp: new Date().toISOString(),
        };
        node.status({ fill: "yellow", shape: "ring", text: t("network.status.badConfig") });
        send(msg);
        done();
      }

      try {
        if (!targetCheck.ok) {
          // Texto libre del usuario: se recorta porque acaba en el panel y en el informe.
          let valor;
          if (config.customTarget == null) {
            valor = "";
          } else {
            valor = config.customTarget;
          }
          const escrito = String(valor).trim().slice(0, 80);
          let sufijo;
          if (escrito) {
            sufijo = t("network.cfg.valueGiven", { value: escrito });
          } else {
            sufijo = "";
          }
          enviarErrorConfig({
            title:    t("network.cfg.target.title"),
            evidence: `${targetCheck.reason}` + sufijo + t("network.cfg.notScanned"),
            fix:      t("network.cfg.target.fix"),
            extraMeta: { scanStatus: "not-run", target: null, customTarget: null },
          });
          return;
        }

        // La lista acaba en la línea de nmap: si no es válida, no se escanea.
        if (scanMode === "custom" && !portCheck.ok) {
          if (portCheck.empty) {
            enviarErrorConfig({
              title:    t("network.cfg.portsEmpty.title"),
              evidence: t("network.cfg.portsEmpty.evidence"),
              fix:      t("network.cfg.portsEmpty.fix"),
            });
          } else {
            enviarErrorConfig({
              title:    t("network.cfg.portsInvalid.title"),
              evidence: `${portCheck.reason}` + t("network.cfg.portsInvalid.notScanned"),
              fix:      t("network.cfg.portsInvalid.fix"),
              extraMeta: { scanStatus: "not-run" },
            });
          }
          return;
        }

        let openPorts  = [];
        let portSource = "none";
        const modulesRun = [];
        // Escaneo completo frente a no concluyente; si el host existe lo dice el descubrimiento.
        let nmapScan = null;
        let scanInconclusive = false;
        // Sin nmap no hay escaneo: se avisa al terminar el bloque y el nodo falla sin enviar nada al dashboard.
        let nmapMissing = false;
        let nmapError   = null;

        // Estado del análisis NSE para el informe (null = NSE no pedido).
        let nseAvailability = null;   // { checked, available:Set, missing:[], reason }
        let nseCanary       = null;   // { state, detail, probed, evidence }

        // El escaneo va con -Pn y siempre dice "host up": si el objetivo existe lo decide este paso.
        const targetIsLocal = esObjetivoLocal(target);
        let textoInicial;
        if (targetIsLocal) {
          textoInicial = t("network.status.scanning");
        } else {
          textoInicial = t("network.status.checkingHost");
        }
        node.status({ fill: "blue", shape: "dot", text: textoInicial });
        const discovery = await comprobarAlcance({ target, isLocal: targetIsLocal });
        if (discovery.method === "nmap-sn") {
          modulesRun.push("host-discovery");
          node.log(t("network.log.discovery", { detail: discovery.detail }));
        }

        // Con 'unknown' se escanea igual y se avisa: mejor un escaneo de más que cancelar por error.
        const targetState = deducirEstadoObjetivo(discovery);

        // Sin forzar no se escanea: cero hallazgos aquí es "no analizado", no "limpio".
        const skipScan = targetState === "unreachable" && !forceScan;

        if (skipScan) {
          node.log(t("network.log.skipped", { target }));
          portSource = "none";
        } else {
          try {
            node.status({ fill: "blue", shape: "dot", text: t("network.status.scanning") });
            // No se usa --host-timeout: cortaría antes de los puertos altos y daría un falso 0.
            let puertosPedidos;
            if (portCheck.ok) {
              puertosPedidos = portCheck.count;
            } else {
              puertosPedidos = 0;
            }
            let extraNse;
            if (nseEnabled) {
              extraNse = nseTimeout;
            } else {
              extraNse = 0;
            }
            const nmapTimeout = tiempoMaximoEscaneo(scanMode, puertosPedidos) +
                                extraNse;

            // Un script inexistente aborta todo el escaneo, así que solo se piden los instalados.
            // Si no se puede preguntar, se escanea sin scripts y checked=false llega al informe.
            let nseScripts = [];
            if (nseEnabled) {
              node.status({ fill: "blue", shape: "dot", text: t("network.status.checkingScripts") });
              const nmapPath = await existeComando("nmap");
              if (nmapPath) {
                nseAvailability = await existeScript(nmapPath);
                nseScripts = [...nseAvailability.available];
                if (nseAvailability.missing.length) {
                  node.warn(t("network.log.nseMissing", { list: nseAvailability.missing.join(", ") }));
                }
                node.log(t("network.log.nseAvailable", { n: nseScripts.length }));
              } else {
                nseAvailability = { checked: false, available: new Set(), missing: [],
                                    reason: t("network.nse.noNmapToAsk") };
              }
            }

            node.status({ fill: "blue", shape: "dot", text: t("network.status.scanning") });
            const nmapResult = await ejecutarNmap({ target, scanMode, customPorts, timeout: nmapTimeout, nseScripts });
            if (!nmapResult.skipped) {
              openPorts  = nmapResult.ports;
              portSource = "nmap";
              nmapScan   = nmapResult.scan || null;
              modulesRun.push("nmap");
              node.log(t("network.log.scanner"));
            } else if (nmapResult.inconclusive) {
              // nmap está, pero el escaneo no terminó; el aviso se añade más abajo.
              scanInconclusive = true;
              nmapScan = nmapResult.scan || null;
              portSource = "nmap";
              modulesRun.push("nmap");
            } else {
              nmapMissing = true;
              node.warn(t("network.log.nmapUnavailable", { reason: nmapResult.reason }));
            }
          } catch (err) {
            nmapError = err.message;
            node.warn(t("network.log.wrapperFailed", { error: err.message }));
          }
        }

        // Se decide por la causa, no por el texto del error. Un resultado vacío aquí no significaría "sin puertos".
        if (nmapMissing) {
          node.status({ fill: "red", shape: "ring", text: t("network.status.nmapMissing") });
          done(new Error(
            t("network.err.nmapMissing") + "\n" +
            instruccionesNmap(process.platform)
          ));
          return;
        }
        if (nmapError) {
          node.status({ fill: "red", shape: "ring", text: t("network.status.nmapFailed") });
          done(new Error(
            t("network.err.nmapFailed", { error: nmapError }) + "\n" +
            t("network.err.nmapFailedHint")
          ));
          return;
        }

        // Solo en local: lsof y netstat miran este equipo, no el objetivo remoto.
        let ports = openPorts;
        if (openPorts.length > 0 && targetIsLocal) {
          try {
            ports = await completarPuertos(openPorts);
            modulesRun.push("service-detect");
          } catch (err) {
            node.warn(t("network.log.serviceDetectFailed", { error: err.message }));
          }
        }

        // El gestor decide el nombre de la unidad systemd del fix (ssh en Debian, sshd en Arch/Fedora).
        let pkgManager = null;
        if (targetIsLocal && process.platform === "linux" && ports.length > 0) {
          try { pkgManager = await detectarGestor("linux"); } catch (_) { pkgManager = null; }
          for (const p of ports) {
            const guia = solucionPorPuerto(p.port, process.platform, pkgManager);
            if (guia) p.fix = guia;
          }
        }

        // Los fixes solo proponen reglas del firewall que esté detectado y activo.
        let firewall = null;
        if (targetIsLocal && openPorts.length > 0) {
          try {
            firewall = await detectarFirewall();
          } catch (err) {
            // No tumba la auditoría, pero tampoco puede leerse como "sin cortafuegos".
            firewall = { name: null, active: null, error: String((err && err.message) || err) };
          }
        }

        // Primero el canario sobre todos los puertos (es del escaneo entero) y luego el resumen por puerto.
        if (nseEnabled) {
          // Sin escaneo el canario debe quedar 'not-run', no "no hacía falta".
          nseCanary = ejecutarCanario(ports, { hasVersion: tieneVersion, nseEnabled: !skipScan });
          const canaryOk = canarioCorrecto(nseCanary.state);
          for (const p of ports) {
            p.nseSummary = resumirPuerto(p, { canaryOk, states: estadoScripts(p, nseAvailability) });
          }
          node.log(t("network.log.canary", { state: nseCanary.state }));
        }

        let nse;
        if (nseEnabled) {
          nse = {
            enabled: true,
            availability: nseAvailability && {
              checked: nseAvailability.checked,
              missing: nseAvailability.missing,
              reason:  nseAvailability.reason || null,
            },
            canary: nseCanary,
          };
        } else {
          nse = { enabled: false };
        }
        const findings = normalizarRed(ports, "nmap", {
          firewall, targetIsLocal, target, pkgManager,
          nse,
        });

        // Cero puertos solo vale si el objetivo existe (targetState) y el escaneo terminó (scanStatus).
        let scanStatus;
        if (skipScan) {
          scanStatus = "not-run";
        } else {
          scanStatus = "ok";
        }

        if (targetState === "unreachable") {
          // 'info' porque es ausencia de auditoría, no riesgo; el estado neutro lo pinta targetState.
          let aviso;
          let consejo;
          if (skipScan) {
            aviso = t("network.unreachable.skipped.notice");
            consejo = t("network.unreachable.skipped.advice");
          } else {
            aviso = t("network.unreachable.forced.notice");
            consejo = t("network.unreachable.forced.advice");
          }
          findings.unshift(crearHallazgo({
            id:       "NET-HOST-UNREACHABLE",
            title:    t("network.unreachable.title", { target }),
            severity: "info",
            evidence: `${discovery.detail} ` +
                      aviso,
            // Sin numerar: la lista del dashboard ya numera. Las líneas "$ " se pintan como orden.
            fix:      t("network.unreachable.fix.powered") + "\n" +
                      t("network.unreachable.fix.ip", { target }) + "\n" +
                      t("network.unreachable.fix.vpn") + "\n" +
                      t("network.unreachable.fix.terminal") + "\n" +
                      `$ ping ${target}\n` +
                      consejo,
            category: "network",
            source:   "nmap",
            target,
            isLocalTarget: targetIsLocal,
          }));
        } else if (scanInconclusive) {
          scanStatus = "inconclusive";
          findings.unshift(crearHallazgo({
            id:       "NET-SCAN-WARN",
            title:    t("network.inconclusive.title"),
            severity: "medium",
            evidence: t("network.inconclusive.evidence", { target }),
            fix:      t("network.inconclusive.fix"),
            category: "network",
            source:   "nmap",
          }));
        } else if (targetState === "unknown" && !targetIsLocal) {
          // No se supo si el objetivo existe; se escaneó igual, pero no se pinta verde.
          findings.unshift(crearHallazgo({
            id:       "NET-SCAN-WARN",
            title:    t("network.unknown.title"),
            severity: "medium",
            evidence: `${discovery.detail} ` + t("network.unknown.evidence"),
            fix:      t("network.unknown.fix", { target }),
            category: "network",
            source:   "nmap",
          }));
        }

        const summary    = resumir(findings);
        const durationMs = Date.now() - startTime;

        let filtrados;
        let motivoFiltrado;
        let nombreHost;
        if (nmapScan) {
          filtrados = nmapScan.filteredCount;
          motivoFiltrado = nmapScan.filteredReason;
          nombreHost = nmapScan.hostname;
        } else {
          filtrados = null;
          motivoFiltrado = null;
          nombreHost = null;
        }
        let rango;
        if (skipScan) {
          // Sin escaneo no hay rango que mostrar: pintar uno sería afirmar algo que no se hizo.
          rango = null;
        } else if (nmapScan && nmapScan.portSpec) {
          rango = nmapScan.portSpec;
        } else if (scanMode === "custom") {
          rango = customPorts.trim();
        } else {
          rango = t("network.portRange.default", { n: Object.keys(PORT_CATALOG).length });
        }
        let objetivoPropio;
        if (target !== "127.0.0.1") {
          objetivoPropio = target;
        } else {
          objetivoPropio = null;
        }
        let pedidos;
        let ausentes;
        let comprobado;
        if (nseAvailability) {
          pedidos = [...nseAvailability.available].sort();
          ausentes = nseAvailability.missing;
          comprobado = nseAvailability.checked;
        } else {
          pedidos = [];
          ausentes = [];
          comprobado = null;
        }
        let canario;
        if (nseCanary) {
          canario = { state: nseCanary.state, probed: nseCanary.probed, detail: nseCanary.detail };
        } else {
          canario = null;
        }
        let tiempoNse;
        if (nseEnabled) {
          tiempoNse = nseTimeout;
        } else {
          tiempoNse = 0;
        }

        msg.payload = {
          findings,
          summary,
          source:    "audit-network",
          auditType: "network",
          language: i18n.locale(),
          llmConfigId,
          host: {
            hostname: os.hostname(),
            platform: process.platform,
          },
          scanMeta: {
            modulesRun,
            portSource,
            // El conjunto real está en portRange.
            portsScanned: null,
            portsOpen:    openPorts.length,
            durationMs,
            scanMode,
            // Según host-discovery; con él decide el dashboard si puede pintar verde.
            targetState,
            discovery: {
              method:     discovery.method,
              reason:     discovery.reason,
              durationMs: discovery.durationMs,
              cmd:        discovery.cmd,
              detail:     discovery.detail,
              // Si el "accesible" lo confirmó el ping del sistema, y con qué orden.
              confirmedBy: discovery.confirmedBy || null,
              pingCmd:     discovery.pingCmd || null,
            },
            forceScan,
            scanStatus,
            // Sin --open para que nmap emita <extraports>.
            filteredPorts:  filtrados,
            filteredReason: motivoFiltrado,
            // PTR del objetivo; null si no tiene, y el dashboard no pinta la píldora.
            hostname:       nombreHost,
            // Objetivo y rango exactos para reproducirlo (un `nmap` a mano usa otro conjunto).
            target,
            portRange:
              rango,
            customTarget: objetivoPropio,
            // Duplica a propósito los hallazgos de omisión para el dashboard y el JSON exportado.
            nse: {
              enabled: nseEnabled,
              // Array ordenado porque un Set se serializa a {}. Vacío con enabled=true es un hueco.
              scriptsRequested: pedidos,
              scriptsMissing:   ausentes,
              // false = ni siquiera se pudo preguntar qué hay instalado.
              availabilityChecked: comprobado,
              availabilityReason:  (nseAvailability && nseAvailability.reason) || null,
              // probed es siempre false: LoCoAudit no consulta vulners.com por su cuenta.
              canary: canario,
              // Tiempo extra de los scripts, para poder explicar un timeout.
              timeoutMs: tiempoNse,
            },
          },
          raw: { ports },
          timestamp: new Date().toISOString(),
        };

        const maxSev = summary.maxSeverity || "info";
        let statusColor;
        if (maxSev === "critical" || maxSev === "high") {
          statusColor = "red";
        } else if (maxSev === "medium") {
          statusColor = "yellow";
        } else {
          statusColor = "green";
        }

        // No puede decir "0 puertos · riesgo: info" cuando no se auditó nada: mismo falso verde.
        let color;
        if (targetState === "unreachable") {
          color = "grey";
        } else if (targetState === "unknown") {
          color = "yellow";
        } else {
          color = statusColor;
        }
        let forma;
        if (targetState !== "reachable") {
          forma = "ring";
        } else {
          forma = "dot";
        }
        let textoEstado;
        if (targetState === "unreachable") {
          textoEstado = t("network.status.unreachable", { target });
        } else if (scanStatus === "inconclusive") {
          textoEstado = t("network.status.inconclusive");
        } else if (targetState === "unknown") {
          textoEstado = t("network.status.unknown", { n: openPorts.length });
        } else {
          textoEstado = tn("network.status.open", openPorts.length, { risk: maxSev });
        }
        node.status({
          fill:  color,
          shape: forma,
          text:  textoEstado,
        });

        send(msg);
        done();
      } catch (err) {
        node.status({ fill: "red", shape: "ring", text: t("network.status.error") });
        done(err);
      }
    });
  }

  RED.nodes.registerType("audit-network", NodoAuditoriaRed);
};
