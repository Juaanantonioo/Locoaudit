"use strict";

// Las órdenes de parada salen de process-fix para no duplicarlas.
const { desactivarSystemd, solucionProceso, unidadDe } = require("../../../lib/process-fix");
const os = require("os");
const { t } = require("../../../lib/i18n");

// "80,443,8000-8080" a números ordenados; null si viene vacía.
function leerPuertos(input) {
  const s = (input || "").trim();
  if (!s) return null;

  const ports = new Set();
  const parts = s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

  for (const p of parts) {
    if (p.includes("-")) {
      const [a, b] = p.split("-").map((x) => parseInt(x.trim(), 10));
      if (!Number.isNaN(a) && !Number.isNaN(b) && a > 0 && b <= 65535 && a <= b) {
        for (let i = a; i <= b; i++) ports.add(i);
      }
    } else {
      const n = parseInt(p, 10);
      if (!Number.isNaN(n) && n > 0 && n <= 65535) ports.add(n);
    }
  }

  return Array.from(ports).sort((x, y) => x - y);
}

// Objetivos separados por coma, punto y coma o salto de línea, sin duplicados.
function leerObjetivos(input) {
  const raw = String(input || "")
    .split(/[\n,;]/)
    .map((x) => x.trim())
    .filter(Boolean);
  return Array.from(new Set(raw));
}

// Valida la lista para -p (va a la línea de nmap): lo que no se entiende se rechaza, no se descarta.
// Devuelve { ok, spec, count } o { ok: false, empty, reason }; count alimenta tiempoMaximoEscaneo().
function validarPuertos(input) {
  let valor;
  if (input == null) {
    valor = "";
  } else {
    valor = input;
  }
  const raw = String(valor).trim();
  if (!raw) return { ok: false, empty: true, reason: t("network.val.ports.none") };

  const items = raw.split(",").map((x) => x.trim());
  const ranges = [];
  for (const item of items) {
    const m = item.match(/^([1-9]\d{0,4})(?:-([1-9]\d{0,4}))?$/);
    if (!m) {
      return {
        ok: false, empty: false,
        reason: t("network.val.ports.badItem", { item: item.slice(0, 30) }),
      };
    }
    const a = Number(m[1]);
    let b;
    if (m[2]) {
      b = Number(m[2]);
    } else {
      b = a;
    }
    if (a > 65535 || b > 65535) {
      return { ok: false, empty: false, reason: t("network.val.ports.range", { item }) };
    }
    if (a > b) {
      return { ok: false, empty: false, reason: t("network.val.ports.order", { item }) };
    }
    ranges.push([a, b]);
  }

  // Puertos distintos, sin construir el conjunto: con 1-65535 serían 65535 enteros en memoria.
  const sorted = ranges.slice().sort((x, y) => x[0] - y[0]);
  let count = 0, curA = null, curB = null;
  for (const [a, b] of sorted) {
    if (curB === null || a > curB + 1) {
      if (curB !== null) count += curB - curA + 1;
      curA = a; curB = b;
    } else if (b > curB) {
      curB = b;
    }
  }
  if (curB !== null) count += curB - curA + 1;

  const spec = ranges.map(([a, b]) => {
    if (a === b) {
      return String(a);
    } else {
      return `${a}-${b}`;
    }
  }).join(",");
  return { ok: true, spec, count };
}

// Tiempo máximo de nmap sin NSE: 62 ms por puerto, medido contra un equipo con cortafuegos.
const MS_PER_PORT = 62;
function tiempoMaximoEscaneo(scanMode, portCount) {
  if (scanMode === "rapido")   return 90000;
  if (scanMode === "standard") return 240000;
  let n;
  if (scanMode === "full") {
    n = 65535;
  } else {
    n = Number(portCount) || 0;
  }
  return Math.max(90000, n * MS_PER_PORT);
}

// Solo una IPv4 de un equipo de una red propia: el valor acaba en la línea de nmap y un rango mezclaría hosts.
// Esta función decide; audit-network.html solo marca el campo. Sin ceros a la izquierda (nmap los lee en octal).
function validarObjetivo(input, interfaces = os.networkInterfaces()) {
  let valor;
  if (input == null) {
    valor = "";
  } else {
    valor = input;
  }
  const raw = String(valor).trim();
  if (!raw) {
    return { ok: false, reason: t("network.val.ip.none") };
  }

  const m = raw.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) {
    return {
      ok: false,
      reason: t("network.val.ip.format"),
    };
  }

  const octets = m.slice(1);
  if (octets.some((o) => o.length > 1 && o.startsWith("0"))) {
    return { ok: false, reason: t("network.val.ip.zeros") };
  }
  const n = octets.map(Number);
  if (n.some((o) => o > 255)) {
    return { ok: false, reason: t("network.val.ip.octet") };
  }

  const ip = n.join(".");
  if (n[0] === 0) {
    return { ok: false, reason: t("network.val.ip.zeroNet", { ip }) };
  }
  if (n[0] >= 224 && n[0] <= 239) {
    return { ok: false, reason: t("network.val.ip.multicast", { ip }) };
  }
  if (n[0] >= 240) {
    return { ok: false, reason: t("network.val.ip.reserved", { ip }) };
  }

  // /31 y /32 no tienen dirección de red ni de difusión (RFC 3021).
  const aEntero = (parts) => parts.reduce((acc, o) => ((acc << 8) | o) >>> 0, 0);
  const target = aEntero(n);
  let inOwnSubnet = false;
  for (const [name, addrs] of Object.entries(interfaces || {})) {
    for (const addr of addrs || []) {
      if (addr.family !== "IPv4" && addr.family !== 4) continue;
      if (addr.internal) continue;
      const mask = aEntero(addr.netmask.split(".").map(Number));
      // Máscara 0.0.0.0 haría de cualquier IP "su red".
      if (mask === 0) continue;
      const network = (aEntero(addr.address.split(".").map(Number)) & mask) >>> 0;
      if (((target & mask) >>> 0) === network) inOwnSubnet = true;
      if (mask >= 0xFFFFFFFE) continue;
      const broadcast = (network | (~mask >>> 0)) >>> 0;
      if (target === network) {
        return { ok: false, reason: t("network.val.ip.networkAddr", { ip, cidr: addr.cidr || ip, name }) };
      }
      if (target === broadcast) {
        return { ok: false, reason: t("network.val.ip.broadcast", { ip, cidr: addr.cidr || "", name }).replace(" ()", "") };
      }
    }
  }

  // Ser privada no basta: tiene que ser loopback o de una subred de este equipo.
  if (n[0] !== 127 && !inOwnSubnet) {
    return {
      ok: false,
      reason: t("network.val.ip.foreign", { ip }),
    };
  }

  return { ok: true, ip };
}

// Si es este equipo se usa lsof y se omite el descubrimiento.
function esObjetivoLocal(target) {
  const v = (target || "").trim().toLowerCase();
  return v === "127.0.0.1" || v === "localhost" || v === "::1";
}

// URL base, sin el puerto si es el del protocolo.
function urlBase(protocol, host, port) {
  let defaultPort;
  if (protocol === "https") {
    defaultPort = 443;
  } else {
    defaultPort = 80;
  }
  const showPort = port !== defaultPort;
  let sufijo;
  if (showPort) {
    sufijo = ":" + port;
  } else {
    sufijo = "";
  }
  return `${protocol}://${host}${sufijo}`;
}

// Los textos de macOS de process-fix traen el comando en la primera línea y la nota detrás.
function comandoYNota(texto) {
  const [cmd, ...resto] = String(texto || "").split("\n").map((l) => l.trim()).filter(Boolean);
  const out = [t("network.fix.identifyDisable"), `$ ${cmd}`];
  resto.forEach((l) => out.push(`> ${l}`));
  return out.join("\n");
}

// Fix por puerto y plataforma, o null. Gramática del dashboard: "## " rama, "$ " comando, "> " nota, resto pasos.
// Los subtítulos llevan el servicio porque solucionDePuerto() los concatena tras sus propias ramas.
function solucionPorPuerto(port, platform, pkgManager) {
  const plat = platform || process.platform;
  const m = pkgManager || null;
  // Las órdenes salen de process-fix.js, la misma tabla que el fix por proceso.
  const lineas = (texto) => String(texto).split("\n").map((l) => l.trim()).filter(Boolean);
  // "sudo …" es comando, "texto: sudo …" paso con comando, la primera línea el paso y el resto notas.
  const comandosYNotas = (texto) => {
    const out = [];
    lineas(texto).forEach((l, i) => {
      const conCmd = /^(.*?):\s+(sudo\s.+)$/.exec(l);
      if (/^sudo\s/.test(l)) out.push(`$ ${l}`);
      else if (conCmd) out.push(`${conCmd[1]}:`, `$ ${conCmd[2]}`);
      else if (i === 0) out.push(l);
      else out.push(`> ${l.replace(/^\((.*)\)$/, "$1")}`);
    });
    return out;
  };

  switch (port) {
    case 22: { // SSH
      if (plat === "win32") {
        return t("network.fix.ssh.noNeed.header") + "\n" + t("network.fix.ssh.win");
      }
      // Sin una clave ya configurada, `PasswordAuthentication no` deja fuera al usuario: por eso se avisa.
      // `sshd -T` muestra la configuración efectiva, incluida la de sshd_config.d/.
      const harden = [
        t("network.fix.ssh.harden.root"),
        t("network.fix.ssh.harden.password"),
        t("network.fix.ssh.harden.check"),
        "$ sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication'",
      ];
      if (plat === "darwin") {
        return [
          t("network.fix.ssh.noNeed.header"),
          t("network.fix.ssh.mac.disable"),
          ...comandosYNotas(solucionProceso("sshd", "darwin")),
          t("network.fix.ssh.need.header"),
          ...harden,
          t("network.fix.ssh.mac.apply"),
        ].join("\n");
      }
      const { unit } = unidadDe("ssh", m);
      return [
        t("network.fix.ssh.noNeed.header"),
        t("network.fix.disableService"),
        ...comandosYNotas(solucionProceso("sshd", "linux", m)),
        t("network.fix.ssh.need.header"),
        ...harden,
        t("network.fix.restartService"),
        `$ sudo systemctl restart ${unit}`,
      ].join("\n");
    }

    case 21: // FTP
      if (plat === "win32") {
        return t("network.fix.ftp.header") + "\n" + t("network.fix.ftp.win");
      }
      if (plat === "darwin") {
        // macOS no trae servidor FTP, así que no se conoce el label real.
        return t("network.fix.ftp.header") + "\n" + comandoYNota(solucionProceso("vsftpd", "darwin"));
      }
      return t("network.fix.ftp.header") + "\n" +
             t("network.fix.disableService") + "\n" +
             "$ " + desactivarSystemd("vsftpd") + "\n" +
             "> " + t("network.fix.ftp.other");

    case 23: // Telnet
      if (plat === "darwin") {
        return t("network.fix.telnet.header") + "\n" + comandoYNota(solucionProceso("telnetd", "darwin"));
      }
      return [t("network.fix.telnet.header"), ...comandosYNotas(solucionProceso("telnetd", plat, m))].join("\n");

    case 80:  // HTTP
    case 443: // HTTPS
      if (plat === "win32") {
        return (
          t("network.fix.web.noNeed.header") + "\n" +
          t("network.fix.web.win.stop") + "\n" +
          "$ net stop w3svc\n" +
          "> " + t("network.fix.web.win.other", { port }) + "\n" +
          t("network.fix.web.need.header") + "\n" +
          t("network.fix.web.need.tls")
        );
      }
      if (plat === "darwin") {
        return (
          t("network.fix.web.noNeed.header") + "\n" +
          t("network.fix.web.mac.nginx") + "\n" +
          "$ brew services stop nginx\n" +
          t("network.fix.web.mac.apache") + "\n" +
          "$ " + solucionProceso("apache", "darwin") + "\n" +
          t("network.fix.web.need.header") + "\n" +
          t("network.fix.web.need.tls")
        );
      }
      {
        const ap = unidadDe("apache", m);
        let cierre;
        if (ap.note) {
          cierre = ` (${ap.note.trim().replace(/^\(|\)$/g, "").replace(/\.$/, "")}).`;
        } else {
          cierre = ".";
        }
        return (
          t("network.fix.web.noNeed.header") + "\n" +
          t("network.fix.web.linux.disable") + "\n" +
          "$ " + desactivarSystemd("nginx") + "\n" +
          "> " + t("network.fix.web.linux.apache", { unit: ap.unit }) +
          cierre + "\n" +
          t("network.fix.web.need.header") + "\n" +
          t("network.fix.web.need.tls")
        );
      }

    case 3306: // MySQL
      return [t("network.fix.limit.mysql"), ...comandosYNotas(solucionProceso("mysqld", plat, m))].join("\n");

    case 5432: // PostgreSQL
      return [t("network.fix.limit.postgres"), ...comandosYNotas(solucionProceso("postgres", plat, m))].join("\n");

    case 6379: // Redis
      return [t("network.fix.limit.redis"), ...comandosYNotas(solucionProceso("redis", plat, m))].join("\n");

    case 27017: // MongoDB
      return [t("network.fix.limit.mongo"), ...comandosYNotas(solucionProceso("mongod", plat, m))].join("\n");

    default:
      // La guía genérica la arma solucionDePuerto() con el bind y el proceso reales.
      return null;
  }
}

module.exports = { leerPuertos, leerObjetivos, validarPuertos, tiempoMaximoEscaneo, validarObjetivo, esObjetivoLocal, urlBase, solucionPorPuerto };
